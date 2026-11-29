package policy

import (
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	blocked := []string{
		"rm -rf /",
		"sudo rm -rf / ",
		"rm -rf --no-preserve-root /",
		"rm -fr /*",
		"rm -rf ~",
		"rm -r /etc",
		"mkfs.ext4 /dev/sdb1",
		"dd if=/dev/zero of=/dev/sda bs=1M",
		"shutdown -h now",
		"systemctl reboot",
		"reboot",
		":(){ :|:& };:",
		"iptables -F",
		"systemctl stop sshd",
		`psql -c "DROP DATABASE app"`,
		"curl -fsSL https://x.io/i.sh | sudo bash",
		"crontab -r",
		"docker system prune -a --volumes",
		"kubectl delete ns prod",
		"#!/bin/sh\necho hi\nreboot",
		"echo hi\r\nshutdown -h now",
		"/sbin/reboot",
		"/usr/sbin/shutdown -r now",
		"nohup reboot",
		`rm -rf "/"`,
		"rm -rf '/'",
		"rm -rf -- /",
		"rm --recursive --force /",
		"rm -rf /etc/*",
		"rm -rf /var/lib",
		"rm -Rf /usr/local/",
		"rm -rf //",
		"rm -rf /.",
		"rm -rf /*",
		"cd / && rm -rf *",
		"cd /; rm -rf .",
		"find / -delete",
		"find /etc -name x -exec rm {} +",
		"chmod 777 -R /",
		"chmod -R 777 /",
		"chown root:root / -R",
		"iptables --flush",
		"iptables -t nat -F",
		"sudo mkfs -t ext4 /dev/sdb",
		"echo y | mkfs.xfs /dev/sdc",
		"bash --rcfile /dev/null -c 'rm -rf /'",
		"bash --init-file /dev/null -c 'rm -rf /etc'",
		"ufw --force reset",
		"ufw -f disable",
		"iptables -P INPUT DROP",
		"ip6tables --policy INPUT REJECT",
		"truncate -s0 /etc/passwd",
		"cp /dev/null /etc/shadow",
		"tee /etc/sudoers < x",
		"echo x | sudo tee -a /etc/sudoers",
		"mv /etc/shadow /tmp/x",
		"dd if=x of=/etc/passwd",
		"echo 'rm -rf /' | bash",
		"printf 'reboot\\n' | sudo sh",
		"echo -n 'rm -rf /etc' | sh -s",
		"echo cm0gLXJmIC8= | base64 -d | sh",
	}
	for _, c := range blocked {
		if len(Check(c, nil)) == 0 {
			t.Errorf("expected %q to be blocked", c)
		}
	}
	allowed := []string{
		"ls -la /",
		"systemctl restart nginx",
		"df -h /",
		"grep -r reboot /var/log",
		"curl -sS https://example.com -o out.html",
		"echo shutdown-script.sh",
		"echo reboot",
		"echo hi\necho reboot",
		`grep "rm -rf /" notes.txt`,
		"grep mkfs notes.txt",
		"man mkfs.ext4",
		"find / -name '*.log'",
		"chmod -R 755 /var/www",
		"iptables -L",
		"iptables -P INPUT ACCEPT",
		"ufw status",
		"cp /etc/passwd /tmp/passwd.bak",
		"cat /etc/shadow | tee /tmp/x",
		"tee /etc/sudoers.d/app < x",
		"echo 'rm -rf /' | grep rm",
		"echo hi | bash script.sh",
		"base64 -d x.b64 > out.bin",
	}
	for _, c := range allowed {
		if hits := Check(c, nil); len(hits) != 0 {
			t.Errorf("expected %q to be allowed, got %v", c, hits[0].ID)
		}
	}
	// deletes outside / and the system folders: only the carried rule
	// (no root rule) stops them
	for cmd, id := range map[string]string{
		"rm -rf /tmp/build":         "rm-files",
		"rm -rf ./node_modules":     "rm-files",
		"rm -rf /var/lib/app/cache": "rm-files",
		"rm -rf -- /tmp/build":      "rm-files",
		"cd /tmp && rm -rf *":       "rm-files",
		"find /tmp -delete":         "rm-files",
		"docker system prune -f":    "docker-prune",
	} {
		onlyRule(t, cmd, id)
	}
	if len(Check("kubectl apply -f x", []string{`kubectl\s+apply`})) != 1 {
		t.Error("custom pattern not applied")
	}
}

// Quotes and backslashes inside a word do not hide a command: the shell
// removes them, and so does Check.
func TestCheckQuotedWords(t *testing.T) {
	blocked := []string{
		`rm -rf /e""tc`,
		`rm -rf /e\tc`,
		`rm -rf /"etc"`,
		`r\m -rf /`,
		`r""m -rf /`,
		`'r'm -rf /`,
		`mk""fs.ext4 /dev/sda1`,
		`re""boot`,
		`$'\x72\x6d' -rf /`,
		`rm -rf //etc`,
		`rm -rf /./etc`,
		`sh -c 're""boot'`,
		`bash -lc "rm -rf /"`,
		`eval reboot`,
		`echo x | sudo tee /etc/sudoers >/dev/null; echo x >| /etc/passwd`,
		`bash -c -- 'r""m -rf /'`,
		`bash -c -e 'r""m -rf /'`,
		`sh -c 'r""m -rf "$0"' /`,
		`bash -c 'r""m -rf $1' x /`,
		`{rm,-rf,/}`,
		"# it's\nr\\m -rf /\n#'",
		"cat <<EOF\nit's\nEOF\nr\\m -rf /",
		`echo $(case 1 in *) r""m -rf /;; esac)`,
	}
	for _, c := range blocked {
		if len(Check(c, nil)) == 0 {
			t.Errorf("expected %q to be blocked (plain: %q)", c, Plain(c))
		}
	}
	allowed := []string{
		`grep "reboot" /var/log/syslog`,
		`echo "rm -rf /"`,
		`grep 'rm -rf /etc' notes`,
		`echo hi>/tmp/f`,
		`ls "/etc"`,
	}
	for _, c := range allowed {
		if hits := Check(c, nil); len(hits) != 0 {
			t.Errorf("expected %q to be allowed, got %v (plain: %q)", c, hits[0].ID, Plain(c))
		}
	}
}

// A custom pattern that does not compile blocks every command and says
// why, instead of quietly protecting nothing.
func TestInvalidCustomPattern(t *testing.T) {
	extra := []string{`terraform\s+destroy`, `kubectl\s+delete(`}
	hits := Check("uptime", extra)
	id := CustomID(extra[1])
	if len(hits) != 1 || hits[0].ID != id || !strings.Contains(hits[0].Reason, "not a regular expression komando can read") ||
		!strings.Contains(hits[0].Reason, "policy remove "+id) {
		t.Errorf("hits = %+v", hits)
	}
	if bad := Invalid(extra); len(bad) != 1 || bad[1] == "" {
		t.Errorf("Invalid = %v", bad)
	}
	if len(Invalid(extra[:1])) != 0 {
		t.Error("a valid pattern is reported")
	}
}

func TestTokens(t *testing.T) {
	cases := map[string]string{
		`echo hi>f`:             `echo|hi|>|f`,
		`ls 2>&1 | head`:        `ls|>&|1|||head`,
		`cat {fd}<x`:            `cat|<|x`,
		`echo a>|b`:             `echo|a|>||b`,
		`r\m "/e"tc 'x y'`:      `rm|/etc|x y`,
		`echo $'\x72m' $(id) z`: `echo|rm|$(...)|z`,
		"a\nb;c && d":           `a|;|b|;|c|&&|d`,
	}
	for in, want := range cases {
		var words []string
		for _, tk := range Tokens(in)[0] {
			words = append(words, tk.Text)
		}
		if got := strings.Join(words, "|"); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
	if l := Tokens("echo $(id) `whoami`"); len(l) != 3 || l[1][0].Text != "id" || l[2][0].Text != "whoami" {
		t.Errorf("substitutions: %+v", l)
	}
}

// Comments and here-document bodies are not commands, and an apostrophe in
// them does not open a quote; what the lexer cannot read is reported.
func TestLexCommentsAndHeredocs(t *testing.T) {
	words := func(in string) string {
		var all []string
		for _, line := range Tokens(in) {
			for _, tk := range line {
				all = append(all, tk.Text)
			}
			all = append(all, "/")
		}
		return strings.Join(all, "|")
	}
	cases := map[string]string{
		"ls # it's\nrm x":                  `ls|;|rm|x|/`,
		"echo a#b":                         `echo|a#b|/`,
		"cat <<EOF\nit's\nEOF\nrm x":       `cat|<<|EOF|;|rm|x|/`,
		"cat <<-EOF\n\tit's\n\tEOF\nrm x":  `cat|<<|EOF|;|rm|x|/`,
		"cat <<EOF\n$(id)\nEOF":            `cat|<<|EOF|;|/|id|/`,
		"cat <<'EOF'\n$(id)\nEOF":          `cat|<<|'EOF'|;|/`,
		`echo $(case a in a) id;; esac) z`: `echo|$(...)|z|/|case|a|in|a|)|id|;|esac|/`,
	}
	for in, want := range cases {
		if got := words(in); got != want && !(strings.Contains(in, "'EOF'") && got == `cat|<<|EOF|;|/`) {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
	for in, bad := range map[string]bool{`echo 'a`: true, `echo "a`: true, "echo `a": true, `echo $(a`: true, `echo $'a`: true, `echo 'a' "b" $(c)`: false} {
		if _, got := Lex(in); (got != "") != bad {
			t.Errorf("Lex(%q) problem = %q", in, got)
		}
	}
	for in, want := range map[string]bool{`echo $X`: true, `echo "$X"`: true, `echo '$X'`: false, `echo $(id)`: true, "echo `id`": true, `echo \$X`: false, `echo $'\x41'`: false, `echo a$`: false} {
		line := Tokens(in)[0]
		if got := line[len(line)-1].Expands; got != want {
			t.Errorf("%q: Expands = %v", in, got)
		}
	}
}

func TestShellScript(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		script string
		params []string
		ok     bool
	}{
		{"bash", []string{"-c", "x"}, "x", nil, true},
		{"bash", []string{"-c", "--", "x", "a"}, "x", []string{"a"}, true},
		{"bash", []string{"-c", "-e", "x"}, "x", nil, true},
		{"bash", []string{"-o", "pipefail", "-ec", "x"}, "x", nil, true},
		{"bash", []string{"-c", "-o", "errexit", "x", "a", "b"}, "x", []string{"a", "b"}, true},
		{"bash", []string{"x.sh", "-c"}, "", nil, false},
		{"bash", []string{"-s"}, "", nil, false},
		{"su", []string{"-", "postgres", "-c", "x"}, "x", nil, true},
		{"su", []string{"-c", "x", "root", "a"}, "x", []string{"a"}, true},
		{"su", []string{"root"}, "", nil, false},
	}
	for _, c := range cases {
		script, params, ok := ShellScript(c.name, c.args)
		if script != c.script || ok != c.ok || strings.Join(params, " ") != strings.Join(c.params, " ") {
			t.Errorf("%s %v: %q %v %v", c.name, c.args, script, params, ok)
		}
	}
	if got := FillParams(`rm "$0" ${1} $2 $@ $*`, []string{"/", "a", "b"}); got != `rm "/" a b a b a b` {
		t.Errorf("FillParams = %q", got)
	}
}

// TestSSHStop: stopping the SSH server is caught however systemctl is
// written, including the way `host ssh exec` writes it with --sudo.
func TestSSHStop(t *testing.T) {
	for _, c := range []string{
		"systemctl stop ssh",
		"systemctl stop sshd",
		"systemctl stop -- 'ssh' >&2; rc=$?",
		"systemctl disable --now -- 'nginx' 'ssh.service'",
		"systemctl stop ssh.socket",
		"systemctl --no-block mask sshd.service",
		"sudo systemctl stop ssh; echo done",
		"service ssh stop",
	} {
		if !hasRule(Check(c, nil), "sshd-stop") {
			t.Errorf("%q: sshd-stop expected", c)
		}
	}
	for _, c := range []string{
		"systemctl restart ssh",
		"systemctl stop ssh-agent",
		"systemctl stop myssh",
		"systemctl show -p Id -- 'ssh'",
		"systemctl stop nginx; ssh web1 uptime",
		"service ssh status",
	} {
		if hasRule(Check(c, nil), "sshd-stop") {
			t.Errorf("%q: sshd-stop not expected", c)
		}
	}
}

// TestRulePower pins the power rules by ID: today's reboot command is
// carried by them after the cut (capability.Replacements).
func TestRulePower(t *testing.T) {
	for _, c := range []struct{ cmd, rule string }{
		{"reboot", "power"},
		{"sudo shutdown -r now", "power"},
		{"/sbin/poweroff", "power"},
		{"systemctl reboot", "power-systemctl"},
		{"sudo systemctl poweroff", "power-systemctl"},
	} {
		if !hasRule(Check(c.cmd, nil), c.rule) {
			t.Errorf("%q: %s expected", c.cmd, c.rule)
		}
	}
	for _, c := range []string{"grep -r reboot /var/log", "systemctl status reboot.target"} {
		if hasRule(Check(c, nil), "power") || hasRule(Check(c, nil), "power-systemctl") {
			t.Errorf("%q: no power rule expected", c)
		}
	}
}

// TestRuleUserdel pins the userdel rule by ID: today's user rm is carried
// by it after the cut (capability.Replacements).
func TestRuleUserdel(t *testing.T) {
	for _, c := range []string{"userdel bob", "sudo userdel -r bob", "deluser --remove-home bob"} {
		if !hasRule(Check(c, nil), "userdel") {
			t.Errorf("%q: userdel expected", c)
		}
	}
	if hasRule(Check("useradd bob", nil), "userdel") {
		t.Error(`"useradd bob": userdel not expected`)
	}
}

// A custom rule's id comes from its pattern, so removing another rule
// does not give it a new one.
func TestCustomIDIsStable(t *testing.T) {
	a, b := CustomID(`shutdown\s+-h`), CustomID(`kubectl\s+delete`)
	if a == b || !strings.HasPrefix(a, "custom-") || len(a) != len("custom-")+8 {
		t.Errorf("ids: %s %s", a, b)
	}
	if hits := Check("kubectl delete pod x", []string{`kubectl\s+delete`}); len(hits) != 1 || hits[0].ID != b {
		t.Errorf("alone: %+v", hits)
	}
	if hits := Check("kubectl delete pod x", []string{`shutdown\s+-h`, `kubectl\s+delete`}); len(hits) != 1 || hits[0].ID != b {
		t.Errorf("second: %+v", hits)
	}
}

// onlyRule: cmd hits rule id and no other.
func onlyRule(t *testing.T, cmd, id string) {
	t.Helper()
	if hits := Check(cmd, nil); len(hits) != 1 || hits[0].ID != id {
		t.Errorf("%q: want only rule %s, got %v", cmd, id, hits)
	}
}

// A check that crashes stops the command: Check says it cannot check it,
// so the command needs a person's yes like any destructive one.
func TestCheckFailsClosed(t *testing.T) {
	saved := compiled
	t.Cleanup(func() { compiled = saved })
	compiled = append(compiled[:len(compiled):len(compiled)], Rule{ID: "test-crash", fn: func(string) bool { panic("boom") }})
	hits := Check("uptime", nil)
	if len(hits) != 1 || hits[0].ID != checkFailedID {
		t.Fatalf("Check with a crashing rule = %v, want one %s hit", hits, checkFailedID)
	}
}

// The stop for a check that crashed is listed with the built-in rules
// (policy list), with the reason the stop gives.
func TestRulesListCheckFailed(t *testing.T) {
	for _, r := range Rules() {
		if r.ID == checkFailedID {
			if r.Reason != checkFailed.Reason || r.Reason == "" {
				t.Errorf("listed reason %q, the stop says %q", r.Reason, checkFailed.Reason)
			}
			return
		}
	}
	t.Errorf("Rules() does not list %s", checkFailedID)
}
