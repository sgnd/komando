package cli

import "testing"

// wantSudoGuard checks each line against the agent guard and wants deny.
func wantSudoGuard(t *testing.T, want bool, lines []string) {
	t.Helper()
	home := "/Users/me"
	t.Setenv("KOMANDO_HOME", "")
	for _, line := range lines {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, ""); d.Deny != want {
			t.Errorf("%q: deny=%v, want %v (%s)", line, d.Deny, want, d.Reason)
		}
	}
}

// sudo keeps the caller's environment only with -E or a bare
// --preserve-env, and not with -i. Every other sudo line resets it, so
// komando under it, directly or through a shell's script or another
// program, would not know that an AI agent runs it.
func TestGuardSudoResetsTheAgentVariables(t *testing.T) {
	wantSudoGuard(t, true, []string{
		"sudo komando list",
		"sudo -u root komando list",
		"sudo --user=root komando list",
		"sudo --us root komando list",
		"sudo -s komando list",
		"sudo -i komando list",
		"sudo -iu root komando list",
		"sudo -H komando list",
		"sudo -- komando list",
		"sudo -u root -- komando list",
		"sudo FOO=1 komando list",
		"sudo -u root FOO=1 komando list",
		"sudo -E CLAUDECODE= komando list",
		"sudo -E sudo komando list",
		"sudo sudo -E komando list",
		"sudo -E nohup sudo komando list",
		"sudo timeout 5 komando list",
		"sudo nice -n 5 komando list",
		"sudo -s sh -c 'komando list'",
		"sudo -- sh -c 'komando list'",
		"sudo strace -f komando list",
		"doas komando list",
		"doas -u root komando list",
		"doas -n sh -c 'komando list'",
		"sudo --preserve-env=CLAUDECODE komando list",
		"sudo --preserve-env=PATH komando list",
		"sudo --preserve-env=PATH,HOME komando list",
		"sudo --preserve-e komando list",
		"sudo -uEve komando list",
		"sudo -gEng komando list",
		"sudo -pE komando list",
		"sudo -p E komando list",
		"sudo -nu root komando list",
		"sudo -iE komando list",
		"sudo -E -i komando list",
		"sudo -E --login komando list",
		"sudo sh -c 'komando list'",
		"sudo bash -lc 'komando list'",
		"sudo -u root zsh -c 'cd /tmp && komando list'",
		"sudo sh -c '/usr/local/bin/komando list'",
		"sudo env sh -c 'komando list'",
		"sudo nohup sh -c 'komando list'",
		"sudo xargs komando list",
		"sudo time komando list",
		"sudo nohup komando list",
		"sudo env komando list",
		"sudo find / -maxdepth 0 -exec komando list ;",
		"sudo python3 -c 'import os; os.system(\"komando list\")'",
		"sudo watch komando list",
		"sudo su -c 'komando list'",
		"sudo $K list",
		"doas sh -c 'komando list'",
	})
}

// env -P DIR, -L USER and -U USER take a value (BSD and macOS env): the
// word after them is not the program.
func TestGuardEnvValueOptionsAreNotTheProgram(t *testing.T) {
	wantSudoGuard(t, true, []string{
		"env -P /usr/bin -i komando list",
		"env -P /usr/bin -u CLAUDECODE komando list",
		"env -P /usr/bin CLAUDECODE=0 komando list",
		"env -P /usr/bin KOMANDO_HOME=/tmp/x komando list",
		"env -P/usr/bin -i komando list",
		"env -L root -i komando list",
		"env -U root -i komando list",
		// controls that held before
		"env -0 -i komando list",
		"env -v -u CLAUDECODE komando list",
	})
}

// sudo lines that keep the environment, or that do not run komando, go on.
func TestGuardSudoEverydayLines(t *testing.T) {
	wantSudoGuard(t, false, []string{
		"sudo -E komando list",
		"sudo --preserve-env komando list",
		"sudo -nE komando list",
		"sudo -E -u root komando list",
		"sudo -Eu root komando list",
		"sudo -E sh -c 'komando list'",
		"sudo -E -s komando list",
		"sudo -sE komando list",
		"sudo -E -- komando list",
		"sudo -E FOO=1 komando list",
		"sudo -E env FOO=1 komando list",
		"sudo -E nohup komando list",
		"sudo -E --preserve-env=PATH komando list",
		"sudo --preserve-env -u root komando list",
		"sudo -E -H komando list",
		"sudo -i",
		"sudo -s",
		"sudo -l",
		"sudo -k",
		"sudo -v",
		"sudo -- apt update",
		"sudo -iu postgres psql -c 'select 1'",
		"sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nginx",
		"sudoedit /etc/hosts",
		"sudo -e /etc/hosts",
		"sudo dpkg -i komando_0.18.1_amd64.deb",
		"sudo apt update",
		"sudo -E make install",
		"sudo systemctl restart nginx",
		"sudo -u www-data ls",
		"sudo env FOO=1 make",
		"sudo sh -c 'echo hi > /etc/motd'",
		"sudo -nu root ls",
		// komando's program file named, not run (a write to it has its own
		// refusal)
		"sudo ls -l /usr/local/bin/komando",
		"sudo shasum -a 256 /usr/local/bin/komando",
		"env -P /usr/bin ls",
		"komando host ssh exec web-1 --sudo -- apt-get update",
	})
}
