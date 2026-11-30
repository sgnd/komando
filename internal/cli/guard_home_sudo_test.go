package cli

import "testing"

// guardDenies checks each line against the agent guard and wants deny.
func guardDenies(t *testing.T, want bool, lines []string) {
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
	guardDenies(t, true, []string{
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
	guardDenies(t, true, []string{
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
	guardDenies(t, false, []string{
		"sudo -E komando list",
		"sudo --preserve-env komando list",
		"sudo -nE komando list",
		"sudo -E -u root komando list",
		"sudo -Eu root komando list",
		"sudo -E sh -c 'komando list'",
		"sudo apt update",
		"sudo -E make install",
		"sudo systemctl restart nginx",
		"sudo -u www-data ls",
		"sudo env FOO=1 make",
		"sudo sh -c 'echo hi > /etc/motd'",
		"sudo -nu root ls",
		"sudo install -m 0755 komando /usr/local/bin/komando",
		"sudo mv komando /usr/local/bin/",
		"sudo rm /usr/local/bin/komando",
		"sudo chmod 0755 /usr/local/bin/komando",
		"sudo xattr -d com.apple.quarantine /usr/local/bin/komando",
		"env -P /usr/bin ls",
		"komando host ssh exec web-1 --sudo -- apt-get update",
	})
}
