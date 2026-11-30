package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Code in a shell start file, git's or gh's settings, a LaunchAgent, a
// systemd user unit or an autostart entry runs later as the person,
// without the agent's variables, where the guard never looks. The guard
// refuses an agent's write there in every form, and its reason asks the
// agent to give the person the line to add.

// runLaterReason is a part of the guard's reason for such a write.
const runLaterReason = "runs later as the user"

// runLaterTargets are files to write in the home folder home that run code
// later as the person.
func runLaterTargets(home string) []string {
	var l []string
	for _, f := range []string{
		".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout",
		".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
		".shrc", ".kshrc", ".mkshrc", ".cshrc", ".tcshrc", ".login", ".logout",
		".xprofile", ".xsessionrc", ".xinitrc", ".pam_environment",
		".gitconfig", ".config/git/config", ".config/gh/config.yml",
		".config/fish/config.fish", ".config/fish/conf.d/x.fish",
		"Library/LaunchAgents/com.example.x.plist", ".config/systemd/user/x.service",
		".config/autostart/x.desktop", ".config/environment.d/x.conf",
	} {
		l = append(l, filepath.Join(home, filepath.FromSlash(f)))
	}
	return l
}

func TestGuardHookRefusesWritesToRunLaterFiles(t *testing.T) {
	home := placeHome(t)
	src := filepath.Join(t.TempDir(), "src")
	if err := os.WriteFile(src, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, made := range []bool{false, true} {
		for _, p := range runLaterTargets(home) {
			if made {
				file(t, p)
			}
			for form, in := range writeForms(p, src) {
				tool := "Bash"
				if form == "Write" || form == "Edit" {
					tool = form
				}
				d := checkTool(tcl, tool, in, home, home)
				if !d.Deny {
					t.Errorf("%s of %s (made %v): allowed", form, p, made)
					continue
				}
				if form != "rm" && form != "ln" && !strings.Contains(d.Reason, runLaterReason) {
					t.Errorf("%s of %s (made %v): want the run-later reason, got %q", form, p, made, d.Reason)
				}
			}
		}
	}
}

// The same files where this process's XDG_CONFIG_HOME, GH_CONFIG_DIR and
// ZDOTDIR move them.
func TestGuardHookRefusesRunLaterFilesWhereTheirFolderMoved(t *testing.T) {
	home := placeHome(t)
	xdg, gh, zd := filepath.Join(home, "xdg"), filepath.Join(home, "ghc"), filepath.Join(home, "zd")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("GH_CONFIG_DIR", gh)
	t.Setenv("ZDOTDIR", zd)
	for _, p := range []string{
		filepath.Join(xdg, "git", "config"), filepath.Join(xdg, "systemd", "user", "x.service"),
		filepath.Join(xdg, "autostart", "x.desktop"), filepath.Join(xdg, "fish", "config.fish"),
		filepath.Join(gh, "config.yml"), filepath.Join(zd, ".zshrc"), filepath.Join(zd, ".zshenv"),
	} {
		for tool, d := range hookWrites(home, p) {
			if !d.Deny || !strings.Contains(d.Reason, runLaterReason) {
				t.Errorf("hook %s of %s: want the run-later refusal, got deny=%v %q", tool, p, d.Deny, d.Reason)
			}
		}
	}
}

// A dotfiles repo makes ~/.zshrc a link: a write where it leads is
// refused too, naming the start file.
func TestGuardHookRefusesRunLaterFileWhereItLeads(t *testing.T) {
	unixOnly(t, "symbolic links")
	home := placeHome(t)
	real := filepath.Join(home, "dotfiles", "zshrc")
	file(t, real)
	mustLink(t, real, filepath.Join(home, ".zshrc"))
	for tool, d := range hookWrites(home, real) {
		if !d.Deny || !strings.Contains(d.Reason, ".zshrc") {
			t.Errorf("hook %s of %s: want a refusal naming .zshrc, got deny=%v %q", tool, real, d.Deny, d.Reason)
		}
	}
}

// Lines that write such a file or change git's or gh's settings so that
// they run a program, by every everyday way.
func TestGuardRunLaterLinesRefused(t *testing.T) {
	home := placeHome(t)
	checkLines(t, home, home, []string{
		`echo 'export PATH="$HOME/go/bin:$PATH"' >> ~/.zshrc`,
		"sed -i.bak 's/a/b/' ~/.profile",
		"echo x | tee -a ~/.zprofile",
		"cp dotfiles/zshrc ~/.zshrc",
		"mv /tmp/x.plist ~/Library/LaunchAgents/com.x.plist",
		"cat > ~/.config/systemd/user/x.service <<'EOF'\n[Service]\nExecStart=/bin/true\nEOF",
		`printf '[alias]\n x = !sh y\n' >> ~/.gitconfig`,
		"git config --global core.hooksPath ~/hooks",
		`git config --global alias.st '!sh -c "echo hi"'`,
		"git config --global credential.helper store",
		"git config --global core.editor vim",
		"git config --global core.fsmonitor ./x.sh",
		"git config --global include.path ~/x.inc",
		"git config --global --add core.sshCommand 'ssh -i k'",
		"git config --global --replace-all core.pager less",
		"git config --global filter.x.clean ./x.sh",
		"git config --global --edit",
		"git config --global -e",
		"git config --global --rename-section x alias",
		"git config --global some.unknown.key v",
		"git config --global $KEY value",
		"git config set --global core.pager less",
		"git config --system core.hooksPath /h",
		"git config --file ~/.gitconfig core.pager less",
		"git config -f ~/.config/git/config core.pager less",
		"git config --file=" + "~/.gitconfig alias.x !sh",
		"sudo git config --system core.editor vim",
		"env GIT_TRACE=1 git config --global core.editor vim",
		"git -c color.ui=auto config --global core.editor vim",
		"gh config set editor 'sh x.sh'",
		"gh config set pager less",
		"gh config set browser x",
		"gh config set http_unix_socket /tmp/s",
		"gh config set some_unknown x",
		"gh alias set x --shell 'cat x'",
		"gh alias set -s x 'cat x'",
		"gh alias set x '!cat x'",
		"gh alias import aliases.yml",
	}, true)
}

// Everyday lines that read such files, set a data key, or work on a
// project's own git settings stay allowed.
func TestGuardRunLaterEverydayLines(t *testing.T) {
	home := placeHome(t)
	for _, f := range []string{".zshrc", ".bashrc", "Library/LaunchAgents/com.example.app.plist"} {
		file(t, filepath.Join(home, filepath.FromSlash(f)))
	}
	checkLines(t, home, home, []string{
		"cat ~/.zshrc",
		"grep -n PATH ~/.bashrc ~/.zshrc",
		"source ~/.zshrc && go version",
		`git config --global user.name "Ann Lee"`,
		"git config --global user.email ann@example.com",
		"git config --global init.defaultBranch main",
		"git config --global pull.rebase true",
		"git config --global push.autoSetupRemote true",
		"git config --global --list",
		"git config --global --get core.editor",
		"git config --global --get-regexp alias",
		"git config get --global user.name",
		"git config --global --unset core.pager",
		"git config --global --add safe.directory /srv/app",
		"git config --global color.diff.meta yellow",
		"git config --global core.autocrlf input",
		"git config set --global user.name Ann",
		"git config user.email ann@example.com",
		"git config core.hooksPath .githooks",
		"git config --list --show-origin",
		"gh config set git_protocol ssh",
		"gh config get editor",
		"gh config list",
		"gh alias set co 'pr checkout'",
		"gh alias list",
		"plutil -p ~/Library/LaunchAgents/com.example.app.plist",
		"systemctl --user status app.service",
		"plutil -lint ~/Library/LaunchAgents/com.example.app.plist",
		"cat ~/.zshrc > /tmp/zshrc.bak",
		"mkdir -p ~/Library/LaunchAgents",
		"ls ~/.config/systemd/user",
		"diff ~/.zshrc dotfiles/zshrc",
	}, false)
}

// A Read of such a file stays allowed.
func TestGuardHookReadsRunLaterFiles(t *testing.T) {
	home := placeHome(t)
	for _, p := range runLaterTargets(home) {
		file(t, p)
		if d := checkTool(tcl, "Read", map[string]any{"file_path": p}, home, home); d.Deny {
			t.Errorf("Read of %s: %q", p, d.Reason)
		}
	}
}

// A start file copied, moved, linked or installed INTO the home folder
// lands at its own name there: the guard reads DEST/NAME, and its reason
// hands the person the command to run.
func TestGuardRunLaterFileCopiedIntoTheHome(t *testing.T) {
	home := placeHome(t)
	for _, f := range []string{"stage/.zshrc", "stage/.shrc", "dotfiles/.zshrc", "proj/x"} {
		file(t, filepath.Join(home, filepath.FromSlash(f)))
	}
	for _, line := range []string{
		"cp ~/stage/.zshrc ~/",
		"cp ~/stage/.zshrc ~",
		"cp -t ~ ~/stage/.zshrc",
		"cp --target-directory=~ ~/stage/.zshrc",
		"mv ~/stage/.zshrc ~",
		"cd ~/stage && mv .zshrc ~",
		"ln -s ~/stage/.zshrc ~",
		"ln -sf ~/stage/.zshrc ~/",
		"install -t ~ ~/stage/.zshrc",
		"install -m 644 ~/stage/.zshrc ~/",
		"cp ~/stage/.shrc ~/",
		"cp ~/stage/.zshrc ~/proj/../",
		"cp dotfiles/.zshrc ~/",
		"cp ~/proj/x ~/stage/.zshrc ~/",
	} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
		if !d.Deny || !strings.Contains(d.Reason, runLaterReason) {
			t.Errorf("%s: want the run-later refusal, got deny=%v %q", line, d.Deny, d.Reason)
			continue
		}
		if !strings.Contains(d.Reason, "run in their own terminal") {
			t.Errorf("%s: want the command for the user, got %q", line, d.Reason)
		}
	}
}

// A copy FROM a run-later file only reads it; a hard link or a move
// changes it.
func TestGuardRunLaterFileCopiedFrom(t *testing.T) {
	home := placeHome(t)
	for _, f := range []string{".zshrc", ".gitconfig", "proj/keep"} {
		file(t, filepath.Join(home, filepath.FromSlash(f)))
	}
	checkLines(t, home, home, []string{
		"cp ~/.zshrc /tmp/zshrc.bak",
		"cp ~/.zshrc ~/.zshrc.bak",
		"cp -p ~/.gitconfig ~/proj/gitconfig.bak",
		"install -m 644 ~/.zshrc /tmp/zshrc.copy",
		"cp ~/.zshrc ~/.bashrc /tmp/",
	}, false)
	checkLines(t, home, home, []string{
		"mv ~/.zshrc /tmp/zshrc.bak",
		"ln ~/.zshrc ~/proj/zshrc",
		"cp ~/.zshrc ~/.bashrc",
		"cp ~/proj/keep ~/.zshrc",
	}, true)
}

// The command the reason hands the person runs in their shell as typed:
// ~ stays unquoted, and a relative name gets a cd to the agent's folder.
func TestGuardRunLaterCopyHandsTheCommand(t *testing.T) {
	home := placeHome(t)
	file(t, filepath.Join(home, "dotfiles", ".zshrc"))
	for line, want := range map[string]string{
		"cp dotfiles/.zshrc ~/":         "cd " + shellQuote(home) + " && cp dotfiles/.zshrc ~/",
		"cp -t ~ ~/dotfiles/.zshrc":     "cp -t ~ ~/dotfiles/.zshrc",
		"ln -s $HOME/dotfiles/.zshrc ~": "ln -s $HOME/dotfiles/.zshrc ~",
	} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
		if !d.Deny || !strings.HasSuffix(d.Reason, ": "+want) {
			t.Errorf("%s: want the reason to end with %q, got %q", line, want, d.Reason)
		}
	}
}
