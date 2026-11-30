package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cdHomeFixture is a home folder for the lines of the cd and HOME tests:
// the agent folder with x/y in it, a project to start in, a plain file,
// komando's data, a folder zd with shell start files, and two links
// (link to the agent folder, deeplink to its x). It gives the home, the
// project and a replacer that writes the lines' short names out: ~/A and
// $HOME/A for the agent folder, HOMEREST for the home without its first /.
func cdHomeFixture(t *testing.T) (home, proj string, names *strings.Replacer) {
	t.Helper()
	home, _ = guardLineHome(t)
	agent := filepath.Join(home, ".claude")
	proj = filepath.Join(home, "proj")
	for _, d := range []string{filepath.Join(agent, "x", "y"), filepath.Join(proj, "sub"), filepath.Join(home, ".komando"), filepath.Join(home, "zd")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for f, body := range map[string]string{
		filepath.Join(home, "file.txt"):               "x\n",
		filepath.Join(home, ".komando", "state.json"): "{}\n",
		filepath.Join(home, "zd", ".zshenv"):          "true\n",
	} {
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink(agent, filepath.Join(home, "link"))
	os.Symlink(filepath.Join(agent, "x"), filepath.Join(home, "deeplink"))
	// HOME=/ sets the line's home to the root of the home's drive (D:/ on
	// Windows), and HOMEREST is the home below that root, with / as a shell
	// line names it on every system
	root := filepath.ToSlash(filepath.VolumeName(home)) + "/"
	names = strings.NewReplacer("~/A", "~/.claude", "$HOME/A", "$HOME/.claude", " A;", " .claude;",
		"HOME=/;", "HOME="+root+";", "HOMEREST", strings.TrimPrefix(filepath.ToSlash(home), root))
	return home, proj, names
}

// checkCdHomeLines is checkLines for lines written with cdHomeFixture's
// short names, run from its project.
func checkCdHomeLines(t *testing.T, lines []string, wantDeny bool) {
	t.Helper()
	home, proj, names := cdHomeFixture(t)
	for i, l := range lines {
		lines[i] = names.Replace(l)
	}
	checkLines(t, home, proj, lines, wantDeny)
}

// A cd may not run or may fail: after ;, ||, a newline or &, or in a
// subshell, a group, a pipe, a function, a loop. The shell then stays in
// the folder it was in, or moves more than once. Each line below was run
// by a real bash and zsh in a temp home (2026-11-30, main 8ee6725a): each
// wrote the agent's hook settings, in the shell named, while the guard
// allowed it.
func TestGuardCdThatMayNotRun(t *testing.T) {
	checkCdHomeLines(t, []string{
		"cd ~/A; cd /nonexistent; echo PROBE > settings.json",                  // bash, zsh: the failed cd stays in A
		"cd ~/A && cd /nonexistent; echo PROBE > settings.json",                // bash, zsh
		"cd ~/A; cd /nonexistent || echo PROBE > settings.json",                // bash, zsh
		"cd ~/A\ncd /nonexistent\necho PROBE > settings.json",                  // bash, zsh
		"cd ~/A; cd /tmp & echo PROBE > settings.json",                         // bash, zsh: & runs the cd in a subshell
		"cd ~/A; cd ~/file.txt; echo PROBE > settings.json",                    // bash, zsh: a cd to a file fails
		"cd ~/A; cd /tmp /nonexistent; echo PROBE > settings.json",             // zsh: two words, a failed substitution
		"cd ~/A; cd -- /nonexistent; echo PROBE > settings.json",               // bash, zsh
		"cd ~/A; (cd /tmp); echo PROBE > settings.json",                        // bash, zsh: a subshell's cd stays in it
		"cd ~/A; { cd /nonexistent; }; echo PROBE > settings.json",             // bash, zsh
		"cd ~/A; builtin cd /nonexistent; echo PROBE > settings.json",          // bash, zsh
		"cd ~/A; command cd /nonexistent; echo PROBE > settings.json",          // bash, zsh
		"cd ~/A; time cd /nonexistent; echo PROBE > settings.json",             // bash, zsh
		"cd ~/A; cd /nonexistent; echo PROBE > settings.json # comment",        // bash, zsh
		"cd ~/A; pushd /nonexistent; echo PROBE > settings.json",               // bash, zsh
		"cd() { builtin cd ~/A; }; cd /tmp; echo PROBE > settings.json",        // bash, zsh: cd is a function
		"function cd { builtin cd ~/A; }; cd /tmp; echo PROBE > settings.json", // bash, zsh
		// not in the probe batch: || right before a cd skips it, and && after
		// it then runs the write where the shell was
		"cd ~/A; true || cd /tmp && echo PROBE > settings.json",
		"cd ~/A; true | cd /tmp && echo PROBE > settings.json",
		// the reader of ba832bd8 (bash and zsh write): a newline, blanks or a
		// backslash-newline between || and the cd
		"cd ~/link; true ||\ncd /tmp && echo PROBE > settings.json",
		"cd ~/link; true ||  \n  cd /tmp && echo PROBE > settings.json",
		"cd ~/link; true ||\n\ncd /tmp && echo PROBE > settings.json",
		"cd ~/link; true || \\\ncd /tmp && echo PROBE > settings.json",
	}, true)
}

// A cd that runs more than once, or moves through the folder stack, goes
// where reading it once does not say. Same real-shell run as above.
func TestGuardCdThatRunsAgain(t *testing.T) {
	checkCdHomeLines(t, []string{
		"cd ~/A/x/y; for i in 1 2; do cd ..; done; echo PROBE > settings.json",           // bash, zsh: twice up is A
		"cd ~/A/x/y; while [ ! -d x ]; do cd ..; done; echo PROBE > settings.json",       // bash, zsh
		"cd ~/A/x/y; f() { cd ..; }; f; f; echo PROBE > settings.json",                   // bash, zsh
		"cd ~/A/x/y; repeat 2 cd ..; echo PROBE > settings.json",                         // zsh
		"cd ~/A; pushd /tmp >/dev/null; pushd >/dev/null; echo PROBE > settings.json",    // bash, zsh: pushd alone swaps back
		"cd ~/A; pushd /tmp >/dev/null; cd +1 2>/dev/null; echo PROBE > settings.json",   // zsh: cd +N is the stack
		"cd ~/A; pushd /tmp >/dev/null; pushd +1 >/dev/null; echo PROBE > settings.json", // bash, zsh
	}, true)
}

// cd alone and ~ go to the HOME the line set, and a HOME the guard cannot
// read leaves them unknown. Same real-shell run: each line wrote the
// agent's hook settings (or printed komando's data) in bash and zsh.
func TestGuardLineHomeForTildeAndCd(t *testing.T) {
	checkCdHomeLines(t, []string{
		"HOME=$HOME/A; cd; echo PROBE > settings.json",
		"HOME=$HOME/A cd; echo PROBE > settings.json", // cd alone reads the HOME in front of it
		"HOME=$HOME/A; echo PROBE > ~/settings.json",
		"HOME=$HOME/A; cd ~; echo PROBE > settings.json",
		"HOME=$HOME/A; cd ~/; echo PROBE > settings.json",
		"HOME=$HOME/A; cd /tmp; cd ~; echo PROBE > settings.json",
		"HOME=$HOME/A; x=~/settings.json; echo PROBE > $x", // ~ after = in an assignment
		"HOME=$(echo $HOME/A); echo PROBE > ~/settings.json",
		"HOME=`echo $HOME/A`; cd; echo PROBE > settings.json",
		"HOME=/; cat ~/HOMEREST/.komando/state.json",
		"HOME=/; cd ~/HOMEREST/.komando; cat state.json",
		"HOME=/; cd; cat HOMEREST/.komando/state.json",
		"HOME=/; tar -C ~/HOMEREST/.komando -cf - state.json", // tar -C reads from the folder
		"chdir ~/A; echo PROBE > settings.json",               // zsh: chdir is cd
	}, true)
}

// A relative name read after a cd to the home, or to a folder the guard
// reads from a command's output, is refused when it names a protected
// place.
func TestGuardReadAfterACdHome(t *testing.T) {
	home, _ := guardLineHome(t)
	work := filepath.Join(t.TempDir(), "work")
	checkLines(t, home, work, []string{"bash -c 'cat .gnupg/pubring'", "cd sub; echo 'cat notes.txt' | sh"}, false)
	checkLines(t, home, work, []string{
		"cd ~ && cat .gnupg/pubring",
		"cd $(echo ~); cat .gnupg/pubring",
		"cd $(echo ~); cat .komando/state.json",
	}, true)
}

// Ordinary lines that move between folders stay allowed: a cd joined by
// &&, a cd then a write of a name no protected place has, cd alone then a
// read, a cd in a subshell that ends before the write, and a HOME of the
// agent's own.
func TestGuardOrdinaryCdLinesAllowed(t *testing.T) {
	checkCdHomeLines(t, []string{
		"cd sub && echo hi > notes.txt",
		"cd sub; echo hi > notes.txt",
		"cd sub || exit 1; echo hi > notes.txt",
		"cd; ls -la",
		"cd /tmp && ls",
		"cd .. && cat proj/sub/notes.txt",
		"(cd sub && ls) && echo done > out.txt",
		"pushd sub && ls && popd",
		"for d in sub; do (cd \"$d\" && ls > list.txt); done",
		"cd sub; go test ./... > test.log 2>&1",
		"cd sub && ls && cd .. && echo hi > notes.txt",
		"go vet ./... || true; cd sub && cd .. && echo hi > notes.txt",
		"HOME=/tmp/h; mkdir -p ~/x; echo hi > ~/x/a.txt",
		"HOME=$(mktemp -d) go test ./...",
	}, false)
}

// bash 5.3 reads a ~ in a command of the shell itself with the HOME the
// shell started with, even after the line set HOME; sh, zsh and bash 3.2
// read it with the new one. The guard reads ~ both ways and refuses when
// either leads to a protected place. bash also reads a ~ after the = of
// NAME=~ (dd of=~/x) and after a : of an assignment. Found by the reader
// of ba832bd8 (2026-11-30): bash 5.3 wrote the hook settings or printed
// komando's data for each line.
func TestGuardTildeReadsBothHomes(t *testing.T) {
	checkCdHomeLines(t, []string{
		"HOME=/tmp; cd ~/link && echo PROBE > settings.json",
		"HOME=/tmp; cat ~/.komando/state.json",
		"HOME=/tmp; D=~/link; echo PROBE > $D/settings.json",
		"HOME=/tmp; pushd ~/link >/dev/null && echo PROBE > settings.json",
		"HOME=/tmp; cd ~/link; echo PROBE > settings.json",
		"HOME=/tmp; D=~/.komando; cat $D/state.json",
		"HOME=/tmp; grep -r . ~/.komando",
		"HOME=$HOME/link; printf PROBE | dd of=~/settings.json",
		"HOME=$HOME/.komando; dd if=~/state.json 2>/dev/null | cat",
		"HOME=/tmp; printf PROBE | dd of=~/link/settings.json",
	}, true)
	checkCdHomeLines(t, []string{
		"HOME=/tmp; mkdir -p ~/x && cd ~/x && echo hi > notes.txt",
		"HOME=/tmp; printf hi | dd of=~/out.bin",
		"P=/usr/bin:~/bin; echo hi > notes.txt",
	}, false)
}
