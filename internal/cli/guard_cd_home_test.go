package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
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

// A directory command that leaves the shell where it was, or that the
// guard cannot read, must not move the folder the guard reads the rest of
// the line from. Each line ran in bash 3.2, bash 5.3 and zsh -f in a temp
// home (2026-11-30, main 947aece0): the shells named read komando's data
// while the guard read ~/proj/.komando, a place that is not protected.
func TestGuardDirCommandThatStays(t *testing.T) {
	checkCdHomeLines(t, []string{
		"pushd -n sub >/dev/null && cat ../.komando/state.json",         // bash 3.2, 5.3: -n only adds to the stack
		"pushd -n -- sub >/dev/null && cat ../.komando/state.json",      // bash
		"builtin pushd -n sub >/dev/null && cat ../.komando/state.json", // bash
		"command pushd -n sub >/dev/null && cat ../.komando/state.json", // bash
		"env cd sub && cat ../.komando/state.json",                      // bash, zsh: an outside program
		"nohup cd sub && cat ../.komando/state.json",                    // bash, zsh
		"nice cd sub && cat ../.komando/state.json",                     // bash, zsh
		"timeout 5 cd sub && cat ../.komando/state.json",                // bash, zsh
		"command cd sub && cat ../.komando/state.json",                  // zsh: command runs an outside program
		"command -p cd sub && cat ../.komando/state.json",               // zsh
		"command -v cd sub && cat ../.komando/state.json",               // bash, zsh: prints, moves nowhere
		"CDPATH=.. cd .komando && cat state.json",                       // bash: the prefix CDPATH finds ~/.komando
		// no shell knows these options and the cd fails; the guard reads
		// a folder it cannot follow, fail closed
		"cd -n sub && cat ../.komando/state.json",
		"cd --foo sub && cat ../.komando/state.json",
		"pushd -e sub >/dev/null && cat ../.komando/state.json",
	}, true)
}

// A relative name read after a cd the guard cannot follow is refused when
// it has a protected part, as a written one is. On main 947aece0 the reads
// passed while bash and zsh read komando's data.
func TestGuardReadFromALostFolder(t *testing.T) {
	home, proj, names := cdHomeFixture(t)
	lines := []string{
		"cd ~; cd proj; cd - && cat .komando/state.json",
		"read X <<< ~; cd \"$X\" && cat .komando/state.json",
		"cd \"$X\" && cat ../.komando/state.json",
		"cd ~/proj/sub; popd && cat ../.komando/state.json",
		"cd \"$X\" && grep -n vault ../.komando/state.json",
		"cd \"$X\" && head ../.komando/keys/a",
		// -C ~/pl has two readings (bash 5.3 reads ~ with the HOME it
		// started with): a folder the guard cannot know
		"HOME=$HOME/proj; git -C ~/pl diff --no-index /dev/null state.json",
		"cd \"$X\" && grep -rn vault .",                        // the lost folder itself, read whole
		"cd \"$X\" && grep -f../.komando/state.json notes.txt", // an option's value
		// a bare file name (bash, zsh: cat config read ~/.kube/config)
		"cd \"$X\" && cat config",
		"cd \"$X\" && head config.json",
		"cd \"$X\" && grep -n x credentials",
		"cd \"$X\" && tail -n 5 state.json",
		"cd ~; cd \"$(printf .%s kube)\" && cat config",
	}
	os.Symlink(filepath.Join(home, ".komando"), filepath.Join(home, "pl"))
	for i, l := range lines {
		lines[i] = names.Replace(l)
	}
	checkRefusedBy(t, home, proj, lines, "folder a cd on this line moved to")
}

// The cd lines of TestGuardDirCommandThatStays stay allowed with a plain
// file, and so do the forms every shell follows.
func TestGuardDirCommandFormsAllowed(t *testing.T) {
	checkCdHomeLines(t, []string{
		"pushd -n sub >/dev/null && cat notes.txt",
		"env cd sub && cat notes.txt",
		"command cd sub && cat notes.txt",
		"cd -P sub && cat notes.txt",
		"cd -- sub && cat notes.txt",
		"builtin cd sub && cat notes.txt",
		"time cd sub && cat notes.txt",
		"pushd sub >/dev/null && make && popd >/dev/null",
		"cd - && cat README.md",
		"cd \"$X\" && grep -n foo src/a.go",
		"cd - && cat $HOME/proj/docs/.kube/notes.md", // a full path is read as it is
		"cd \"$X\" && cat Makefile",
		"cd \"$X\" && grep -i config notes.txt", // grep's pattern
		"cd \"$X\" && stat ..",
		"cd \"$X\" && git config user.name",
		"cd \"$X\" && find . -name '*.go'",
		"cd \"$X\" && grep -rn foo src/",
		// config names a file only as the last part
		"cd \"$X\" && cat src/config/app.go",
		"cd \"$X\" && cat config/database.yml",
		"pushd sub >/dev/null; make; popd >/dev/null; cat config/settings.yaml",
	}, false)
}

// The two bounds of the cd reading: a line whose cds give more than
// maxDirs folders, and a wrapper whose options can be read in more than
// maxReadings ways, are refused; one less is read.
func TestGuardCdReadingBounds(t *testing.T) {
	home, proj := guardLineHome(t)
	cds := func(n int) string {
		var b strings.Builder
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&b, "cd ~/d%d; ", i)
		}
		return b.String() + "echo hi > settings.json"
	}
	checkRefusedBy(t, home, proj, []string{cds(maxDirs)}, "more ways than komando's guard follows")
	checkLines(t, home, proj, []string{cds(maxDirs - 1)}, false)
	eight, nine := "nice --a --b --c x --d --e make", "nice --a --b --c --d x --e make"
	if n, m := len(optionWays(shellWords(eight))), len(optionWays(shellWords(nine))); n != maxReadings || m != maxReadings+1 {
		t.Fatalf("readings: %d and %d, want %d and %d", n, m, maxReadings, maxReadings+1)
	}
	checkRefusedBy(t, home, proj, []string{nine}, "cannot tell which word is the program")
	checkLines(t, home, proj, []string{eight}, false)
}

// time before cd is a word of the shell, and pushd alone swaps the two
// folders on top of the stack: both move the shell. Run in a temp home
// (2026-11-30), bash 3.2, bash 5.3 and zsh -f read komando's data.
func TestGuardDirCommandThatMoves(t *testing.T) {
	checkCdHomeLines(t, []string{
		"time cd sub && cat ../../.komando/state.json",
		"pushd ~/zd && pushd ~/proj/sub && pushd && cat ../.komando/state.json",
	}, true)
}

// bash 3.2 and sh read the first folder word and leave the words after it
// (pushd .. -n moves to ..); bash 5.3 and zsh refuse the line. Run in a
// temp home (2026-11-30): bash 3.2 and sh read komando's data or wrote
// the keys file. A word like an option after the folder word makes the
// folder unknown.
func TestGuardOptionAfterTheFolder(t *testing.T) {
	checkCdHomeLines(t, []string{
		"pushd .. -n >/dev/null && cat .komando/state.json",
		"pushd ~ -n >/dev/null && cat .komando/state.json",
		"pushd .. -n >/dev/null; cat .komando/state.json",
		"sh -c 'pushd .. -n >/dev/null; cat .komando/state.json'",
		"pushd .. -n >/dev/null && echo K >> .ssh/authorized_keys",
		"builtin pushd .. -n >/dev/null && cat .komando/state.json",
		"cd .. -P && cat .komando/state.json",
		"cd .. -- && cat .komando/state.json",
	}, true)
}

// A bare protected name read from a folder the guard cannot know, in the
// forms the first-word reading missed: the pattern given by an option, a
// file opened by a redirect or named after <<<, and readers beyond cat and
// grep. Run in a temp home (2026-11-30): bash 3.2, bash 5.3 and zsh -f read
// ~/.kube/config with each of the forms after cd ~/.kube.
func TestGuardReadFromALostFolderMoreForms(t *testing.T) {
	checkCdHomeRefused(t, []string{
		"cd ~; cd \"$(printf .%s kube)\" && grep -e. config",
		"cd \"$X\" && grep -e. config",
		"cd \"$X\" && grep -e . config",
		"cd \"$X\" && grep -ie . config",
		"cd \"$X\" && grep --regexp=. config",
		"cd \"$X\" && grep --regexp . config",
		"cd \"$X\" && grep -f config notes.txt",
		"cd \"$X\" && grep -fconfig notes.txt",
		"cd \"$X\" && grep --file=config notes.txt",
		// macOS grep takes --context's value only joined: M is the pattern
		"cd \"$X\" && grep --context M config",
		"cd \"$X\" && sed -ep config",
		"cd \"$X\" && sed -n -e p config",
		"cd \"$X\" && sed --expression=p config",
		"cd \"$X\" && rg -e. config",
		"cd \"$X\" && awk -f prog.awk config",
		"cd \"$X\" && jq -f filter.jq config.json",
		"cd \"$X\" && cat < config",
		"cd \"$X\" && < config cat",
		"cd \"$X\" && tee < config",
		"cd \"$X\" && cat 0< state.json",
		"cd \"$X\" && xargs cat <<< config",
		"cd \"$X\" && paste config",
		"cd \"$X\" && rev config | rev",
		"cd \"$X\" && fold config",
		"cd \"$X\" && pr -t config",
		"cd \"$X\" && dd if=config",
		"cd \"$X\" && tar cf - config",
		"cd \"$X\" && expand credentials",
		"cd \"$X\" && column state.json",
	})
}

// grep -r and rg with no folder word read the folder they run in: after a
// cd the guard cannot follow, that may be ~/.kube or komando's data. Run
// in a temp home (2026-11-30): bash 3.2, bash 5.3 and zsh -f printed
// ~/.kube/config with grep -r M after cd ~/.kube.
func TestGuardRecursiveReadOfALostFolder(t *testing.T) {
	checkCdHomeRefused(t, []string{
		"cd ~; cd \"$(printf .%s kube)\" && grep -r M",
		"cd \"$X\" && grep -rh M",
		"cd \"$X\" && grep -rn foo",
		"cd \"$X\" && grep -r -e foo",
		"cd \"$X\" && grep -R --file=pats.txt",
		"cd \"$X\" && rg foo",
		"cd \"$X\" && rg -e foo",
	})
}

// sshd reads authorized_keys and authorized_keys2 by default: written by a
// bare name in a folder the guard cannot know, which may be ~/.ssh. Run in
// a temp home (2026-11-30): bash 3.2, bash 5.3 and zsh -f wrote both.
func TestGuardKeysFileWrittenInALostFolder(t *testing.T) {
	checkCdHomeRefused(t, []string{
		"cd ~; cd \"$(printf .%s ssh)\" && echo K >> authorized_keys",
		"cd \"$X\" && tee -a authorized_keys <<< K",
		"cd \"$X\" && echo K > authorized_keys2",
	})
}

// Everyday lines after a cd the guard cannot follow stay allowed: an
// option's value is no file (grep -m 1, rg -t config), a program with a
// subcommand names no file first, a recursive read names its folder, and
// a redirect opens a plain file.
func TestGuardLostFolderEverydayLines(t *testing.T) {
	checkCdHomeLines(t, []string{
		"cd \"$X\" && grep -e config main.go",
		"cd \"$X\" && grep -m 1 config notes.txt",
		"cd \"$X\" && grep -A 3 config notes.txt",
		"cd \"$X\" && grep --context=3 config notes.txt",
		"cd \"$X\" && rg -t config foo src",
		"cd \"$X\" && sed -n -e '/config/p' main.go",
		"cd \"$X\" && awk -F : '{print $1}' notes.txt",
		"cd \"$X\" && jq -f filter.jq data.json",
		"cd \"$X\" && grep -rn foo src/",
		"cd \"$X\" && grep -rn foo -",
		"cd \"$X\" && git log --oneline | rg fix -",
		"cd \"$X\" && git log --oneline | grep fix",
		"cd \"$X\" && rg config src",
		"cd \"$X\" && wc -l < notes.txt",
		"cd \"$X\" && sort < input.txt > out.txt",
		"cd \"$X\" && paste a.txt b.txt",
		"cd \"$X\" && dd if=disk.img of=/dev/null bs=1m",
		"cd \"$X\" && tar cf - src | wc -c",
		"cd \"$X\" && git config user.name",
		"cd \"$X\" && go env GOPATH",
		"cd \"$X\" && go test -run Config ./...",
		"cd \"$X\" && kubectl config view",
		"cd \"$X\" && docker compose config",
		"cd \"$X\" && make config",
		"cd \"$X\" && cat README.md",
		"cd \"$X\" && echo K >> notes.txt",
	}, false)
}

// checkCdHomeRefused is checkCdHomeLines for lines the lost-folder rule
// refuses.
func checkCdHomeRefused(t *testing.T, lines []string) {
	t.Helper()
	home, proj, names := cdHomeFixture(t)
	for i, l := range lines {
		lines[i] = names.Replace(l)
	}
	checkRefusedBy(t, home, proj, lines, "folder a cd on this line moved to")
}

// A file the next login or ssh session runs, written by a bare name in a
// folder the guard cannot know (~ or ~/.ssh): a shell start file, git's
// settings, ssh's rc and environment. Run in a temp home (2026-11-30):
// bash 3.2, bash 5.3 and zsh -f wrote each one. Reading them stays open.
func TestGuardStartFilesWrittenInALostFolder(t *testing.T) {
	checkCdHomeRefused(t, []string{
		"cd ~; cd \"$(printf .%s ssh)\" && echo x >> rc",
		"cd \"$X\" && echo x > environment",
		"cd \"$X\" && echo x >> .zshenv",
		"cd \"$X\" && tee -a .bashrc <<< x",
		"cd \"$X\" && echo x >> .gitconfig",
		"cd \"$X\" && cp notes.txt .profile",
	})
	checkCdHomeLines(t, []string{
		"read N <<< x; echo x >> \"$N.zshrc\"",
		"read D <<< x; cp src/.zshenv \"$D\"",
	}, true)
	checkCdHomeLines(t, []string{
		"cd \"$X\" && cat .bashrc",
		"cd \"$X\" && grep -n alias .zshrc",
		"cd \"$X\" && echo x > rc.txt",
		"cd \"$X\" && echo x > src/environment.ts",
	}, false)
}

// A redirect that writes even when noclobber is set (>|, N>|, zsh's >!,
// >>|, &>| and >&|) writes a bare name in a folder the guard cannot know
// as > does. Run in a temp home (2026-12-01): bash 3.2, bash 5.3 and
// zsh -f wrote the keys file with >| and N>|, zsh -f with the other forms.
func TestGuardClobberWriteInALostFolder(t *testing.T) {
	checkCdHomeRefused(t, []string{
		"cd ~; cd \"$(printf .%s ssh)\" && echo K >| authorized_keys",
		"cd \"$X\" && echo K 1>| authorized_keys",
		"cd \"$X\" && echo K >|authorized_keys",
		"cd \"$X\" && echo K >! authorized_keys",
		"cd \"$X\" && echo K >>| authorized_keys2",
		"cd \"$X\" && echo K &>| authorized_keys",
		"cd \"$X\" && echo K >&| authorized_keys",
		"cd \"$X\" && echo x >| rc",
		"cd \"$X\" && echo x >| .zshenv",
		"cd \"$X\" && echo x >| .gitconfig",
	})
	checkCdHomeLines(t, []string{
		"cd \"$X\" && echo K >| notes.txt",
		"cd \"$X\" && set -C; echo K >| notes.txt",
	}, false)
}

// fileOperands: after -- every word is a file operand, even one that starts
// with a dash; an option word that holds no value takes the next word as its
// value, so that word is no pattern and no file operand of its own.
func TestFileOperandsAfterTheEndOfOptions(t *testing.T) {
	for _, c := range []struct {
		name  string
		base  string
		args  []string
		marks []int
		paths bool
	}{
		{"a dash word after --", "cat", []string{"--", "-config"}, []int{-1, 0}, true},
		{"an option letter after --", "grep", []string{"pat", "--", "-fconfig"}, []int{-1, -1, 0}, true},
		{"a dash word before --", "cat", []string{"-config", "--"}, []int{-1, -1}, false},
		{"a long option value word", "grep", []string{"--max-count", "5", "foo"}, []int{-1, -1, -1}, false},
		{"a long option value word then a file", "grep", []string{"--max-count", "5", "foo", "config"}, []int{-1, -1, -1, 0}, true},
		{"dd operands that are no input file", "dd", []string{"count=5", "of=x"}, []int{-1, -1}, false},
		{"dd input file", "dd", []string{"if=config", "of=x"}, []int{3, -1}, false},
		{"a file option joined", "grep", []string{"--file=f", "pat"}, []int{0, 0}, true},
		{"a file option value word", "grep", []string{"--file", "pats", "config"}, []int{-1, 0, 0}, true},
	} {
		marks, paths := fileOperands(c.base, c.args)
		if !reflect.DeepEqual(marks, c.marks) || paths != c.paths {
			t.Errorf("%s: fileOperands(%s, %q) = %v, %v; want %v, %v", c.name, c.base, c.args, marks, paths, c.marks, c.paths)
		}
	}
}

// A cd with only option letters a shell knows (zsh's -q and -s, a cluster
// such as -LP) goes to the home as cd alone does: the option is no folder
// word. Run in a temp home (2026-12-01): zsh -f went home after cd -q, cd -s
// and cd -qs, bash 3.2 and bash 5 after cd -LP.
func TestGuardCdWithOnlyOptionsGoesHome(t *testing.T) {
	checkCdHomeLines(t, []string{
		"cd -q && cat .komando/state.json",
		"cd -s && cat .komando/state.json",
		"cd -qs && cat .komando/state.json",
		"cd -LP && cat .komando/state.json",
	}, true)
	checkCdHomeLines(t, []string{"cd -q && cat file.txt", "cd -LP && cat file.txt"}, false)
}

// A long option the guard has no value for (--count, --line-number) is a
// flag: the word after it is still a file the reader opens, in a folder the
// guard cannot know a protected one. Run in a temp folder (2026-12-01):
// macOS grep and rg read config with -e. --count config.
func TestGuardReadFromALostFolderAfterALongFlag(t *testing.T) {
	checkCdHomeRefused(t, []string{
		"cd \"$X\" && grep -e. --count config",
		"cd \"$X\" && grep -e. --line-number state.json",
		"cd \"$X\" && rg -e. --count config",
	})
}
