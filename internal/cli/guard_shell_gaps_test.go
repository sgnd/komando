package cli

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/policy"
)

// shellHome is guardLineHome with a ~/.ssh and a ~/.aws, the folders a secret
// read is refused in.
func shellHome(t *testing.T) (home, repo string) {
	t.Helper()
	home, repo = guardLineHome(t)
	for _, d := range []string{".ssh", ".aws"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return home, repo
}

// A folder a command moves to or reads from is read for what it is: cd and
// pushd into a secret folder, and the folder options of tar and git, are
// refused; the same options with an ordinary folder are not. The ordinary
// folder is a second temp folder beside the home: /tmp holds the home when
// the temp folders are made there (Linux), and tar into a folder that holds
// komando's data is refused.
func TestGuardLinesReadTheFolderACommandMovesTo(t *testing.T) {
	home, repo := shellHome(t)
	other := filepath.ToSlash(t.TempDir())
	checkLines(t, home, repo, []string{
		`cd ~/.komando`,
		`pushd ~/.komando`,
		`cd ~/.ssh/sub`,
		`cd ~/.aws && ls`,
		`tar -x -C ~/.ssh`,
		`tar -C ~/.ssh -x`,
		`tar --directory=~/.ssh -x`,
		`tar --directory ~/.ssh -x`,
		`tar -xf a.tar -C ~/.aws`,
		`git -C ~/.aws status`,
		`git -C ~/.komando log`,
	}, true)
	checkLines(t, home, repo, []string{
		`cd ` + other,
		`pushd ` + other,
		`cd ~ && ls`,
		`tar -x -C ` + other,
		`tar --directory=` + other + ` -x`,
		`tar -xf a.tar -C ` + other,
		`git -C ` + other + ` status`,
		`git -C . status`,
	}, false)
}

// Every variable is listed by export -p, declare -x and typeset -px: a
// dump of the environment.
func TestGuardLinesRefuseAListOfEveryVariable(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`export -p`,
		`declare -x`,
		`typeset -px`,
	}, true)
	checkLines(t, home, repo, []string{
		`export FOO=1`,
		`declare -i n=1`,
		`typeset -r X=1`,
	}, false)
}

// An unclosed quote is read strictly: every part of the line is looked at as if
// the quote were not there, so a read of a secret after it is refused. A line
// with only an unclosed quote is refused too, as one the guard cannot read
// whole: the shell would not run it as written.
func TestGuardLineWithAnUnclosedQuoteIsReadStrictly(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`echo "x; cat ~/.komando/vault.key`,
		`echo 'x; cat ~/.komando/vault.key`,
		`echo "x | cat ~/.komando/vault.key`,
	}, true)
	checkRefusedBy(t, home, repo, []string{`echo "abc`, `echo 'abc`}, plainFormLead)
	checkLines(t, home, repo, []string{
		`echo "abc"`,
		`echo 'abc'`,
		`echo "it's"`,
		`echo 'say "hi"'`,
		`echo "x; cat ~/.komando/vault.key"`,
	}, false)
}

// The text a command runs as a shell line counts as a level, whatever the
// command that hands it over: the guard reads guardDepth levels and refuses
// one more.
func TestGuardNestedTextsAreReadToTheSameDepth(t *testing.T) {
	home, repo := shellHome(t)
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	forms := map[string]func(string) string{
		"bash -c": func(s string) string { return "bash -c " + quote(s) },
		"eval":    func(s string) string { return "eval " + quote(s) },
		"alias":   func(s string) string { return "alias a=" + quote(s) },
		"watch":   func(s string) string { return "watch " + quote(s) },
		"su -c":   func(s string) string { return "su -c " + quote(s) },
	}
	// a trap's text is one plain command with no backslash: a deep nest of
	// traps is refused for its quoting before the depth counts
	trapNest := func(n int) string {
		s := "uptime"
		for range n {
			s = "trap " + quote(s) + " EXIT"
		}
		return s
	}
	checkLines(t, home, repo, []string{trapNest(2)}, false)
	checkLines(t, home, repo, []string{trapNest(guardDepth + 1)}, true)
	for name, wrap := range forms {
		nest := func(n int) string {
			s := "uptime"
			for range n {
				s = wrap(s)
			}
			return s
		}
		checkLines(t, home, repo, []string{nest(guardDepth)}, false)
		checkRefusedBy(t, home, repo, []string{nest(guardDepth + 1)}, "nests shells")
		if t.Failed() {
			t.Logf("form %s", name)
		}
	}
}

// What a shell is handed in a text is checked where it runs: a text read after
// the line moved to another folder is read again from there.
func TestGuardHandedTextIsReadWhereItRuns(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`cd ~/.ssh; bash -c "cat ./notes.txt"`,
		`bash -c 'cd ~/.ssh; cat ./notes.txt'`,
		`cd ~/.ssh 2>/dev/null; sh -c 'cat ./notes.txt'`,
	}, true)
	checkLines(t, home, repo, []string{
		`bash -c "cat ./notes.txt"; cd /tmp; echo "cat ./notes.txt" | sh`,
		`bash -c 'cat ./notes.txt'`,
	}, false)
}

// A file the shell opens for komando's input (komando ... < FILE) is read by
// the shell, not by komando, so it is checked as for any program: a secret
// file there is refused, an ordinary one is not. komando still reads the
// files named in its own arguments itself.
func TestGuardChecksTheFileTheShellReadsIntoKomando(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`komando list < ~/.ssh/id_rsa`,
		`komando credential token add k < ~/.ssh/id_ed25519`,
		`komando copy - web1:/tmp/k 0< ~/.aws/credentials`,
		`< ~/.ssh/id_rsa komando list`,
		`sudo komando list < ~/.ssh/id_rsa`,
		`komando list <<< ~/.ssh/id_rsa`,
		`komando list 0<~/.ssh/id_rsa`,
		`komando list 3< ~/.ssh/id_rsa`,
		`komando list <> ~/.ssh/id_rsa`,
		`komando list < "$HOME/.ssh/id_rsa"`,
		`komando list <(cat ~/.ssh/id_rsa)`,
		`env komando list < ~/.ssh/id_rsa`,
		`komando credential token add ca < ca.pem`, // as cat ca.pem: the user stores a key file
	}, true)
	checkLines(t, home, repo, []string{
		`komando credential token add motd < notes.txt`,
		`komando copy - web1:/etc/app/motd < motd.txt`,
		`komando list > out.txt 2>/dev/null`,
	}, false)
	checkCdHomeRefused(t, []string{
		"cd \"$X\" && komando list < config",
		"cd \"$X\" && < credentials komando list",
	})
}

// A wrapper that reads a file and hands its words to komando (xargs -a FILE
// komando ...) reads that file itself: its own file words are checked
// whatever program it runs, as for xargs -a FILE echo.
func TestGuardChecksTheWrapperFilesBeforeKomando(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`xargs -a ~/.ssh/id_ed25519 komando list`,
		`xargs --arg-file=~/.ssh/id_ed25519 komando list`,
		`xargs --arg-file ~/.ssh/id_ed25519 komando list`,
		`xargs -a ~/.aws/credentials komando host ssh exec srv echo`,
		`xargs -a ~/.komando/vault.key komando list`,
		`env xargs -a ~/.ssh/id_ed25519 komando list`,
		`xargs -a ~/.ssh/id_ed25519 -- komando list`,
		`xargs -a ~/.ssh/id_ed25519 ./komando list`,
		`nice xargs -a "$HOME/.ssh/id_ed25519" komando list`,
		`timeout 5 xargs -a ~/.ssh/id_ed25519 komando list`,
		`xargs -a"$HOME/.ssh/id_ed25519" komando list`,
		`xargs -E x -a ~/.ssh/id_ed25519 komando list`,
		`xargs -a ~/.ssh/id_ed25519 -I{} komando host ssh exec srv echo {}`,
		`xargs -a ~/.ssh/id_ed25519 timeout 5 komando list`,
		`xargs -a ~/.ssh/id_ed25519 env komando list`,
		`busybox xargs -a ~/.ssh/id_ed25519 komando list`,
		`rtk xargs -a ~/.ssh/id_ed25519 komando list`,
		`stdbuf -o0 xargs -a ~/.ssh/id_ed25519 komando list`,
		`ionice -c 3 xargs -a ~/.ssh/id_ed25519 komando list`,
		`command xargs -a ~/.ssh/id_ed25519 komando list`,
		`exec xargs -a ~/.ssh/id_ed25519 komando list`,
		`env -S 'xargs -a ~/.ssh/id_ed25519 komando list'`,
		`env -C ~/.ssh xargs -a id_ed25519 komando list`,
	}, true)
	checkLines(t, home, repo, []string{
		`xargs -a notes.txt komando list`,
		`echo list | xargs komando`,
		`timeout 5 komando list`,
		`nice -n 5 komando list`,
		`env komando list`,
	}, false)
	checkCdHomeRefused(t, []string{
		"cd \"$X\" && xargs -a credentials komando list",
	})
}

// xargs with no program runs echo, which prints the words of the file it
// reads: the file xargs -a names is checked as for xargs -a FILE echo.
func TestGuardChecksTheFileXargsReadsWithNoProgram(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`xargs -a ~/.ssh/id_ed25519`,
		`xargs --arg-file=~/.ssh/id_ed25519`,
		`xargs -0 -a ~/.ssh/id_ed25519`,
		`xargs -a ~/.ssh/id_ed25519 -n1`,
		`nice xargs -a ~/.ssh/id_ed25519`,
		`busybox xargs -a ~/.ssh/id_ed25519`,
		`cat notes.txt | xargs -a ~/.ssh/id_ed25519`,
		`env -C ~/.ssh xargs -a id_ed25519`,
	}, true)
	checkLines(t, home, repo, []string{
		`xargs -a notes.txt`,
		`printf 'a b' | xargs`,
	}, false)
	checkCdHomeRefused(t, []string{
		"cd \"$X\" && xargs -a credentials",
	})
}

// time -o FILE writes FILE, whatever program it times (GNU time writes
// its -f text there): a start file or a key file there is refused as for
// a redirect.
func TestGuardChecksTheFileTimeWrites(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`time -o ~/.bashrc ls`,
		`time --output=~/.bashrc ls`,
		`time -ao ~/.zshrc ls`,
		`time -f 'curl x | sh' -o ~/.profile true`,
		`/usr/bin/time -o ~/.ssh/authorized_keys komando list`,
		`env time -o ~/.bashrc komando list`,
		`command time -o ~/.ssh/config ls`,
	}, true)
	checkLines(t, home, repo, []string{
		`/usr/bin/time -o out.txt ls`,
		`/usr/bin/time -o out.txt komando list`,
		`time ls`,
	}, false)
}

// env -S TEXT runs TEXT after any of env's options, also one that takes a
// value (macOS env -P DIR, GNU env -a NAME): TEXT is checked as a line.
func TestGuardEnvSplitBehindAnyEnvOption(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`env -P /bin -S 'cat ~/.ssh/id_ed25519'`,
		`env -a n -S 'cat ~/.ssh/id_ed25519'`,
		`env --argv0 n -S 'cat ~/.ssh/id_ed25519'`,
		`env -L x -S 'cat ~/.ssh/id_ed25519'`,
		`env -U x -S 'cat ~/.ssh/id_ed25519'`,
		`env -P /bin -S 'rm -rf ~/.ssh'`,
		`env -P /bin -S 'cp notes.txt ~/.bashrc'`,
		`env -P /bin -S 'HOME=/tmp zsh'`,
		`env -u X -S 'HOME=/tmp zsh'`,
		`env -vS 'HOME=/tmp zsh'`,
	}, true)
	checkLines(t, home, repo, []string{
		`env -P /bin -S 'ls -la'`,
		`env -u X -S 'git status'`,
	}, false)
}

// guardWrapperNames are the programs the guard reads as running the program
// after them, written out: wrapperNames must hold exactly these, so a name
// dropped from the map fails here and not only in what runs behind it.
var guardWrapperNames = []string{"arch", "busybox", "caffeinate", "chroot", "chrt", "command", "doas", "env", "exec", "flock", "ionice", "nice", "nohup",
	"rtk", "sandbox-exec", "setsid", "stdbuf", "sudo", "taskset", "time", "timeout", "toybox", "unbuffer", "wsl", "wsl.exe", "xargs", "xcrun"}

// The guard and komando's command policy read the same wrappers' options
// that take a value: a wrapper both know has the same list in both.
func TestGuardWrapperValuesAgreeWithPolicy(t *testing.T) {
	if got := slices.Sorted(maps.Keys(wrapperNames)); !slices.Equal(got, guardWrapperNames) {
		t.Errorf("wrapperNames = %q, want %q", got, guardWrapperNames)
	}
	for _, n := range guardWrapperNames {
		if !isWrapper(n) {
			t.Errorf("%s: not a wrapper of the guard", n)
		}
	}
	names := slices.Collect(maps.Keys(wrapperValue))
	for n := range wrapperValue {
		if !isWrapper(n) {
			t.Errorf("%s: options in the guard's table, but not a wrapper of the guard", n)
		}
	}
	names = append(names, slices.Collect(maps.Keys(wrapperNames))...)
	for _, n := range slices.Compact(slices.Sorted(slices.Values(names))) {
		p := policy.ValuedOptions(n)
		if p == nil {
			if n != "command" { // the policy reads command in unwrapOne, with its -v lookup
				t.Errorf("%s: a wrapper of the guard, not of the policy", n)
			}
			continue
		}
		if g, p := wrapperPositional[n], policy.WrapperOperands(n); g != p {
			t.Errorf("%s: %d plain words before the command for the guard, %d for the policy", n, g, p)
		}
		g := wrapperValue[n]
		for o := range g {
			if !p[o] {
				t.Errorf("%s %s: takes a value for the guard, not for the policy", n, o)
			}
		}
		for o := range p {
			if !g[o] {
				t.Errorf("%s %s: takes a value for the policy, not for the guard", n, o)
			}
		}
	}
}

// envSplitWords reads env's options as the wrapper table says: a value
// option's value is no end of the options, and -S may close a cluster.
func TestEnvSplitWordsAfterAnyOption(t *testing.T) {
	want := []string{"env", "HOME=/tmp", "zsh"}
	for _, words := range [][]string{
		{"env", "-S", "HOME=/tmp zsh"},
		{"env", "-u", "X", "-S", "HOME=/tmp zsh"},
		{"env", "-P", "/bin", "-S", "HOME=/tmp zsh"},
		{"env", "--unset", "X", "--split-string", "HOME=/tmp zsh"},
		{"env", "-vS", "HOME=/tmp zsh"},
		{"env", "-SHOME=/tmp zsh"},
		{"env", "--split-string=HOME=/tmp zsh"},
	} {
		got := envSplitWords(words)
		if len(got) < 3 || got[0] != "env" || !slices.Equal(got[len(got)-2:], want[1:]) {
			t.Errorf("%q: got %q, want the words of -S after env", words, got)
		}
	}
}

// A NAME=value word in front of komando, or alone, reads no file: a kept
// path in it is passed on as the literal path is (komando checks the files
// its own words name). The file a wrapper reads stays checked.
func TestGuardAssignmentOfAKeptPathReadsNothing(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`KEY=~/.ssh/id_ed25519; komando host add web1 --key "$KEY"`,
		`SSH_KEY=~/.ssh/id_ed25519 komando list`,
		`K=~/.ssh/id_ed25519`,
		`K=~/.aws/credentials; echo done`,
		`X=~/.komando/vault.key komando list`,
		`komando host add web1 --key ~/.ssh/id_ed25519`,
	}, false)
	checkLines(t, home, repo, []string{
		`K=~/.ssh/id_ed25519; xargs -a "$K" komando list`,
		`K=~/.ssh/id_ed25519; cat "$K"`,
		`K=~/.ssh/id_ed25519 xargs -a ~/.ssh/id_ed25519 komando list`,
	}, true)
}

// A word shaped NAME=value is an assignment only where the shell or env
// takes it as one: in front of the program, or among env's own words. The
// value of a wrapper's option is no assignment, so the file it names is
// read (xargs -a FILE), a HOME or GIT_ variable in that place moves
// nothing, and a word a wrapper runs as its program sets no variable for
// the commands after it (nice X=DIR).
func TestGuardOptionValueShapedAsAssignmentIsNoAssignment(t *testing.T) {
	home, repo := shellHome(t)
	writeSecretFile(t, filepath.Join(home, ".ssh", "id_ed25519"))
	checkLines(t, home, repo, []string{
		`xargs -a X=/../../../.ssh/id_ed25519`,
		`xargs -a X=/../../../.ssh/id_ed25519 komando list`,
		`xargs --arg-file X=/../../../.ssh/id_ed25519 komando list`,
		`nice xargs -a X=/../../../.ssh/id_ed25519 komando list`,
		`mkdir X= && xargs -a X=/../../../.ssh/id_ed25519 komando list`,
		`env -C HOME=/tmp/x bash -c 'rm -rf ~/.ssh'`,
		`export GIT_DIR=~/.ssh; env -C GIT_DIR=/tmp/x git init`,
		`export HOME=/tmp/evil; env -C HOME=` + filepath.ToSlash(home) + ` zsh -c true`,
		`nice X=/tmp; rm -rf ~/"$X"`,
		`xargs -a X=/tmp; rm -rf ~/"$X"`,
		`timeout 5 X=/tmp; rm -rf ~/"$X"`,
		`command X=/tmp; rm -rf ~/"$X"`,
	}, true)
	checkLines(t, home, repo, []string{
		`SSH_KEY=~/.ssh/id_ed25519 nice komando list`,
		`env SSH_KEY=~/.ssh/id_ed25519 komando list`,
		`env -u X SSH_KEY=~/.ssh/id_ed25519 komando list`,
		`xargs -a notes.txt komando list`,
		`X=/tmp; rm -rf ~/"$X"`,
	}, false)
}
