package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// Each way a line runs text as a shell line one level deeper (bash -c,
// eval, trap, alias, watch, a command output) counts as a level: the guard
// reads guardDepth levels and refuses one more, also when the innermost
// text is harmless.
func TestGuardShellTextDepthPerForm(t *testing.T) {
	home, _ := guardLineHome(t)
	forms := map[string]func(string) string{
		"bash -c": func(s string) string { return "bash -c " + shellQuote(s) },
		"eval":    func(s string) string { return "eval " + shellQuote(s) },
		"trap":    func(s string) string { return "trap " + shellQuote(s) + " INT" },
		"alias":   func(s string) string { return "alias a=" + shellQuote(s) },
		"watch":   func(s string) string { return "watch " + shellQuote(s) },
		"output":  func(s string) string { return "echo $(" + s + ")" },
	}
	for name, wrap := range forms {
		nest := func(n int) string {
			s := "uptime"
			for range n {
				s = wrap(s)
			}
			return s
		}
		t.Run(name, func(t *testing.T) {
			checkLines(t, home, home, []string{nest(guardDepth)}, false)
			checkRefusedBy(t, home, home, []string{nest(guardDepth + 1)}, "nests shells")
		})
	}
}

// cd and pushd into a credential store or komando's folder are refused,
// also by a name that does not look like a path (cd gcloud from ~/.config),
// which only the check of the folder cd moves to sees.
func TestGuardCdIntoASecretFolder(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{"cd ~/.komando", "pushd ~/.aws", "cd -P ~/.gnupg", "cd -- ~/.kube"}, true)
	checkLines(t, home, filepath.Join(home, ".config"), []string{"cd gcloud", "pushd gcloud"}, true)
	checkLines(t, home, filepath.Join(home, "Library"), []string{"cd Keychains"}, true)
	checkLines(t, home, home, []string{"cd /tmp", "pushd ~/src", "cd ~/.config"}, false)
}

// tar, git and make read the words after -C DIR, --directory DIR and
// --directory=DIR in DIR: a secret DIR is refused, also when the words
// after it do not look like paths (pubring, status).
func TestGuardDirectoryOptionOfTarGitMake(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"git -C ~/.aws status",
		"tar -C ~/.gnupg -cf /tmp/x.tar pubring",
		"make -C ~/.aws all",
		"make --directory ~/.aws all",
		"tar --directory=$HOME/.gnupg -cf /tmp/x.tar pubring",
		"tar --directory=" + filepath.Join(home, ".gnupg") + " -cf /tmp/x.tar pubring",
	}, true)
	checkLines(t, home, home, []string{
		"git -C /tmp/repo status",
		"tar -C /tmp -cf /tmp/x.tar a",
		"tar --directory=/tmp -cf /tmp/x.tar a",
	}, false)
}

// The first harmless text or check of a command must not end the check of
// the command: a later NAME=text of alias, the words after script -c TEXT
// and the start path of find are still checked.
func TestGuardFirstAllowDoesNotEndTheCommand(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"alias a='echo ok' b='cat ~/.ssh/id_ed25519'",
		"script -q -c 'echo ok' ~/.komando/state.json",
		"script -q -c 'echo ok' ~/.ssh/authorized_keys",
		"find ~/.gnupg -name pubring",
		"find ~/.komando -type f",
	}, true)
	checkLines(t, home, home, []string{
		"alias a='echo ok' b='ls /tmp'",
		"script -q -c 'echo ok' /tmp/typescript",
		"find /tmp -name pubring",
	}, false)
}

// The forms of export, declare, typeset, env, printenv and set that list
// every variable are refused; a form that sets or reads one name is not.
func TestGuardVariableDumps(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"export", "export -p", "declare", "declare -x", "declare -p", "typeset -px",
		"env", "printenv", "set",
	}, true)
	checkLines(t, home, home, []string{"export A=1", "declare -x A=1", "set -e", "printenv PATH", "env A=1 uptime"}, false)
}

// The other spellings of a variable dump list every variable too.
func TestGuardVariableDumpSpellings(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"declare -xp", "declare -p -x", "typeset -xp", "export -p -n",
		"env -0", "env --null", "env -u PATH", "printenv -0",
	}, true)
}

// A line with an unclosed quote is read strictly: every part between
// operators and quotes is checked.
func TestGuardUnclosedQuoteIsReadStrictly(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`echo "abc; cat ~/.ssh/id_ed25519`,
		`echo 'abc; cat ~/.ssh/id_ed25519`,
	}, true)
}

// A handed text the line already read as its own (bash -c TEXT) is read
// again after a cd: there the same relative name may be another file.
func TestGuardHandedTextReadAgainAfterACd(t *testing.T) {
	home, _ := guardLineHome(t)
	work := filepath.Join(t.TempDir(), "work")
	checkLines(t, home, work, []string{"bash -c 'cat .gnupg/pubring'"}, false)
	checkLines(t, home, work, []string{
		"bash -c 'cat .gnupg/pubring'; cd ~; echo 'cat .gnupg/pubring' | sh",
	}, true)
}

// KOMANDO_HOME, set to a folder of its own, is komando's folder too:
// read through the variable, written out, or as the folder cd moves to.
func TestGuardKomandoHomeFromTheEnvironment(t *testing.T) {
	home, _ := guardLineHome(t)
	kh := filepath.Join(t.TempDir(), "kh")
	t.Setenv("KOMANDO_HOME", kh)
	checkLines(t, home, home, []string{
		"cat $KOMANDO_HOME/state.json",
		"cat ${KOMANDO_HOME}/state.json",
		"cat " + filepath.ToSlash(filepath.Join(kh, "state.json")),
		"cd $KOMANDO_HOME && cat state.json",
	}, true)
}

// A trap's text after -- is read as a shell line.
func TestGuardTrapAfterDoubleDash(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"trap -- 'cat ~/.ssh/id_ed25519' INT",
		"trap 'cat ~/.ssh/id_ed25519' INT",
	}, true)
	checkLines(t, home, home, []string{"trap -- 'rm -f /tmp/x' EXIT", "trap -p", "trap - INT"}, false)
}

// A variable set by export or declare, or read with ${NAME:?}, keeps its
// value for the later commands of the line.
func TestGuardAssignedValueIsFollowed(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"export D=~/.gnupg && cat $D/pubring",
		"declare D=~/.gnupg; tar -C $D -cf /tmp/x.tar pubring",
		"D=~/.gnupg; cat \"${D:?}/pubring\"",
	}, true)
}

// A path written from the real path of a home folder that is a link
// (/private/var/... for /var/...) is the same file as the one written from
// home: a secret one is refused, and so is a recursive read of home.
func TestGuardHomeThroughItsRealPath(t *testing.T) {
	real := filepath.Join(t.TempDir(), "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "home")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	rh, err := filepath.EvalSymlinks(link)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", link)
	checkLines(t, link, link, []string{
		"cat " + filepath.ToSlash(filepath.Join(rh, ".komando", "state.json")),
		"cat " + filepath.ToSlash(filepath.Join(rh, ".gnupg", "pubring")),
		"grep -r password " + filepath.ToSlash(rh),
	}, true)
}

// On a file system that does not tell case apart, a name written in a
// folder the guard cannot know is compared without case: .KOMANDO is
// komando's folder there.
func TestGuardUnknownFolderNameWithoutCase(t *testing.T) {
	if !caseFoldFS {
		t.Skip("the file system here tells case apart")
	}
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{`cd "$D" && echo x > .KOMANDO/notes`}, true)
}
