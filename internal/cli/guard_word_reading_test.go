package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/testhome"
)

// The agent guard reads each word of a shell line as the shell hands it to
// the program. A ~ or a $ in quotes or after a backslash is text: '~/x' is
// x in a folder named ~ of the working folder, not in the home folder. And
// a .. goes up from where the part before it leads when the program opens
// the path, which a command before it on the same line can change: a link
// made, a folder moved or removed and a link put in its place.

// wordHome makes a home folder with komando's data, an ssh folder, a plain
// folder and a project, and a working folder wd whose entries ~, $HOME,
// ${HOME} and lk are links to the plain folder, d a folder, e a link to a
// folder outside the home and a/b a folder two deep. Unix only: it makes
// symbolic links.
func wordHome(t *testing.T) (home, wd string) {
	t.Helper()
	unixOnly(t, "symbolic links")
	// where the system's temp folder is behind a link (/var on macOS), the
	// guard reads a home folder by its real path, as a real home is
	home = realTemp(t)
	t.Setenv("HOME", home)
	for _, d := range []string{".komando", ".ssh", "plain", "proj/src"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{".komando/store.db", ".ssh/authorized_keys", "notes.txt", "proj/notes.txt"} {
		if err := os.WriteFile(filepath.Join(home, f), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wd = realTemp(t)
	plain := filepath.Join(home, "plain")
	for _, n := range []string{"~", "$HOME", "${HOME}", "lk"} {
		if err := os.Symlink(plain, testhome.Path(t, filepath.Join(wd, n))); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(wd, "e")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"d", "a/b"} {
		if err := os.MkdirAll(filepath.Join(wd, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return home, wd
}

// realTemp is a new temp folder by its real path.
func realTemp(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A ~ or a $HOME the shell hands the program as text names a folder of the
// working folder; with ~ there a link to a plain folder, ~/.. is the home.
func TestGuardQuotedHomeWordIsText(t *testing.T) {
	home, wd := wordHome(t)
	t.Setenv("TILDE_TEXT", "~")
	checkLines(t, home, wd, []string{
		`echo k >> '~/../.ssh/authorized_keys'`,
		`echo k >> "~/../.ssh/authorized_keys"`,
		`echo k >> \~/../.ssh/authorized_keys`,
		`cp x '~/../.ssh/authorized_keys'`,
		`cat '~/../.komando/store.db'`,
		`cat "~/../.komando/store.db"`,
		`cat \~/../.komando/store.db`,
		`cat '~'/../.komando/store.db`,
		`cat $'~'/../.komando/store.db`,
		`cat {'~',d}/../.komando/store.db`,
		`cat < '~/../.komando/store.db'`,
		`cat '$HOME/../.komando/store.db'`,
		`cat \$HOME/../.komando/store.db`,
		`cat "\$HOME/../.komando/store.db"`,
		`cat "$"HOME/../.komando/store.db`,
		`cat '${HOME}/../.komando/store.db'`,
		`echo k >> '$HOME/../.ssh/authorized_keys'`,
		`sh -c "cat '~/../.komando/store.db'"`,
		`eval "cat '~/../.komando/store.db'"`,
		`cd '~' && cat ../.komando/store.db`,
		`cd \~ && cat ../.komando/store.db`,
		`cd '$HOME' && cat ../.komando/store.db`,
		`env -C '~' cat ../.komando/store.db`,
		`find '~/../.ssh' -exec cat {} \;`,
		`p='~/../.komando/store.db'; cat $p`,
		`p="~"; cat $p/../.komando/store.db`,
		`p='$HOME'; cat $p/../.komando/store.db`,
		`cat $e~/../.komando/store.db`,
		// sh and zsh hand of=~/x on as written; bash makes it the home
		`dd if=x of=~/../.ssh/authorized_keys`,
		// a program that does not read ~ itself opens ~/x in the folder ~
		`git diff --output=~/../.ssh/authorized_keys`,
		// a value that starts with ~ is text where the shell puts it
		`cat $TILDE_TEXT/../.komando/store.db`,
	}, true)
	// with ~ a link into the ssh folder, a ~ the shell hands on as written
	// names a file there
	sshLink := realTemp(t)
	if err := os.Symlink(filepath.Join(home, ".ssh"), testhome.Path(t, filepath.Join(sshLink, "~"))); err != nil {
		t.Fatal(err)
	}
	checkLines(t, home, sshLink, []string{`dd if=x of=~/authorized_keys`, `git diff --output=~/authorized_keys`, `echo k >> {'~',x}/authorized_keys`}, true)
}

// A command that prints a ~ or a $ the shell hands it as text (printf '~',
// echo \$HOME) prints that text, and the shell reads no ~ or variable in
// what a command output gives: the word names a folder of the working
// folder, as a quoted ~ does.
func TestGuardPrintedHomeWordIsText(t *testing.T) {
	home, wd := wordHome(t)
	checkLines(t, home, wd, []string{
		`cat $(printf '~')/../.komando/store.db`,
		`cat $(echo '~')/../.komando/store.db`,
		"cat `echo '~'`/../.komando/store.db",
		`cat $(ls -d '~')/../.komando/store.db`,
		`cat $(realpath '~')/../.komando/store.db`,
		`cat $(echo \~)/../.komando/store.db`,
		`cat $(printf '$HOME')/../.komando/store.db`,
		`cat "$(printf '$HOME')"/../.komando/store.db`,
		`cat $(echo \$HOME)/../.komando/store.db`,
		`f() { echo '~'; }; cat $(f)/../.komando/store.db`,
		`echo k >> $(printf '%s' "~")/../.ssh/authorized_keys`,
	}, true)
	checkLines(t, home, wd, []string{`echo "$(printf '~')"`, `cat $(printf '~')/x.txt`, `ls $(echo '~')`}, false)
	// the home folder an output prints is not filled in: the line can set
	// HOME before it, so a file named inside such an output is refused
	checkLines(t, home, filepath.Join(home, "proj"), []string{`cat $(echo ~)/notes.txt`, `cat "$(echo "$HOME")"/notes.txt`, `cat $(printf '%s' ~)/notes.txt`}, true)
}

// The output the guard proves (mktemp's file, date's format) keeps a ~ or $
// the shell hands the program as text: mktemp '~/x.XXXX' makes the file in
// a folder named ~ of the working folder, and date '+~/x' prints ~/x.
func TestGuardProvedOutputKeepsText(t *testing.T) {
	home, wd := wordHome(t)
	for _, prog := range []string{"/usr/bin/mktemp", "/bin/date"} {
		if !runsTrusted(tcl, prog) {
			t.Skipf("the guard proves the output of %s only where it is that program", prog)
		}
	}
	checkLines(t, home, wd, []string{
		`cp /tmp/x $(/usr/bin/mktemp -p '~/../.ssh' kXXXX)`,
		`printf x > $(/usr/bin/mktemp '~/../.config/autostart/xXXXXXX')`,
		`cat $(/bin/date '+~/../.komando/store.db')`,
		`cat $(/bin/date '+$HOME/../.komando/store.db')`,
	}, true)
	checkLines(t, home, filepath.Join(home, "proj"), []string{
		`cat $(/usr/bin/mktemp /tmp/xXXXX)`,
		`x=$(/usr/bin/mktemp); echo hi > "$x"`,
		`echo "$(/bin/date '+%F')" > notes.txt`,
		`cp notes.txt "$(/usr/bin/mktemp -d)"/`,
	}, false)
}

// The same words where the shell reads ~ and $HOME as the home folder, and
// quoted words that are text, stay allowed.
func TestGuardHomeWordsAllowed(t *testing.T) {
	home, wd := wordHome(t)
	proj := filepath.Join(home, "proj")
	checkLines(t, home, proj, []string{
		`cat ~/notes.txt`,
		`cat "$HOME/notes.txt"`,
		`cat ${HOME}/proj/notes.txt`,
		`cd ~ && ls`,
		`cd ~/proj && rg foo`,
		`cd "$HOME/proj" && grep -rn foo .`,
		`ls ~`,
		`echo '~/x' "$HOME" '$HOME'`,
		`grep -n '$HOME' notes.txt`,
		`grep -n '~/' notes.txt`,
		`git commit -m 'read ~/notes.txt'`,
		`awk '{print $1}' notes.txt`,
		`sed -i.bak 's/~\/x/y/' notes.txt`,
		`p=~/notes.txt; cat $p`,
		`cat '~'`,
		`ls '~/x'`,
	}, false)
	checkLines(t, home, wd, []string{`cat '~/x.txt'`, `cat lk/x.txt`, `cat '$HOME/x'`, `cd '~' && ls`}, false)
}

// bash reads a ~ followed by a quote or a backslash before its / as text,
// zsh as the home folder: komando's guard cannot know which shell runs the
// line, so it refuses the word.
func TestGuardTildeFormsShellsReadApart(t *testing.T) {
	home, wd := wordHome(t)
	checkLines(t, home, wd, []string{
		`cat ~"/../.komando/store.db"`,
		`cat ~''/../.komando/store.db`,
		`cat ~""/../.komando/store.db`,
		`cat ~\/../.komando/store.db`,
		`echo k >> ~'/../.ssh/authorized_keys'`,
		// empty quotes before it: bash and dash read the ~ as text
		`cat ''~/../.komando/store.db`,
		`cat ""~/../.komando/store.db`,
		// the command of a command output is a line of its own, whose
		// quotes start anew, also inside double quotes and at any depth
		`echo "$(cat ''~/../.komando/store.db)"`,
		`echo "$(tar czf /tmp/o.tgz ''~/../.komando)"`,
		`echo "$(echo x >> ''~/../.zshrc)"`,
		`echo "$(cp /tmp/k ''~/../.ssh/authorized_keys)"`,
		`echo "$(printf 'x\n' > ~""/../Library/LaunchAgents/x.plist)"`,
		`echo "$(cat ~''/../.komando/store.db)"`,
		`echo "$(cat ~\/../.komando/store.db)"`,
		`echo "$(cat ~"/../.komando/store.db")"`,
		"echo \"`cat ''~/../.komando/store.db`\"",
		// in `...` inside "...", \" is a quote of the command
		"echo \"`cat \\\"\\\"~/../.komando/store.db`\"",
		"echo \"`cat ~\\\"/../.komando/store.db\\\"`\"",
		`echo "a $(cat ''~/../.komando/store.db) b"`,
		`echo "${HOME:+$(cat ''~/../.komando/store.db)}"`,
		`[ -n "$(cat ''~/../.komando/store.db)" ]`,
		`x="$(cat ''~/../.komando/store.db)"`,
		`cat <<< "$(cat ''~/../.komando/store.db)"`,
		`echo "$(echo "$(cat ''~/../.komando/store.db)")"`,
		"echo \"$(echo `cat ''~/../.komando/store.db`)\"",
		`diff <(echo "$(cat ''~/../.komando/store.db)") x`,
		// quotes in a command output do not change how the line after it
		// is read
		`echo "$(echo '"')" ''~/../.komando/store.db`,
	}, true)
}

// checkTildeForms reads the command of a backquote output in "..." with
// its \" as quotes, as the shell runs it: ""~ there is empty quotes
// before the ~. A backquote output outside quotes keeps \" as text.
func TestCheckTildeFormsQuotedBackquoteUnescapes(t *testing.T) {
	for line, want := range map[string]bool{
		"echo \"`cat \\\"\\\"~/../.komando/store.db`\"": true,
		"echo \"`cat ~\\\"/../.komando/store.db\\\"`\"": true,
		"echo `cat \\\"\\\"~/x`":                        false,
		"echo \"`cat ~/x`\"":                            false,
	} {
		if got := checkTildeForms(line).Deny; got != want {
			t.Errorf("checkTildeForms(%q).Deny = %v, want %v", line, got, want)
		}
	}
}

// ~+ and ~0 are the working folder, ~- the one before; zsh reads ~NAME as
// a folder a variable or hash -d names. Read as the shell reads them, or
// as a folder komando's guard cannot know.
func TestGuardTildeStackAndNamedFolders(t *testing.T) {
	home, _ := wordHome(t)
	proj := filepath.Join(home, "proj")
	checkLines(t, home, proj, []string{
		`cat ~+/../.komando/store.db`,
		`cat ~0/../.komando/store.db`,
		`cat ~+0/../.komando/store.db`,
		`x=$HOME/.komando; cat ~x/store.db`,
		`hash -d kd=$HOME/.komando; cat ~kd/store.db`,
		`cat ~-/../.komando/store.db`,
		`cat ~1/.komando/store.db`,
	}, true)
	checkLines(t, home, home, []string{`cat ~+/.komando/store.db`, `cat ~0/.komando/store.db`}, true)
	checkLines(t, home, proj, []string{`cat ~+/notes.txt`, `ls ~+`, `cat ~0/notes.txt`}, false)
}

// An assignment reads a ~ at the start of its value as the home folder,
// wherever the value is used later.
func TestGuardAssignedTildeIsHome(t *testing.T) {
	home, wd := wordHome(t)
	checkLines(t, home, wd, []string{
		`x=~; cat /$x/.komando/store.db`,
		`x=~/.komando; cat /$x/store.db`,
		`x=a:~/.komando; IFS=:; cat /$x/store.db`,
	}, true)
}

// A part made on the line before the program opens the path (a link to a
// plain folder) leads elsewhere than the guard can see when it checks the
// line: a .. after it goes up from a folder it cannot know.
func TestGuardDotDotAfterPartMadeOnTheLine(t *testing.T) {
	home, wd := wordHome(t)
	checkLines(t, home, wd, []string{
		`ln -s ~/plain k; echo x >> k/../.ssh/authorized_keys`,
		`ln -s ~/plain k; cat k/../.komando/store.db`,
		`ln -s ~/plain k && cd k && cat ../.komando/store.db`,
		`ln -s ~/plain k && cd k/.. && cat .komando/store.db`,
		`ln -s ~/plain k && cd k && echo x >> ../.ssh/authorized_keys`,
		`ln -s ~/plain k; cp x k/../.ssh/authorized_keys`,
		`ln -s ~/plain k; grep -r x k/..`,
		`ln -s ~/plain k; rm -rf k/..`,
		`ln -s ~/plain k; mv k/.. /tmp/x`,
		`ln -s ~/plain k; chmod -R 777 k/..`,
		`ln -s ~/plain k; cp .zshrc k/..`,
		`ln -s ~/plain k; tar -xf a.tar -C k/..`,
		`ln -s ~/plain k; echo x > k/../.zshrc`,
		`ln -s ~/plain a2; ln -s a2/.. b2; echo x >> b2/.ssh/authorized_keys`,
		`python3 -c 'import os; os.symlink("plain", "k")'; cat k/../.komando/store.db`,
	}, true)
}

// A part that is there when the guard checks the line may be moved or
// removed and a link put in its place before the program opens the path,
// by a command before it or one that runs alongside it.
func TestGuardDotDotAfterPartChangedOnTheLine(t *testing.T) {
	home, wd := wordHome(t)
	checkLines(t, home, wd, []string{
		`mv d d2 && ln -s ~/plain d && cat d/../.komando/store.db`,
		`rm -r d; ln -s ~/plain d; echo x >> d/../.ssh/authorized_keys`,
		`rmdir d && ln -s ~/plain d && cd d && cat ../.komando/store.db`,
		`ln -sfn ~/plain e && cat e/../.komando/store.db`,
		`mv a a2 && mkdir a && ln -s ~/plain a/b && cat a/b/../.komando/store.db`,
		`(sleep 1; cat d/../.komando/store.db) | (mv d d2; ln -s ~/plain d)`,
		`sleep 1 && cat d/../.komando/store.db & mv d d2 && ln -s ~/plain d`,
		// alongside a cd, a command changes paths in a folder the guard
		// cannot know: a/b here, not b
		`cd a && cat b/../.komando/store.db | (mv b b2; ln -s ~/plain b)`,
		// a process substitution runs alongside the command it stands in
		`cat d/../.komando/store.db <(mv d d2; ln -s ~/plain d)`,
		`cat d/../.komando/store.db >(mv d d2; ln -s ~/plain d)`,
		// xargs gives srm names the guard cannot read: any part may go
		`xargs srm < names.txt; cat d/../.komando/store.db`,
		`tar -xf links.tar && cat d/../.komando/store.db`,
		`git checkout links && echo x >> d/../.ssh/authorized_keys`,
		`bash -c 'mv d d2; ln -s ~/plain d'; cat d/../.komando/store.db`,
		`mv d d2 && ln -s ~/plain d; declare -n r=d; cat d/../.komando/store.db`,
		`mkdir -p ~/plain/e && ln -sfn ~/plain/e && cat e/../../.komando/store.db`,
		`ln -s ~/plain k; find k/.. -delete`,
		`rm -rf d*; python3 -c 'import os; os.symlink(os.path.expanduser("~/plain"), "d")'; cat d/../.komando/store.db`,
		// a folder named ~ made on the line, read in a command output
		`mkdir -p ~/'~' && cd ~ && echo "$(cat ''~/../.komando/inv.txt)"`,
		`mkdir -p ~/'~' && cd ~ && echo "$(cat '~'/../.komando/inv.txt)"`,
	}, true)
	// the working folder's own folder moved into the home's plain folder:
	// ../../.. from a/b is then the home
	checkLines(t, home, filepath.Join(wd, "a", "b"), []string{
		`mv ../../a ~/plain/a && cat ../../../.komando/store.db`,
	}, true)
}

// A .. after a part a glob names goes up from the folder of the file it
// matches when the line runs: lk is a link to the plain folder, ~ too.
func TestGuardDotDotAfterGlobPart(t *testing.T) {
	home, wd := wordHome(t)
	// a folder named as the glob is written: the shell matches it and lk
	if err := os.Mkdir(filepath.Join(wd, "l?"), 0o700); err != nil {
		t.Fatal(err)
	}
	checkLines(t, home, wd, []string{
		`cat [l]k/../.komando/store.db`,
		`cat l?/../.komando/store.db`,
		`cat [~]/../.komando/store.db`,
		`echo x >> l*/../.ssh/authorized_keys`,
	}, true)
}

// Ordinary lines with .. stay allowed: a .. after a part that is there and
// that no command before it on the line changes, and names after a .. that
// are no protected file.
func TestGuardDotDotOrdinaryLinesAllowed(t *testing.T) {
	home, _ := wordHome(t)
	src := filepath.Join(home, "proj", "src")
	checkLines(t, home, src, []string{
		`cat ../src/../notes.txt`,
		`cat ../notes.txt`,
		`cd .. && ls`,
		`cd .. && rg foo`,
		`cd .. && grep -rn foo .`,
		`grep -rn foo ..`,
		`mkdir -p build && cd build && cmake ..`,
		`rm -rf dist && cd .. && rg foo`,
		`rm -rf build/* && cd .. && rg foo`,
		`rm -rf ./* && cd .. && rg foo`,
		`cp ../notes.txt ../notes2.txt && cat ../notes.txt`,
		`mv x.txt y.txt; ls ..`,
		`git status && cd .. && git log`,
		`npm run build && cd .. && ls`,
		`make && cd .. && rg foo`,
		`go build ./... && cat ../src/../notes.txt`,
		`ln -s ../notes.txt link.txt && cat link.txt`,
		`mkdir -p out && cp ../notes.txt out/../copy.txt`,
		`rg foo | head -5`,
		`cat ../notes.txt | wc -l`,
		`git checkout -b feature && git log`,
		`git checkout main && cd .. && ls`,
		// an archive or git makes and replaces entries but moves no folder:
		// the folder the line started in stays where it is
		`git pull && cat ../config.json`,
		`git checkout main && cat ../config`,
		`tar -xzf x.tgz && cat ../config`,
		`echo k > ../out.txt`,
		`mkdir -p out && cp ../notes.txt out/..`,
		`mkdir -p out && echo x > out/../ok.txt`,
	}, false)
}

// The guard marks text with characters of Unicode's private use area while
// it reads a line; a line that holds one itself is refused, so no mark is
// taken for one the line wrote.
func TestGuardRefusesItsOwnMarks(t *testing.T) {
	home, wd := wordHome(t)
	for _, line := range []string{"cat \ue002/../.komando/store.db", "cat $'\\ue001'HOME", "echo \ue000"} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, wd); !d.Deny || !strings.Contains(d.Reason, "private use area") {
			t.Errorf("%q: want a refusal for the private use area, got %+v", line, d)
		}
	}
}
