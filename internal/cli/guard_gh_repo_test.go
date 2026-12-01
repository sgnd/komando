package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// komandoMissingHome is a test home where the program named komando is not
// there (so a line that creates it is the question), with a PATH folder of
// its own that holds none either.
func komandoMissingHome(t *testing.T) (home, pathDir string) {
	t.Helper()
	home, _ = guardLineHome(t)
	if err := os.Remove(filepath.Join(home, "bin", "komando")); err != nil {
		t.Fatal(err)
	}
	pathDir = filepath.Join(home, "pathbin")
	if err := os.MkdirAll(pathDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", pathDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return home, pathDir
}

// A repository given to gh with -R or --repo, written out as OWNER/REPO or
// HOST/OWNER/REPO, names no file: what else the line does is judged as on
// any other line, not as a change to a program named komando.
func TestKomandoRepoSlugNamesNoFile(t *testing.T) {
	home, _ := komandoMissingHome(t)
	checkLines(t, home, home, []string{
		// ten everyday lines with a slug; five of them are refused on main
		// (a redirect, a tee, a command substitution, a variable set in
		// front, a command that is not a reader after &&)
		`gh pr list -R sgnd/komando --json number > /tmp/prs.json`,
		`gh release view v1 -R sgnd/komando | tee /tmp/rel.txt`,
		`gh issue create --repo=sgnd/komando --title t --body-file /tmp/b.md`,
		`gh api repos/sgnd/komando/pulls/5 --jq .title`,
		`gh pr view 1 -R github.com/sgnd/komando > /tmp/o`,
		`N=$(gh pr list -R sgnd/komando --json number -q '.[0].number'); gh pr view $N -R sgnd/komando`,
		`gh run view 5 -R sgnd/komando --log-failed > /tmp/log.txt`,
		`GH_PAGER= gh pr list -R sgnd/komando`,
		`gh pr view 1 -R sgnd/komando && make test`,
		`gh workflow run ci.yml -R sgnd/komando --ref main`,
		// lines agents run every day
		`gh pr view $PR -R sgnd/komando`,
		`gh pr checks "$PR" -R sgnd/komando`,
		`gh pr view "${PR}" -R sgnd/komando --json state`,
		`gh run view $RUN_ID --log-failed -R sgnd/komando`,
		`gh pr list -R sgnd/komando --search "author:$USER"`,
		`gh release view v$VER -R sgnd/komando`,
		`gh workflow run ci.yml -R sgnd/komando --ref $BRANCH`,
		`gh pr diff $N -R sgnd/komando | head -50`,
		`echo $HOME; gh pr list -R sgnd/komando`,
		`gh pr view ${PR:-785} -R sgnd/komando`,
		// something else on the line writes, but not to the repository's name
		`gh pr view 785 -R sgnd/komando --json body > /tmp/pr.json`,
		`gh pr diff 785 -R sgnd/komando > /tmp/785.diff`,
		`gh pr list -R sgnd/komando | tee /tmp/prs.txt`,
		// the other spellings of the flag, a host, quotes
		`gh pr view 1 --repo sgnd/komando > /tmp/o`,
		`gh pr view 1 --repo=sgnd/komando > /tmp/o`,
		`gh pr view 1 -Rsgnd/komando > /tmp/o`,
		`gh pr view 1 -R=sgnd/komando > /tmp/o`,
		`gh pr view 1 -R github.com/sgnd/komando > /tmp/o`,
		`gh pr view 1 -R 'sgnd/komando' > /tmp/o`,
		`gh pr list -R sgnd/komando --json number; gh pr view 1 -R sgnd/komando > /tmp/o`,
	}, false)
}

// The slug rule is narrow: only gh's own -R and --repo, only a value
// written out as [HOST/]OWNER/REPO, only in a gh command whose group and
// verb are written out and that only reads, and only when the line names
// the word nowhere else. Every other word that names a file called
// komando is judged as before (here the redirect makes the line one that
// can create a file).
func TestKomandoRepoSlugIsNarrow(t *testing.T) {
	home, _ := komandoMissingHome(t)
	checkLines(t, home, home, []string{
		// a gh form that writes keeps the word a path
		`gh release download v1 -O VARIABLE/komando -R sgnd/komando`,
		`gh release download v1 -O ~/bin/komando -R sgnd/komando`,
		`gh release download v1 -D ~/bin -R sgnd/komando`,
		`gh release download v1 -D /tmp/d -R sgnd/komando`,
		`gh release download v1 -D $D -R sgnd/komando`,
		`gh release download v1 --dir=/tmp/d -R sgnd/komando`,
		// an unquoted variable can hold a flag and a path together (-O ~/bin/komando):
		// download is not a form that only reads, so the slug stays a path word
		`gh release download v1 $VARIABLE -R sgnd/komando`,
		`gh run download 5 -R sgnd/komando`,
		`gh pr checkout 5 -R sgnd/komando`,
		// a group or a verb in a variable
		`gh $G view 1 -R sgnd/komando > /tmp/o`,
		`gh pr $V 1 -R sgnd/komando > /tmp/o`,
		// not a slug
		`gh pr view 1 -R ./sgnd/komando > /tmp/o`,
		`gh pr view 1 -R /sgnd/komando > /tmp/o`,
		`gh pr view 1 -R ../sgnd/komando > /tmp/o`,
		`gh pr view 1 -R a/b/sgnd/komando > /tmp/o`,
		`gh pr view 1 -R ~/sgnd/komando > /tmp/o`,
		`gh pr view 1 -R $O/komando > /tmp/o`,
		`gh pr view 1 -R "$O/komando" > /tmp/o`,
		`gh pr view 1 -R s?nd/komando > /tmp/o`,
		`gh pr view 1 -R {sgnd,x}/komando > /tmp/o`,
		// another program's -R, and a program that only ends in /gh
		`git diff -R sgnd/komando > /tmp/o`,
		`./gh pr view 1 -R sgnd/komando > /tmp/o`,
		`/tmp/evil/gh pr view 1 -R sgnd/komando > /tmp/o`,
		// a value that starts with a dash is another flag, and one word is one use
		`gh pr view 1 -R -Rsgnd/komando; ./tool -Rsgnd/komando`,
		`gh pr view 1 -R -Rsgnd/komando; python3 tool.py -Rsgnd/komando`,
		`gh pr view 1 -R -sgnd/komando > /tmp/o`,
		`gh pr view 1 -R .../komando > /tmp/o`,
		`gh pr view 1 --repo=-sgnd/komando > /tmp/o`,
		// the same word elsewhere on the line
		`gh pr view 1 -R sgnd/komando; cp /bin/true sgnd/komando`,
		`gh pr view 1 -R sgnd/komando; tee sgnd/komando < /tmp/o`,
	}, true)
}

// A repository name that stays refused (here a gh download) is not called
// a program named komando; a path with no gh on the line, and a real path
// beside the repository, keep the old message.
func TestKomandoRepoSlugRefusalWording(t *testing.T) {
	home, _ := komandoMissingHome(t)
	refused := func(line string) string {
		t.Helper()
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
		if !d.Deny {
			t.Fatalf("%s: want a refusal", line)
		}
		return d.Reason
	}
	if r := refused(`gh release download v1 -R sgnd/komando`); strings.Contains(r, "is a program named komando") ||
		!strings.Contains(r, "a gh repository name only in a gh command that writes no local file") {
		t.Errorf("a gh repository name is not called a program, got %q", r)
	}
	for _, line := range []string{
		`cp /bin/true sgnd/komando`,
		`go build -o bin/komando ./cmd/komando`,
		`gh release download v1 -O ~/bin/komando -R sgnd/komando`,
		`./gh release download v1 -R sgnd/komando`,
	} {
		if r := refused(line); !strings.Contains(r, "a program named komando") || strings.Contains(r, "gh repository name") {
			t.Errorf("%s: a path keeps its message, got %q", line, r)
		}
	}
}

// A line that sets a variable (printf -v, read) is no line that creates no
// file: a later word can hold the value, so the repository name stays a path.
func TestHarmlessKomandoLineRefusesASetVariable(t *testing.T) {
	for _, line := range []string{
		`printf -v N 1; gh pr view 1 -R sgnd/komando`,
		`read -r N; gh pr view 1 -R sgnd/komando`,
		`mapfile -t N < /dev/null; gh pr view 1 -R sgnd/komando`,
		`for n in 1 2; do read n; gh pr view $n -R sgnd/komando; done`,
		`for n in 1; do printf -v n -- -O; gh pr view $n -R sgnd/komando; done`,
	} {
		if harmlessKomandoLine(line) {
			t.Errorf("%s: harmless, want a line that sets a variable refused", line)
		}
	}
	if !harmlessKomandoLine(`printf %s 1; gh pr view 1 -R sgnd/komando`) {
		t.Errorf("printf with no -v is a reader: want it harmless")
	}
}

// What the shell changes before its program sees a word: a $ or a glob
// after a quote that closed (single or double) still counts, and so does the
// $" of a locale string; a $ before the " that closes a double quote does not.
func TestWordExpandsAfterAClosedQuote(t *testing.T) {
	for w, want := range map[string]bool{
		`'a'$V`:      true,
		`'a'*`:       true,
		`'a'b'c'*`:   true,
		`"a"*`:       true,
		`"a"?`:       true,
		`"a"b"c"*`:   true,
		`"a"$V`:      true,
		`$"abc"`:     true,
		`x$"abc"`:    true,
		`"a$"`:       false,
		`"a"`:        false,
		`'a*'`:       false,
		`"a*"`:       false,
		`'a'"b"c`:    false,
		`'$V'"$"`:    false,
		`'$V'"b"'c'`: false,
	} {
		if got := wordExpands(w, nil); got != want {
			t.Errorf("wordExpands(%s) = %v, want %v", w, got, want)
		}
	}
	for _, c := range []struct {
		rest string
		q    byte
		want bool
	}{
		{`"abc"`, 0, true},
		{`"`, '"', false},
		{`"`, 0, true},
		{`abc`, 0, true},
		{``, 0, false},
	} {
		if got := dollarExpands(c.rest, c.q); got != c.want {
			t.Errorf("dollarExpands(%q, %q) = %v, want %v", c.rest, c.q, got, c.want)
		}
	}
}

// A backquote on a line is an expansion of its own, though no word of the
// line holds a $ or a glob.
func TestLineExpandsForABackquote(t *testing.T) {
	for line, want := range map[string]bool{
		"gh pr view 1 -R sgnd/komando `date`": true,
		"echo `date`":                         true,
		"echo plain":                          false,
		"echo $":                              false,
		"echo $HOME":                          true,
	} {
		if got := lineExpands(line); got != want {
			t.Errorf("lineExpands(%s) = %v, want %v", line, got, want)
		}
	}
}

// harmlessKomandoLine on whole lines: a word the shell changes after a
// closed quote or by $" keeps the repository name a path, and words that
// only look like expansions (a glob inside quotes, a $ that ends a word, a
// for with no list) leave the line harmless.
func TestHarmlessKomandoLineWordsTheShellChanges(t *testing.T) {
	for line, want := range map[string]bool{
		`gh pr view 'x'$PR -R sgnd/komando`: false,
		`gh pr view "x"* -R sgnd/komando`:   false,
		`gh pr view $"x" -R sgnd/komando`:   false,
		`gh pr view "a*b" -R sgnd/komando`:  true,
		`gh pr view 5$ -R sgnd/komando`:     true,
		`gh pr list -R sgnd/komando; for`:   true,
	} {
		if got := harmlessKomandoLine(line); got != want {
			t.Errorf("harmlessKomandoLine(%s) = %v, want %v", line, got, want)
		}
	}
}
