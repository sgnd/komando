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
		`GH_PAGER= gh pr list -R sgnd/komando`,
		`gh pr view 1 -R sgnd/komando && make test`,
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
		// another program's -R
		`git diff -R sgnd/komando > /tmp/o`,
		// the same word elsewhere on the line
		`gh pr view 1 -R sgnd/komando; cp /bin/true sgnd/komando`,
		`gh pr view 1 -R sgnd/komando; tee sgnd/komando < /tmp/o`,
	}, true)
}

// A repository name that stays refused is not called a program named
// komando: the message says what makes it refused, and a real path keeps
// its message.
func TestKomandoRepoSlugRefusalWording(t *testing.T) {
	home, _ := komandoMissingHome(t)
	d := checkTool(tcl, "Bash", map[string]any{"command": `gh release download v1 -O ~/bin/komando -R sgnd/komando`}, home, home)
	if !d.Deny || !strings.Contains(d.Reason, "a program named komando") {
		t.Errorf("a real path keeps its message, got deny=%v %q", d.Deny, d.Reason)
	}
	d = checkTool(tcl, "Bash", map[string]any{"command": `cp /bin/true sgnd/komando`}, home, home)
	if !d.Deny || strings.Contains(d.Reason, "is a program named komando") || !strings.Contains(d.Reason, "written like a repository") {
		t.Errorf("a name written like a repository is not called a program, got deny=%v %q", d.Deny, d.Reason)
	}
}
