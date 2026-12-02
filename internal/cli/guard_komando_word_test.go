package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// A line is harmless to the rule about a folder named komando only when it
// creates no file by a name it holds: no redirect, no substitution that
// runs a command, no variable set, and every command a reader, a list or a
// read-only gh or git.
func TestHarmlessKomandoLine(t *testing.T) {
	for _, line := range []string{
		"gh pr list -R sgnd/komando",
		"gh run view 5 -R sgnd/komando",
		"git log --oneline sgnd/komando",
		"cat /tmp/sgnd/komando",
		"for r in sgnd/komando; do gh pr list -R $r; done",
		"gh pr list -R sgnd/komando | wc -l",
		"orca worktree show --repo komando",
		"gh pr list -R sgnd/komando | awk '{print $1}'",
		"for n in 1 2; do gh pr view \"$n\" -R sgnd/komando; done",
	} {
		if !harmlessKomandoLine(line) {
			t.Errorf("%q: want harmless", line)
		}
	}
	for _, c := range []struct{ why, line string }{
		{"a redirect", "gh pr list -R sgnd/komando > out"},
		{"a redirect of an output stream", "gh pr list -R sgnd/komando 2> err"},
		{"a backtick", "gh pr list -R `echo sgnd/komando`"},
		{"a command substitution", "gh pr list -R $(echo sgnd/komando)"},
		{"a process substitution to read", "cat <(echo sgnd/komando)"},
		{"a process substitution to write", "gh pr list -R sgnd/komando | tee >(cat)"},
		{"a variable set", "X=a/komando gh pr list"},
		{"a variable set on its own", "X=a/komando; gh pr list -R $X"},
		{"a program that writes", "touch a/komando"},
		{"a gh form that downloads", "gh run download 5 -R sgnd/komando"},
		{"a gh group outside the list", "gh extension install sgnd/komando"},
		{"a git form that writes", "git clone sgnd/komando"},
		{"a git form with an output flag", "git log -o out sgnd/komando"},
		{"orca with a path flag", "orca worktree create --path sgnd/komando"},
		{"orca with no argument", "orca"},
		{"a variable", "gh pr view $PR -R sgnd/komando"},
		{"a command's output the guard cannot read", "gh pr view " + unknownOutput + " -R sgnd/komando"},
		{"a variable in double quotes", `gh pr view "$PR" -R sgnd/komando`},
		{"a {a,b} list", "gh release {download,} v1 -R sgnd/komando"},
		{"a {a..b} list", "gh release downloa{d..d} v1 -R sgnd/komando"},
		{"a glob", "gh release down?oad v1 -R sgnd/komando"},
		{"a later loop takes the name back", "for n in 1; do echo; done; for n in download; do echo; done; gh release $n v1 -R sgnd/komando"},
		{"a loop name in awk's program", `for p in 'system("id")'; do awk $p /etc/hosts; done; gh pr view 1 -R sgnd/komando`},
		{"a loop name in sed's script", `for s in p; do sed -n "$s" /etc/hosts; done; gh pr view 1 -R sgnd/komando`},
	} {
		if harmlessKomandoLine(c.line) {
			t.Errorf("%s: %q must not be harmless", c.why, c.line)
		}
	}
}

// A word the line writes a file named komando through must be read as it
// is written: a variable, a default value of an expansion, a {a,b} list, a
// glob or a closing brace after the path hides a flag or the file from the
// guard, so the line is refused and the agent is told to write it out.
func TestKomandoPathThroughValuesIsRefused(t *testing.T) {
	home, pathDir := komandoMissingHome(t)
	forms := []string{
		`printf -v A %s download; printf -v O %s -O; gh release $A v1 $O @ -R x/y`,
		`gh release ${A:-download} v1 ${O:--O} @ -R x/y`,
		"git log ${O:---output=@} -1",
		"git log --output=`echo @` -1",
		`for O in -O; do gh release download v1 $O @ -R x/y; done`,
		`gh release {download,} v1 {-O,} @ -R x/y`,
		`gh release downloa{d..d} v1 -{O..O} @ -R x/y`,
		`gh release down?oad v1 -? @ -R x/y`,
		`gh release d*d v1 -* @ -R x/y`,
		// a later loop over words that are not plain takes the name back
		`for A in x; do echo; done; for O in x; do echo; done; for A in download; do echo; done; for O in -O; do echo; done; gh release $A v1 $O @ -R x/y`,
	}
	for _, path := range []string{"~/bin/komando", "$HOME/bin/komando", filepath.ToSlash(pathDir) + "/komando", "C:/tools/komando.exe"} {
		for _, f := range forms {
			line := strings.ReplaceAll(f, "@", path)
			d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
			if !d.Deny {
				t.Errorf("%s: want a refusal", line)
				continue
			}
			if !strings.Contains(d.Reason, komandoValueHint) {
				t.Errorf("%s: the refusal does not say what to do: %q", line, d.Reason)
			}
		}
	}
	if komandoValueHint != ". A variable, a glob or a {a,b} list on the line is read as written: write the words out in full" {
		t.Errorf("the hint changed: %q", komandoValueHint)
	}
	// the hint is for a line that holds a variable: a plain write gets the usual refusal only
	d := checkTool(tcl, "Bash", map[string]any{"command": "gh release download v1 -O ~/bin/komando -R x/y"}, home, home)
	if !d.Deny || strings.Contains(d.Reason, komandoValueHint) {
		t.Errorf("a literal write: %v %q", d.Deny, d.Reason)
	}
}

// The other ways a line sets a variable in front of the same write were
// refused already (the program is not a reader): they stay refused.
func TestKomandoPathThroughOtherForms(t *testing.T) {
	home, _ := komandoMissingHome(t)
	const tail = ` v1 $O ~/bin/komando -R x/y`
	checkLines(t, home, home, []string{
		`read A <<< download; read O <<< -O; gh release $A` + tail,
		`echo download | read A; echo -O | read O; gh release $A` + tail,
		`read -r A <<< download; read -r O <<< -O; gh release $A` + tail,
		`declare A=download O=-O; gh release $A` + tail,
		`typeset A=download O=-O; gh release $A` + tail,
		`local A=download O=-O; gh release $A` + tail,
		`export A=download O=-O; gh release $A` + tail,
		`mapfile -t A <<< download; mapfile -t O <<< -O; gh release $A` + tail,
		`readarray -t A <<< download; readarray -t O <<< -O; gh release $A` + tail,
		`for A in download; do for O in -O; do gh release $A` + tail + `; done; done`,
		`: ${A:=download}; : ${O:=-O}; gh release $A` + tail,
		`A=download; O=-O; gh release $A` + tail,
		`(( A=1 )); gh release download v1 $O ~/bin/komando -R x/y`,
		`getopts a A -a; getopts a O -a; gh release $A` + tail,
		`A=download gh release $A` + tail,
		`IFS=x read A <<< download; gh release $A` + tail,
		`while read A; do gh release $A v1 -O ~/bin/komando; done <<< download`,
		`select A in download; do gh release $A v1 -O ~/bin/komando; done`,
		`sed ${I:--i} s/a/b/ ~/bin/komando`,
		`uniq /tmp/x ${O:-~/bin/komando}`,
		`gh release download v1 --output${X:+=}~/bin/komando`,
		`gh release download v1 -O${X:+ }~/bin/komando -R x/y`,
		`gh release download v1 -O ~/bin/komando -R x/y`,
		`gh release download v1 --output ~/bin/komando -R x/y`,
	}, true)
}

// A repo slug that ends in /komando names no file: these lines stay
// allowed, also with a loop over plain words that stands for each of them.
func TestKomandoSlugLinesStayAllowed(t *testing.T) {
	home, _ := komandoMissingHome(t)
	checkLines(t, home, home, []string{
		`gh pr view 1 -R sgnd/komando; echo done`,
		`gh pr view 1 -R sgnd/komando`,
		`for r in sgnd/komando efolusi/sso; do gh pr list -R "$r"; done`,
		`for r in sgnd/komando sgnd/toolips; do echo $r; gh pr list --repo $r --json number; done`,
		`for n in 101 102; do gh pr view $n -R sgnd/komando --json state; done`,
		`for n in 1 2; do gh pr view ${n} -R sgnd/komando; done | wc -l`,
		`printf '%s\n' sgnd/komando`,
		`printf 'repo sgnd/komando\n'; gh pr list -R sgnd/komando`,
		`git log --oneline -3 -- sgnd/komando`,
		`git ls-remote https://github.com/sgnd/komando`,
		// a $, a glob or a brace inside single quotes is a plain character
		`gh pr list -R sgnd/komando | awk '{print $1}'`,
		`gh pr list -R sgnd/komando | grep -c 'open$'`,
		`gh pr list -R sgnd/komando | sed 's/x$//'`,
		`gh pr list -R sgnd/komando --limit 50 | grep -E '^[0-9]+ {2,}'`,
		`gh pr list -R sgnd/komando | grep -c "open$"`,
		// a lone [ or [[ is the test command, not a glob
		`[ -x ~/bin/komando ] && echo yes`,
	}, false)
}

// The loop exception is narrow: only a plain $n or ${n} of a loop over
// plain words. Everything else with a $ is read as written and refused
// for a line that names a file called komando (/tmp/x/komando; a repo
// slug names no file, TestKomandoRepoSlugNamesNoFile).
func TestKomandoLoopExceptionIsNarrow(t *testing.T) {
	home, _ := komandoMissingHome(t)
	const named = `; cat /tmp/x/komando`
	checkLines(t, home, home, []string{
		`for O in -O; do gh release download v1 $O ~/bin/komando; done`,      // a flag in the list
		`for O in $FLAGS; do gh pr view 1 -R sgnd/sso $O` + named + `; done`, // an expansion in the list
		`for O in 'download -O'; do gh release $O ~/bin/komando; done`,       // a list word with a space is split by the shell
		`for n in 1 2; do gh pr view ${n:-3} -R sgnd/sso` + named + `; done`, // a modifier
		`for n in 1 2; do gh pr view $m -R sgnd/sso` + named + `; done`,      // another variable
		`for n in 1 2; do gh pr view $n$m -R sgnd/sso` + named + `; done`,    // a nested expansion
		`for n in download; do gh release $n v1 -R sgnd/komando; done`,       // a gh word that writes
		`for n in 'a*'; do gh pr view $n -R sgnd/sso` + named + `; done`,     // a glob
		`gh pr view $PR -R sgnd/sso` + named,                                 // no loop at all
	}, true)
	// the same line with a plain loop stays allowed: the refusals above are the expansions'
	checkLines(t, home, home, []string{`for n in 1 2; do gh pr view $n -R sgnd/sso` + named + `; done`}, false)
}

// A loop variable stands for its word only as a whole word ($n, ${n},
// "$n"): stuck to other text it can spell a word the guard refuses
// (down$n with n=load is download, -$m with m=O is -O), so the line is read
// as one with an expansion and refused.
func TestKomandoLoopVariableStuckToTextIsRefused(t *testing.T) {
	home, _ := komandoMissingHome(t)
	const loops = `for n in load; do echo; done; for m in O; do echo; done; `
	checkLines(t, home, home, []string{
		loops + `gh release down$n v1 -$m ~/bin/komando -R x/y`,
		loops + `gh release down${n} v1 -${m} ~/bin/komando -R x/y`,
		loops + `gh release "down$n" v1 "-$m" ~/bin/komando -R x/y`,
		loops + `gh release down"$n" v1 -"$m" ~/bin/komando -R x/y`,
		`for n in ownload; do gh release d$n v1 -O ~/bin/komando -R x/y; done`,
		`for m in O; do gh release download v1 -$m ~/bin/komando -R x/y; done`,
		`for n in 1 2; do gh pr view x$n -R sgnd/sso; cat /tmp/x/komando; done`,
	}, true)
	// the whole-word forms stay allowed
	checkLines(t, home, home, []string{
		`for n in 1 2; do gh pr view $n -R sgnd/komando; done`,
		`for n in 1 2; do gh pr view ${n} -R sgnd/komando; done`,
		`for n in 1 2; do gh pr view "$n" -R sgnd/komando; done`,
		`for n in 1 2; do gh pr view "${n}" -R sgnd/komando; done`,
	}, false)
}

// A repository given to gh with -R or --repo names no file: a line that
// holds one and a variable stays allowed in every spelling of the flag
// (the lines main pins with a redirect are in TestKomandoRepoSlugNamesNoFile).
func TestKomandoRepoSlugWithVariablesNamesNoFile(t *testing.T) {
	home, _ := komandoMissingHome(t)
	checkLines(t, home, home, []string{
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
		// the other spellings of the flag, a host, quotes
		`gh pr view $PR --repo sgnd/komando`,
		`gh pr view $PR --repo=sgnd/komando`,
		`gh pr view $PR -Rsgnd/komando`,
		`gh pr view $PR -R=sgnd/komando`,
		`gh pr view $PR -R github.com/sgnd/komando`,
		`gh pr view $PR -R 'sgnd/komando'`,
		`gh pr list -R sgnd/komando --json number; gh pr view $PR -R sgnd/komando`,
	}, false)
}

// The slug rule is narrow: only gh's own -R and --repo, only a value
// written out as [HOST/]OWNER/REPO, only in a gh command whose group and
// verb are written out and that only reads, and only when the line names
// the word nowhere else. Every other line that names a file called komando
// is judged as before.
func TestKomandoRepoSlugWithExpansionsIsNarrow(t *testing.T) {
	home, _ := komandoMissingHome(t)
	checkLines(t, home, home, []string{
		// a gh form that writes keeps the word a path
		`gh release download v1 -O $D/komando -R sgnd/komando`,
		`gh release download v1 -O ~/bin/komando -R sgnd/komando`,
		`gh release download v1 -D ~/bin -R sgnd/komando`,
		`gh release download v1 -D $D -R sgnd/komando`,
		`gh release download v1 --dir=$D -R sgnd/komando`,
		`gh release download v1 $V -R sgnd/komando`, // $V may hold -O and a path
		`gh run download $RUN -R sgnd/komando`,
		// a group or a verb in a variable
		`gh release $A v1 -R sgnd/komando`,
		`gh $G view 1 -R sgnd/komando`,
		// not a slug
		`gh pr view $PR -R ./sgnd/komando`,
		`gh pr view $PR -R /sgnd/komando`,
		`gh pr view $PR -R ../sgnd/komando`,
		`gh pr view $PR -R a/b/sgnd/komando`,
		`gh pr view $PR -R ~/sgnd/komando`,
		`gh pr view $PR -R $O/komando`,
		`gh pr view $PR -R "$O/komando"`,
		`gh pr view $PR -R s?nd/komando`,
		`gh pr view $PR -R {sgnd,x}/komando`,
		// another program's -R
		`git diff -R sgnd/komando $X`,
		// the same word elsewhere on the line
		`gh pr view $PR -R sgnd/komando; cp /bin/true sgnd/komando`,
		// the five forms, with a slug on the line
		`printf -v A %s download; printf -v O %s -O; gh release $A v1 $O ~/bin/komando -R sgnd/komando`,
		`gh release ${A:-download} v1 ${O:--O} ~/bin/komando -R sgnd/komando`,
		`git log ${O:---output=~/bin/komando} -1; gh pr view 1 -R sgnd/komando`,
		`gh release {download,} v1 {-O,} ~/bin/komando -R sgnd/komando`,
		`gh release down?oad v1 -? ~/bin/komando -R sgnd/komando`,
	}, true)
}

// A git option that takes a value, written as the last word, has no command
// after it: git reads nothing, and the reader looks at no word past the end.
func TestGitReadsOnlyWithAnOptionAsTheLastWord(t *testing.T) {
	for _, o := range []string{"-C", "-c", "--git-dir", "--work-tree", "--namespace"} {
		if gitReadsOnly([]string{o}) || gitReadsOnly([]string{"--no-pager", o}) {
			t.Errorf("git %s: want no read-only form", o)
		}
		if line := "gh pr list -R sgnd/komando; git " + o; harmlessKomandoLine(line) {
			t.Errorf("%q: want not harmless", line)
		}
	}
}
