package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// readerArgs says which args a program reads as files when it is run in a
// read form, and refuses an option it does not know, a value it cannot
// read, and a form that writes.
func TestReaderOperands(t *testing.T) {
	for _, c := range []struct {
		name, base string
		args       []string
		ok         bool
		files      []int
	}{
		{"sort, a refused option", "sort", []string{"-o", "out", "f"}, false, nil},
		{"sort, a long option that writes", "sort", []string{"--output=out", "f"}, false, nil},
		{"sort, a key and a file", "sort", []string{"-k2", "f"}, true, []int{1}},
		{"uniq, one file", "uniq", []string{"a"}, true, []int{0}},
		{"uniq, a second file is written", "uniq", []string{"a", "b"}, false, nil},
		{"go version", "go", []string{"version"}, true, []int{}},
		{"go version -m FILE", "go", []string{"version", "-m", "/bin/x"}, true, []int{2}},
		{"go run", "go", []string{"run", "x.go"}, false, nil},
		{"go env", "go", []string{"env"}, false, nil},
		{"go with no operand", "go", []string{"-v"}, false, nil},
		{"go with nothing", "go", nil, false, nil},
		{"sed, the script is the first operand", "sed", []string{"p", "f"}, true, []int{1}},
		{"sed with no script and no operand", "sed", []string{"-n"}, false, nil},
		{"sed with nothing", "sed", nil, false, nil},
		{"sed -e with a separate script that writes", "sed", []string{"-n", "-e", "w out", "f"}, false, nil},
		{"sed -ne with a separate script that writes", "sed", []string{"-ne", "w out", "f"}, false, nil},
		{"sed -ne with a script that reads", "sed", []string{"-ne", "p", "f"}, true, []int{2}},
		{"sed -e glued script that writes", "sed", []string{"-ew out", "f"}, false, nil},
		{"sed -e as the last word", "sed", []string{"-e"}, false, nil},
		{"sed -n -e as the last word", "sed", []string{"-n", "-e"}, false, nil},
		{"sed -l as the last word", "sed", []string{"-l"}, false, nil},
		{"sed --expression with a value that writes", "sed", []string{"--expression", "w out", "f"}, false, nil},
		{"sed --expression= with a value that writes", "sed", []string{"--expression=w out", "f"}, false, nil},
		{"sed --expression as the last word", "sed", []string{"--expression"}, false, nil},
		{"sed -l takes a value that is no script", "sed", []string{"-l", "5", "p", "f"}, true, []int{3}},
		{"sed -l5 takes a value that is no script", "sed", []string{"-l5", "p", "f"}, true, []int{2}},
		{"sed --line-length=5", "sed", []string{"--line-length=5", "p", "f"}, true, []int{2}},
		{"sed --line-length 5", "sed", []string{"--line-length", "5", "p", "f"}, true, []int{3}},
		{"sed -- then the script", "sed", []string{"-n", "--", "w out", "f"}, false, nil},
		{"sed -- then a script that reads", "sed", []string{"-n", "--", "p", "f"}, true, []int{3}},
		{"sed, a long option shortened to one name", "sed", []string{"--expr=p", "f"}, true, []int{1}},
		{"sed, a flag shortened to one name", "sed", []string{"--qu", "p", "f"}, true, []int{2}},
		{"sed, a long option shortened so it could be three", "sed", []string{"--s", "p", "f"}, false, nil},
		{"sed, a long option shortened so it could be two", "sed", []string{"--f", "p"}, false, nil},
		{"sed, a long option of no name", "sed", []string{"--nope", "p", "f"}, false, nil},
		{"sed, a name that writes in place", "sed", []string{"--in-place", "p", "f"}, false, nil},
		{"sed, an option it does not know", "sed", []string{"-X", "p", "f"}, false, nil},
		{"awk, a variable is no file", "awk", []string{"{print}", "a=1", "f"}, true, []int{2}},
		{"awk, a program that writes", "awk", []string{`{print > "x"}`, "f"}, false, nil},
		{"awk, no program", "awk", nil, false, nil},
		{"a program it does not know", "cat", []string{"f"}, false, nil},
	} {
		files, ok := readerArgs(c.base, c.args)
		if ok != c.ok || ok && !(len(files) == 0 && len(c.files) == 0 || reflect.DeepEqual(files, c.files)) {
			t.Errorf("%s: readerArgs(%s %q) = %v, %v; want %v, %v", c.name, c.base, c.args, files, ok, c.files, c.ok)
		}
	}
}

// A sed script reads only when every command in it does: a script that
// ends where a command or an operand should follow cannot be read and is
// refused.
func TestSedScriptReadsOnly(t *testing.T) {
	for sc, want := range map[string]bool{
		"p":            true,
		"1,3p":         true,
		"$d":           true,
		"/x/p":         true,
		"/x/I,/y/Mp":   true,
		"2~3p":         true,
		"p;p":          true,
		"{p}":          true,
		"n;N;q5":       true,
		"s/a/b/":       true,
		"s/a/b/gp":     true,
		"s|a|b|2":      true,
		"y/abc/xyz/":   true,
		"1!d":          true,
		"w out":        false,
		"s/a/b/w out":  false,
		"s/a/b/e":      false,
		"r in":         false,
		"e ls":         false,
		"a text":       false,
		"1":            false, // an address and no command
		"1,3":          false,
		"  !":          false, // spaces and a ! and no command
		"!":            false,
		"s":            false, // a substitution that ends at once
		"y":            false,
		`s\a\b\`:       false, // a backslash as the delimiter
		"s/a/b":        false, // not closed
		"/x":           false, // an address not closed
		":label":       false,
		"1,/x/ w /tmp": false,
	} {
		if got := sedScriptReadsOnly(sc); got != want {
			t.Errorf("sedScriptReadsOnly(%q) = %v, want %v", sc, got, want)
		}
	}
}

// sedScripts finds, by index, the words that hold sed's script, and says
// whether it edits in place.
func TestSedScriptsFindsTheScriptWords(t *testing.T) {
	for _, c := range []struct {
		name    string
		args    []string
		scripts []int
		inPlace bool
		ok      bool
	}{
		{"the first operand", []string{"p", "f"}, []int{0}, false, true},
		{"-e with the next word", []string{"-e", "p", "f"}, []int{1}, false, true},
		{"-ne with the next word", []string{"-ne", "p", "f"}, []int{1}, false, true},
		{"-e glued", []string{"-ep", "f"}, []int{0}, false, true},
		{"-e glued after other letters", []string{"-nep", "f"}, []int{0}, false, true},
		{"-e as the last word", []string{"-e"}, nil, false, true},
		{"-n -e as the last word", []string{"-n", "-e"}, nil, false, true},
		{"-f glued is no script word", []string{"-fx", "f"}, nil, false, true},
		{"-f with the next word is no script word", []string{"-f", "prog", "f"}, nil, false, true},
		{"-l glued is a value, the first operand is the script", []string{"-l5", "p", "f"}, []int{1}, false, true},
		{"-l with the next word", []string{"-l", "5", "p", "f"}, []int{2}, false, true},
		{"--expression with the next word", []string{"--expression", "w out", "f"}, []int{1}, false, true},
		{"--expression as the last word", []string{"--expression"}, nil, false, true},
		{"--expression=", []string{"--expression=p", "f"}, []int{0}, false, true},
		{"--file is no script word", []string{"--file", "x", "f"}, nil, false, true},
		{"--file= is no script word", []string{"--file=x", "f"}, nil, false, true},
		{"--line-length with the next word", []string{"--line-length", "5", "p"}, []int{2}, false, true},
		{"-- then the script", []string{"-n", "--", "w out", "f"}, []int{2}, false, true},
		{"-- as the last word", []string{"-n", "--"}, nil, false, true},
		{"-- after -e", []string{"-e", "p", "--", "x"}, []int{1}, false, true},
		{"-- after the script operand", []string{"p", "--", "f"}, []int{0}, false, true},
		{"-i", []string{"-i", "p", "f"}, []int{1}, true, true},
		{"-i with a suffix", []string{"-i.bak", "p", "f"}, []int{1}, true, true},
		{"BSD -i with an empty suffix", []string{"-i", "", "p", "f"}, []int{2}, true, true},
		{"--in-place", []string{"--in-place", "p", "f"}, []int{1}, true, true},
		{"--in-place=", []string{"--in-place=.bak", "p", "f"}, []int{1}, true, true},
		{"an option it does not know", []string{"-X", "p"}, nil, false, false},
	} {
		scripts, inPlace, ok := sedScripts(c.args)
		if ok != c.ok || !c.ok {
			if ok != c.ok {
				t.Errorf("%s: ok %v, want %v", c.name, ok, c.ok)
			}
			continue
		}
		if !(len(scripts) == 0 && len(c.scripts) == 0 || reflect.DeepEqual(scripts, c.scripts)) || inPlace != c.inPlace {
			t.Errorf("%s: sedScripts(%q) = %v, %v; want %v, %v", c.name, c.args, scripts, inPlace, c.scripts, c.inPlace)
		}
	}
}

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

// printsOnly says whether a command only prints what it is given: a reader
// or komando that sets no variable (printf -v sets one a later command
// reads).
func TestPrintsOnly(t *testing.T) {
	for _, c := range []struct {
		words []string
		want  bool
	}{
		{[]string{"echo", "x"}, true},
		{[]string{"printf", "%s", "x"}, true},
		{[]string{"cat", "f"}, true},
		{[]string{"komando", "host", "list"}, true},
		{[]string{"printf", "-v", "NAME", "%s", "x"}, false},
		{[]string{"X=1", "echo", "x"}, false},
		{[]string{"rm", "x"}, false},
		{nil, false},
	} {
		if got := printsOnly(c.words); got != c.want {
			t.Errorf("printsOnly(%q) = %v, want %v", c.words, got, c.want)
		}
	}
}

// gh is read-only when its command group only talks to GitHub: no group
// outside the list, no download, clone, checkout or copy, no output flag.
func TestGhReadsOnly(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{nil, false},
		{[]string{"pr", "list"}, true},
		{[]string{"issue", "view", "5"}, true},
		{[]string{"run", "view", "5", "--log"}, true},
		{[]string{"api", "repos/sgnd/komando"}, true},
		{[]string{"project", "list"}, true},
		{[]string{"extension", "list"}, false},
		{[]string{"codespace", "list"}, false},
		{[]string{"gist", "view", "x"}, false},
		{[]string{"-R", "sgnd/komando", "pr", "list"}, false},
		{[]string{"pr", "checkout", "5"}, false},
		{[]string{"run", "download", "5"}, false},
		{[]string{"release", "download", "v1"}, false},
		{[]string{"repo", "clone", "sgnd/komando"}, false},
		{[]string{"repo", "gh-clone", "x"}, false},
		{[]string{"issue", "cp", "x"}, false},
		{[]string{"api", "x", "-o", "out"}, false},
		{[]string{"api", "x", "--output=out"}, false},
		{[]string{"run", "view", "-D", "dir"}, false},
		{[]string{"run", "download", "--dir", "d"}, false},
	} {
		if got := ghReadsOnly(c.args); got != c.want {
			t.Errorf("ghReadsOnly(%q) = %v, want %v", c.args, got, c.want)
		}
	}
}

// recursiveReader says a command reads every file under the folders it is
// given. tar reads that way only when it makes an archive.
func TestRecursiveProgram(t *testing.T) {
	for _, c := range []struct {
		base string
		args []string
		want bool
	}{
		{"tar", []string{"xf", "a.tar"}, false},
		{"tar", []string{"tf", "a.tar"}, false},
		{"tar", []string{"-xf", "a.tar"}, false},
		{"tar", []string{"-tf", "a.tar"}, false},
		{"tar", []string{"-C", "dir", "-xf", "a.tar"}, false},
		{"tar", []string{"--extract", "-f", "a.tar"}, false},
		{"tar", []string{"--list", "-f", "a.tar"}, false},
		{"tar", []string{"--get", "-f", "a.tar"}, false},
		{"tar", []string{"--diff", "-f", "a.tar"}, false},
		{"tar", []string{"--compare", "-f", "a.tar"}, false},
		{"tar", []string{"--extract=x", "-f", "a.tar"}, false},
		{"tar", []string{"cf", "a.tar", "dir"}, true},
		{"tar", []string{"czf", "a.tar", "dir"}, true},
		{"tar", []string{"-cf", "a.tar", "dir"}, true},
		{"tar", []string{"-czf", "a.tar", "dir"}, true},
		{"tar", []string{"--create", "-f", "a.tar", "dir"}, true},
		{"tar", nil, true},
		{"bsdtar", []string{"cf", "a", "d"}, true},
		{"gtar", []string{"xf", "a"}, false},
		{"grep", []string{"-r", "x", "."}, true},
		{"grep", []string{"x", "f"}, false},
		{"grep", []string{"--recursive", "x"}, true},
		{"rg", []string{"x"}, true},
		{"zip", []string{"-r", "a.zip", "d"}, true},
		{"zip", []string{"a.zip", "f"}, false},
		{"cp", []string{"-R", "a", "b"}, true},
		{"cp", []string{"a", "b"}, false},
		{"find", []string{".", "-exec", "x", ";"}, true},
		{"find", []string{"."}, false},
		{"cat", []string{"-r"}, false},
	} {
		if got := recursiveReader(c.base, c.args); got != c.want {
			t.Errorf("recursiveReader(%s %q) = %v, want %v", c.base, c.args, got, c.want)
		}
	}
}

// find in a project: without a start path it reads the working folder, a
// harmless command of -exec, a -fprint to a safe place and a command with
// a relative name stay allowed, and an allowed part never ends the check
// before the parts that follow it.
func TestFindGuard(t *testing.T) {
	home, repo := guardLineHome(t)
	checkLines(t, home, repo, []string{
		`find -name '*.o' -delete`,
		`find -name '*.o' -fprint out.txt`,
		`find . -name x -fprint /tmp/found.txt`,
		`find . -fprint`,
		`find . -exec`,
		`find . -exec ;`,
		`find . -name x -exec rm x \;`,
		`find . -name x -exec ls {} \;`,
		`find . -exec ls {} \; -exec ls {} \;`,
		`find . -exec find . -exec find . -exec echo {} \;`,
	}, false)
	checkLines(t, home, home, []string{
		`find -name state.json -delete`,                                          // no start path: the working folder, which holds komando's data
		`find . -exec ls {} \; -delete`,                                          // an allowed command does not end the check
		`find . -fprint /tmp/found.txt -delete`,                                  // nor does an allowed -fprint
		`find . -fprint /tmp/found.txt -exec cp /tmp/a ~/.komando/state.json \;`, // nor here
		`find . -exec ls {} \; -exec cp /tmp/a ~/.komando/state.json \;`,
		`find . -fprint ~/.komando/found.txt`,
	}, true)
	// find -exec of find, too deep: the chain is followed to guardDepth and no further
	deep := func(n int) string {
		return strings.Repeat("find . -exec ", n) + `echo {} \;`
	}
	for n := 1; n <= guardDepth; n++ {
		if d := checkTool(tcl, "Bash", map[string]any{"command": deep(n)}, home, repo); d.Deny {
			t.Errorf("%d finds in a row: refused: %s", n, d.Reason)
		}
	}
	for _, n := range []int{guardDepth + 1, guardDepth + 3} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": deep(n)}, home, repo); !d.Deny || d.Reason != tooDeep().Reason {
			t.Errorf("%d finds in a row: %v %q, want the refusal for a line nested too deep", n, d.Deny, d.Reason)
		}
	}
	// the working folder is not known: a relative start is unknown, so -delete is refused
	for _, line := range []string{`find . -name x -delete`, `find -name x -delete`, `find sub -name x -delete`} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, lostDir); !d.Deny {
			t.Errorf("%s with no known working folder: want a refusal", line)
		}
	}
	// -execdir runs in the found file's folder: a relative name there is unknown
	checkLines(t, home, home, []string{`find ~/Documents -execdir cp /tmp/a ../.komando/state.json \;`, `find ~/Documents -okdir cp /tmp/a ../.komando/state.json \;`}, true)
	// -exec runs in the working folder: the same name is read from there
	checkLines(t, home, home, []string{`find ~/Documents -exec cp /tmp/a ../.komando/state.json \;`, `find ~/Documents -ok cp /tmp/a ../.komando/state.json \;`}, false)
}

// A reader's file stays out of the line that is checked for a hook file's
// name: reading a hook file through cat stays open when a program that also
// writes follows in the pipe.
func TestGuardReadThroughAPipeStaysOpen(t *testing.T) {
	home, _ := guardLineHome(t)
	hook := filepath.ToSlash(filepath.Join(home, ".claude", "settings.json"))
	checkLines(t, home, home, []string{
		"cat " + hook + " | sed -n p",
		"grep hooks " + hook + " | sort | uniq -c",
	}, false)
}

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

// A repository given to gh with -R or --repo, written out as OWNER/REPO or
// HOST/OWNER/REPO, names no file: a line that holds one and a variable is
// read like any other line. These are lines agents run every day.
func TestKomandoRepoSlugNamesNoFile(t *testing.T) {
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
func TestKomandoRepoSlugIsNarrow(t *testing.T) {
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
