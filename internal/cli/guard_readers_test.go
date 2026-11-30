package cli

import (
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
