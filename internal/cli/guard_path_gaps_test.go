package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// cd moves to the folder it names; with no word it moves to the home folder,
// and a folder the guard cannot know before the line runs is lost.
func TestNextDirReadsCdWords(t *testing.T) {
	home, proj := gapHome(t)
	sep := string(filepath.Separator)
	for _, c := range []struct {
		name string
		args []string
		cwd  string
		want string
	}{
		{"no word is the home folder", nil, proj, home},
		{"only options is the home folder", []string{"-L", "-P"}, proj, home},
		{"an absolute folder", []string{home + sep + "other"}, proj, filepath.Join(home, "other")},
		{"a relative folder", []string{"sub"}, proj, filepath.Join(proj, "sub")},
		{"the options -L -P -e -@ and -- are skipped", []string{"-L", "-P", "-e", "-@", "--", "sub"}, proj, filepath.Join(proj, "sub")},
		{"a relative .. folder", []string{".."}, proj, home},
		{"the folder before", []string{"-"}, proj, lostDir},
		{"a variable", []string{"$DIR"}, proj, lostDir},
		{"command output", []string{"`pwd`"}, proj, lostDir},
		{"$HOME is known", []string{"$HOME"}, proj, home},
		{"a word with braces is a glob word", []string{"${HOME}/x"}, proj, lostDir},
		{"$HOME/x is known", []string{"$HOME/x"}, proj, filepath.Join(home, "x")},
		{"$KOMANDO_HOME is known", []string{"$KOMANDO_HOME"}, proj, filepath.Join(home, ".komando")},
		{"a glob", []string{"s*"}, proj, lostDir},
		{"a relative folder from an unknown folder", []string{"sub"}, "", ""},
		{"a relative folder from a lost folder", []string{"sub"}, lostDir, lostDir},
		{"an absolute folder from a lost folder", []string{home}, lostDir, home},
		{"the first folder counts", []string{"a", "b"}, proj, filepath.Join(proj, "a")},
	} {
		if got := nextDir(tcl, lineVars{}, c.args, home, c.cwd); got != c.want {
			t.Errorf("%s: nextDir(%q) = %q, want %q", c.name, c.args, got, c.want)
		}
	}
}

// A path that starts at the root but names no drive is on the working folder's
// drive; the paths that name a drive or a share stay as they are.
func TestOnDriveNamesTheDrive(t *testing.T) {
	for _, c := range []struct {
		p, cwd, home, want string
	}{
		{"/tmp", "D:/work", "C:/home", "D:/tmp"},
		{`\Temp`, `D:\work`, "C:/home", `D:\Temp`},
		{"/tmp", "", "C:/home", "C:/tmp"},
		{"/tmp", "/not/a/drive", "C:/home", "C:/tmp"},
		{"/tmp", "/work", "/home", "/tmp"},
		{"/tmp", "1:/work", "/home", "/tmp"},
		{"tmp", "D:/work", "C:/home", "tmp"},
		{"", "D:/work", "C:/home", ""},
		{"//server/share", "D:/work", "C:/home", "//server/share"},
		{`\\server\share`, `D:\work`, "C:/home", `\\server\share`},
		{"E:/x", "D:/work", "C:/home", "E:/x"},
		{"/", "D:/work", "C:/home", "D:/"},
	} {
		if got := onDrive(c.p, c.cwd, c.home); got != c.want {
			t.Errorf("onDrive(%q, %q, %q) = %q, want %q", c.p, c.cwd, c.home, got, c.want)
		}
	}
}

// A path that starts with the real path of the home folder is written from the
// home folder again (a home that is itself a link: /var is /private/var on
// macOS); a home that is no link leaves every path as it is.
func TestUnderHomeWritesFromTheHomeFolder(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realHome := filepath.Join(root, "real")
	if err := os.MkdirAll(filepath.Join(realHome, ".ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkHome := filepath.Join(root, "link")
	symlinkOrSkip(t, realHome, linkHome)
	other := filepath.Join(root, "other", "x")
	for _, c := range []struct{ p, want string }{
		{filepath.Join(realHome, ".ssh", "id"), filepath.Join(linkHome, ".ssh", "id")},
		{realHome, linkHome},
		{other, other},
		{filepath.Join(realHome + "-more"), filepath.Join(realHome + "-more")}, // a name that only starts like the home
		{filepath.Join(linkHome, ".ssh"), filepath.Join(linkHome, ".ssh")},
	} {
		if got := underHome(c.p, linkHome); got != c.want {
			t.Errorf("underHome(%q, link home) = %q, want %q", c.p, got, c.want)
		}
	}
	for _, p := range []string{filepath.Join(realHome, ".ssh", "id"), realHome, other} {
		if got := underHome(p, realHome); got != p {
			t.Errorf("underHome(%q, real home) = %q, want it as it is", p, got)
		}
	}
}

// A word looks like a path when it names a place: a slash, ~, a dot, the
// home variables, credentials or an id_ key; the value after = of an option
// counts, and a sentence does not.
func TestLooksLikePathReadsTheWord(t *testing.T) {
	for w, want := range map[string]bool{
		"main.go":              true,
		"dir/file":             true,
		"~":                    true,
		"$HOME":                true,
		"${KOMANDO_HOME}/x":    true,
		"credentials":          true,
		"id_rsa":               true,
		`"id_rsa"`:             true,
		"--file=id_rsa":        true,
		"--opt=credentials":    true,
		"-o=out.txt":           true,
		"x=credentials":        false, // the = is no option's
		"password":             false,
		"--flag=word":          false,
		"a b/c":                false, // a sentence
		"a\tb.txt":             false,
		"commit message.":      false,
		"--message=a sentence": false,
	} {
		if got := looksLikePath(w); got != want {
			t.Errorf("looksLikePath(%q) = %v, want %v", w, got, want)
		}
	}
}

// A word with a space is a path from its first letter when it starts like a
// path and stays on one line: a line break ends the word as a path.
func TestPathFromStartIsOneLine(t *testing.T) {
	for w, want := range map[string]bool{
		"/home/First Last/.ssh/id_rsa": true,
		"~/a b":                        true,
		`$HOME/a b`:                    true,
		"./a b":                        true,
		"a line /etc":                  false,
		"/etc\nx y":                    false,
		"/etc\rx y":                    false,
		"a line\n/etc":                 false,
	} {
		if got := pathFromStart(w); got != want {
			t.Errorf("pathFromStart(%q) = %v, want %v", w, got, want)
		}
		if got := looksLikePath(w); got != want {
			t.Errorf("looksLikePath(%q) = %v, want %v", w, got, want)
		}
	}
}
