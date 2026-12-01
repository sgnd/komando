package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A program that writes the file an output option names is checked for each
// such option, not for the first one only.
func TestGuardLinesCheckEveryOutputOption(t *testing.T) {
	home, repo := guardLineHome(t)
	checkLines(t, home, repo, []string{
		`curl -o /tmp/out --output ~/.claude/settings.json http://example.test/x`,
		`curl --output /tmp/out --log-file ~/.claude/settings.json http://example.test/x`,
		`wget -O /tmp/out -P ~/.claude http://example.test/x`,
		`tee /tmp/a ~/.claude/settings.json`,
	}, true)
	checkLines(t, home, repo, []string{
		`curl -o /tmp/out --output /tmp/other http://example.test/x`,
		`curl --output=/tmp/out http://example.test/x`,
	}, false)
}

// selfWayOut tells an agent what to do instead: build a program of its own
// under another name, or leave the change to the user.
func TestSelfWayOutNamesTheWay(t *testing.T) {
	if got := selfWayOut(komandoNamedWhy); !strings.Contains(got, "another name") {
		t.Errorf("a program named komando: got %q", got)
	}
	for _, why := range []string{agentFolderWhy, hookFileWhy, hookScriptWhy, "the komando program the guard hook runs"} {
		if got := selfWayOut(why); got != "ask the user to do it" {
			t.Errorf("selfWayOut(%q) = %q", why, got)
		}
	}
	if d := refuseSelf("x", komandoNamedWhy); !strings.Contains(d.Reason, "another name") {
		t.Errorf("refuseSelf for a program named komando: %q", d.Reason)
	}
}

// A folder named komando may be named by an agent when it is a real folder
// outside every PATH folder; a file, a link, a folder in PATH and a folder in
// the working folder when PATH has an empty entry are not.
func TestKomandoFolderOKReadsPath(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "komando")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "file", "komando")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("x\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	elsewhere := t.TempDir()
	t.Chdir(root)

	t.Setenv("PATH", elsewhere)
	if !komandoFolderOK(dir) {
		t.Error("a real folder outside PATH")
	}
	if komandoFolderOK(file) {
		t.Error("a file is no folder")
	}
	if komandoFolderOK(filepath.Join(root, "missing", "komando")) {
		t.Error("a folder that is not there")
	}
	t.Setenv("PATH", elsewhere+string(os.PathListSeparator)+root)
	if komandoFolderOK(dir) {
		t.Error("a folder in a PATH folder")
	}
	t.Setenv("PATH", elsewhere+string(os.PathListSeparator))
	if komandoFolderOK(dir) {
		t.Error("an empty PATH entry is the working folder")
	}
	t.Setenv("PATH", elsewhere)
	link := filepath.Join(root, "other", "komando")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err == nil {
		if os.Symlink(dir, link) == nil && komandoFolderOK(link) {
			t.Error("a link is no folder")
		}
	}
}

// A glob that names a file to write and has no / ~ or . in it is read from
// the working folder: in a folder of secrets or hook settings it is refused
// before it can match one.
func TestGuardLineRefusesAShapelessGlobInAGuardedFolder(t *testing.T) {
	home, repo := guardLineHome(t)
	for _, d := range []string{".aws", ".ssh", ".claude"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ dir, line string }{
		{".aws", `touch cred*`},
		{".ssh", `touch au*`},
		{".claude", `touch set*`},
	} {
		checkLines(t, home, filepath.Join(home, c.dir), []string{c.line}, true)
	}
	checkLines(t, home, repo, []string{`touch cred*`, `touch au*`, `touch set*`}, false)
}
