package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// db dump --to FOLDER puts the usual CONN-<date> file in it; --to - is
// refused (it would have made a file named "-").
func TestDBDumpToFolder(t *testing.T) {
	invHome(t)
	dir := t.TempDir()
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite://"+filepath.Join(dir, "app.db"))
	mustRun(t, "database", "sqlite", "query", "lite", "--write", "create table t (id int)")
	backups := filepath.Join(dir, "backups")
	if err := os.Mkdir(backups, 0o700); err != nil {
		t.Fatal(err)
	}
	d := mustRun(t, "database", "sqlite", "backup", "kind:sqlite", "--to", backups)
	want := filepath.Join(backups, "lite-"+time.Now().Format("2006-01-02")+".db")
	if d["file"] != want {
		t.Fatalf("file %v, want %s", d["file"], want)
	}
	if _, err := os.Stat(want); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "USAGE", "database", "sqlite", "backup", "lite", "--to", "-")
}

// A db error's hint names the conn that was given, not the CONN
// placeholder, so it is the exact next command.
func TestDBHintNamesConn(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite://"+filepath.Join(t.TempDir(), "app.db"))
	mustRun(t, "database", "sqlite", "query", "lite", "--write", "create table t (id int)")
	e := wantCode(t, "DB_ERROR", "database", "sqlite", "query", "lite", "select * from nosuch")
	if !strings.Contains(e.Hint, "`komando database KIND query lite`") {
		t.Errorf("hint %q", e.Hint)
	}
}
