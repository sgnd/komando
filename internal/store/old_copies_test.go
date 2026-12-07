package store

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

// oldCopiesHome is a komando home with one copy of each kind komando
// leaves beside the store, and files that are not such copies.
func oldCopiesHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("KOMANDO_HOME", home)
	for name, body := range map[string]string{
		"store-v0-17-backup-2026-11-25-093000.db":                        "a format-2 backup",
		"store-v0-17-backup-2026-11-25-093000.db.partial":                "half a backup",
		"store.db.before-credential-rename-2026-12-07T10-00-00Z":         "a repair copy",
		"store.db.before-credential-rename-2026-12-07T10-00-00Z-journal": "a stopped copy's journal",
		"store.db":  "the store",
		"store.key": "the key",
		"notes.txt": "not komando's",
	} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(filepath.Join(home, "store-v0-17-backup-2026-11-25-093000.db"), old, old); err != nil {
		t.Fatal(err)
	}
	return home
}

// OldCopies lists the format-2 backups and the repair copies, with their
// size and change time, and nothing else.
func TestOldCopiesListsBothKinds(t *testing.T) {
	oldCopiesHome(t)
	cs, err := OldCopies()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range cs {
		names = append(names, c.Name+" "+c.Kind)
		if c.Size == 0 || c.Modified.IsZero() {
			t.Errorf("%s: size %d, time %v", c.Name, c.Size, c.Modified)
		}
	}
	want := []string{
		"store-v0-17-backup-2026-11-25-093000.db format-2 backup",
		"store.db.before-credential-rename-2026-12-07T10-00-00Z repair copy",
	}
	if !slices.Equal(names, want) {
		t.Errorf("listed %q, want %q", names, want)
	}
}

// RemoveOldCopies removes only a name OldCopies lists now: never the store,
// its key, a file of another program, a path, a half-written backup or a
// link that looks like a copy.
func TestRemoveOldCopiesRemovesOnlyOldCopies(t *testing.T) {
	home := oldCopiesHome(t)
	for _, bad := range []string{"store.db", "store.key", "notes.txt", "../store.db", filepath.Join(home, "store.db"),
		"store-v0-17-backup-2026-11-25-093000.db.partial", "store.db.before-missing"} {
		if gone, err := RemoveOldCopies([]string{bad}); err == nil || len(gone) != 0 {
			t.Errorf("%s: removed %v, err %v", bad, gone, err)
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(home, "store.db"), filepath.Join(home, "store.db.before-link")); err != nil {
			t.Fatal(err)
		}
		if gone, err := RemoveOldCopies([]string{"store.db.before-link"}); err == nil || len(gone) != 0 {
			t.Errorf("a link: removed %v, err %v", gone, err)
		}
	}
	for _, keep := range []string{"store.db", "store.key", "notes.txt"} {
		if _, err := os.Stat(filepath.Join(home, keep)); err != nil {
			t.Errorf("%s: %v", keep, err)
		}
	}
	names := []string{"store-v0-17-backup-2026-11-25-093000.db", "store.db.before-credential-rename-2026-12-07T10-00-00Z"}
	gone, err := RemoveOldCopies(names)
	if err != nil || !slices.Equal(gone, names) {
		t.Fatalf("removed %v, err %v", gone, err)
	}
	if cs, _ := OldCopies(); len(cs) != 0 {
		t.Errorf("left: %+v", cs)
	}
}
