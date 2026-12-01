//go:build !windows

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/rundir"
)

// heldWindowFile is holdWindowFile on a new file in a folder of its own.
func heldWindowFile(t *testing.T, text string) (dir string, f *os.File, show string, check func() error) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := rundir.Create(dir, "window")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	show, _, check, done, err := holdWindowFile(f, text)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(done)
	return dir, f, show, check
}

// An untouched file passes; the same bytes written again through a
// handle do not: the change time moved, so the window may have shown
// something else in between.
func TestHoldWindowFileWrittenAgain(t *testing.T) {
	const text = "the request"
	_, f, _, check := heldWindowFile(t, text)
	if err := check(); err != nil {
		t.Fatalf("untouched: %v", err)
	}
	time.Sleep(30 * time.Millisecond) // past a coarse file clock tick
	if _, err := f.WriteAt([]byte(text), 0); err != nil {
		t.Fatal(err)
	}
	if err := check(); !errors.Is(err, errTextChanged) {
		t.Errorf("written again: %v, want errTextChanged", err)
	}
}

// BSD (and macOS, where the tests run): kdialog reads the file by its
// name. The run folder moved away and a folder with a planted file of the
// same text in its place: the name no longer leads to komando's file, so
// the answer is a no. On Linux the file has no name (/dev/fd/3).
func TestHoldWindowFileNameLeadsElsewhere(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("on Linux kdialog reads the inherited descriptor, not a name")
	}
	const text = "the request"
	dir, _, show, check := heldWindowFile(t, text)
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(show, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := check(); !errors.Is(err, errTextChanged) {
		t.Errorf("the name leads to a planted file: %v, want errTextChanged", err)
	}
}

// Linux: the file has no name while the window is up, and kdialog gets
// the descriptor it inherits.
func TestHoldWindowFileLinuxHasNoName(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	_, f, show, check := heldWindowFile(t, "the request")
	if show != "/dev/fd/3" {
		t.Errorf("kdialog reads %q, want /dev/fd/3", show)
	}
	if _, err := os.Lstat(f.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file still has its name: %v", err)
	}
	if err := check(); err != nil {
		t.Errorf("untouched: %v", err)
	}
}
