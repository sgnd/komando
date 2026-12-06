//go:build !windows

package sealdb

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// changeTime is the file's change time in nanoseconds.
func changeTime(t *testing.T, path string) int64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ctim.Nano()
}

// An open of a store whose mode is already 0600 changes nothing about the
// file: `status --changed` reads its change time, and a chmod moves it
// even to the same mode.
func TestOpenLeavesARightModeAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	made, err := Create(ctx, path, key(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	made.Close()
	before := changeTime(t, path)
	time.Sleep(20 * time.Millisecond) // a chmod now would give a later change time
	d := open(t, path)
	d.Close()
	if after := changeTime(t, path); after != before {
		t.Errorf("an open of a store at 0600 moved its change time from %d to %d", before, after)
	}
}

// The special bits count as a wider mode: a store with setuid set is
// opened back to plain 0600.
func TestOpenClearsTheSpecialBits(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root keeps bits a person cannot set; the case is a person's store")
	}
	path := filepath.Join(t.TempDir(), "store.db")
	made, err := Create(ctx, path, key(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	made.Close()
	if err := os.Chmod(path, 0o600|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode()&os.ModeSetuid == 0 {
		t.Skipf("this file system did not keep setuid on the file (%v)", err)
	}
	d := open(t, path)
	d.Close()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky); got != 0o600 {
		t.Errorf("mode after open %v, want plain 0600", got)
	}
}
