package winacl

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// A file this user made is theirs, not the administrators'; Windows' own
// cmd.exe is the administrators' alone; a file outside the folder never
// passes the walk up to it.
func TestOwnerAndAccessList(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.exe")
	if err := os.WriteFile(p, []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	if AdminsAlone(p) || PathAdminsAlone(p, dir) {
		t.Error("a file this user owns and may write counts as the administrators' alone")
	}
	win, err := windows.GetWindowsDirectory()
	if err != nil {
		t.Fatal(err)
	}
	sys := filepath.Join(win, "System32")
	if !PathAdminsAlone(filepath.Join(sys, "cmd.exe"), sys) {
		t.Error("cmd.exe in System32 does not count as the administrators' alone")
	}
	if PathAdminsAlone(p, sys) {
		t.Error("a file outside the folder passed the walk up to it")
	}
}
