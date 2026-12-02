package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A file with more than one name is compared with the protected files by
// identity. When komando cannot read that identity (how many names it
// has, which file it is, which file a protected one is), it cannot say
// the file is not komando's data, so the file is refused, also with
// --reveal; a file with one name is read as before.
func TestHardLinkRefusedWhenIdentityCannotBeRead(t *testing.T) {
	noAgent(t)
	kh, _, proj := agentFiles(t)
	key := filepath.Join(kh, "vault.key")
	notes := filepath.Join(proj, "notes.txt")
	if err := os.Link(key, notes); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	plain := filepath.Join(proj, "deploy.sh")
	n := asAgent(t, true, true)
	defer func() { setGate(tcl, false, gateReveal) }()
	failed := errors.New("the identity call failed")
	failFor := func(want string) func(string) (fileKey, error) {
		return func(p string) (fileKey, error) {
			if p == want {
				return fileKey{}, failed
			}
			return fileIdentity(p)
		}
	}
	read := func(p string) string {
		if _, err := readLocalFile(tcl, p); err != nil {
			if e := toErr(err); e != nil {
				return e.Code
			}
			return err.Error()
		}
		return ""
	}
	for _, c := range []struct {
		name     string
		names    func(string, os.FileInfo) (uint64, error)
		identity func(string) (fileKey, error)
		plain    string // what a file with one name gives
	}{
		{"names", func(string, os.FileInfo) (uint64, error) { return 0, failed }, fileIdentity, "SENSITIVE_FILE"},
		{"the file asked about", fileLinks, failFor(notes), ""},
		{"a protected file", fileLinks, failFor(key), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			namesOf, identityOf = c.names, c.identity
			t.Cleanup(func() { namesOf, identityOf = fileLinks, fileIdentity })
			forgetProtectedFiles(t)
			if got := read(notes); got != "SENSITIVE_FILE" {
				t.Errorf("a hard link read while its identity cannot be read: %q", got)
			}
			if d := checkTool(tcl, "Read", map[string]any{"file_path": notes}, filepath.Dir(proj), ""); !d.Deny {
				t.Error("guard: a hard link allowed while its identity cannot be read")
			}
			setGate(tcl, true, gateReveal)
			if got := read(notes); got != "SENSITIVE_FILE" {
				t.Errorf("--reveal let a hard link through while its identity cannot be read: %q", got)
			}
			setGate(tcl, false, gateReveal)
			if _, err := readImportFile(tcl, notes); err == nil {
				t.Error("an import read a hard link while its identity cannot be read")
			}
			if got := read(plain); got != c.plain {
				t.Errorf("a file with one name: %q, want %q", got, c.plain)
			}
		})
	}
	if *n != 0 {
		t.Errorf("a refused read asked the user: %d windows", *n)
	}
	// the platform's own answers find the link
	forgetProtectedFiles(t)
	if got := read(notes); got != "SENSITIVE_FILE" {
		t.Errorf("a hard link to komando's data: %q", got)
	}
}

// forgetProtectedFiles drops the protected files kept from an earlier
// lookup, so the next one reads them with the identity call in place.
func forgetProtectedFiles(t *testing.T) {
	t.Helper()
	protectedFiles.Lock()
	protectedFiles.key, protectedFiles.files = "", nil
	protectedFiles.Unlock()
	t.Cleanup(func() {
		protectedFiles.Lock()
		protectedFiles.key, protectedFiles.files = "", nil
		protectedFiles.Unlock()
	})
}
