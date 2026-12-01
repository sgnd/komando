package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// What body_sha256 covers, as docs/features/safety.md says, for the
// commands that do not send the hashed bytes as they are.

func sumHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// upload of a folder: a hash of the list of its files (name, size and
// SHA-256 of each), not of any one file's bytes.
func TestBodySHA256UploadFolderIsTheList(t *testing.T) {
	setHome(t, t.TempDir())
	setCallerEnv(t, "CLAUDECODE", "1")
	t.Cleanup(func() { tcl.body = nil; tcl.out.Reset() })
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := noteUpload(tcl, dir, nil); err != nil {
		t.Fatal(err)
	}
	list := fmt.Sprintf("a.txt  3 bytes  %s\n", sumHex([]byte("hi\n")))
	if tcl.body == nil || tcl.body.sha256() != sumHex([]byte(list)) {
		t.Errorf("body_sha256 is not of the file list %q: %+v", list, tcl.body)
	}
}
