//go:build !e2elab

package releasesig

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A released komando trusts only Keys: keys_lab.go, which takes a key
// from a variable, is left out of a normal build, and the Makefile's
// release builds refuse a binary that knows that variable.
func TestNoLabKeyInReleases(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", "{{.GoFiles}} | {{.IgnoredGoFiles}}", ".").Output()
	if err != nil {
		t.Fatal("go list: ", err)
	}
	built, ignored, _ := strings.Cut(string(out), "|")
	if strings.Contains(built, "keys_lab.go") || !strings.Contains(ignored, "keys_lab.go") {
		t.Errorf("keys_lab.go is in a normal build: %s", out)
	}
	if runtime.GOOS == "windows" {
		return // no sh here; the Makefile builds releases on Linux and macOS
	}
	bin := filepath.Join(t.TempDir(), "komando")
	if err := os.WriteFile(bin, []byte("\x00KOMANDO_E2E_RELEASE_KEY\x00"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", filepath.Join("..", "..", "scripts", "no-lab-build.sh"), bin)
	if b, err := cmd.CombinedOutput(); err == nil {
		t.Errorf("no-lab-build.sh passed a binary that reads KOMANDO_E2E_RELEASE_KEY: %s", b)
	}
}
