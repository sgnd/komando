//go:build !e2elab

package releasesig

import (
	"bytes"
	"errors"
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
	for _, c := range []struct {
		name    string
		content string
		code    int
	}{
		{"reads the release key", "\x00KOMANDO_E2E_RELEASE_KEY\x00", 1},
		{"reads the account home", "\x00KOMANDO_E2E_ACCOUNT_HOME\x00", 1},
		{"a release binary", "\x00KOMANDO_HOME\x00KOMANDO_E2E\x00", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, stderr := noLabBuild(t, c.content)
			if code != c.code {
				t.Fatalf("no-lab-build.sh ended with %d, want %d; stderr: %s", code, c.code, stderr)
			}
			if c.code == 1 && !strings.Contains(stderr, "e2elab") {
				t.Errorf("no-lab-build.sh refused without naming the e2elab tag: %s", stderr)
			}
		})
	}
}

// noLabBuild runs scripts/no-lab-build.sh on a file holding content: its
// exit status and what it wrote to stderr.
func noLabBuild(t *testing.T, content string) (int, string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "komando")
	if err := os.WriteFile(bin, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd := exec.Command("sh", filepath.Join("..", "..", "scripts", "no-lab-build.sh"), bin)
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, stderr.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), stderr.String()
	}
	t.Fatalf("no-lab-build.sh did not run: %v", err)
	return 0, ""
}
