package ci

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runMacosSign runs scripts/macos-sign.sh with no signing secrets in an
// environment of its own, as the release job does when they are not set
// up, with MACOS_SIGNING_REQUIRED set to required ("" leaves it out). It
// returns the exit code, what the script wrote to GITHUB_OUTPUT and to the
// job summary, and its own output. Without the secrets the script stops
// before any keychain or signing step.
func runMacosSign(t *testing.T, required string) (code int, output, summary, said string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not on the path")
	}
	dir := t.TempDir()
	outFile, sumFile := filepath.Join(dir, "output"), filepath.Join(dir, "summary")
	c := exec.Command(bash, repoPath("scripts/macos-sign.sh"), filepath.Join(dir, "signed"))
	c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GITHUB_OUTPUT=" + outFile, "GITHUB_STEP_SUMMARY=" + sumFile}
	if required != "" {
		c.Env = append(c.Env, "MACOS_SIGNING_REQUIRED="+required)
	}
	b, err := c.CombinedOutput()
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		code = ee.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	o, _ := os.ReadFile(outFile)
	s, _ := os.ReadFile(sumFile)
	return code, string(o), string(s), string(b)
}

// The release job's "Sign macOS binaries" passes while it signs nothing
// when the Developer ID secrets are missing: its summary says so, and a
// release that must be signed (MACOS_SIGNING_REQUIRED=true) stops there.
func TestMacosSignSaysWhenNothingIsSigned(t *testing.T) {
	for _, c := range []struct {
		required string
		code     int
	}{{"", 0}, {"false", 0}, {"true", 1}} {
		code, output, summary, said := runMacosSign(t, c.required)
		if code != c.code {
			t.Errorf("MACOS_SIGNING_REQUIRED=%q: exit %d, want %d\n%s", c.required, code, c.code, said)
		}
		if !strings.Contains(output, "signed=false") {
			t.Errorf("MACOS_SIGNING_REQUIRED=%q: output %q", c.required, output)
		}
		if !strings.Contains(summary, "not signed with a Developer ID") || !strings.Contains(summary, "not notarized") {
			t.Errorf("MACOS_SIGNING_REQUIRED=%q: summary %q", c.required, summary)
		}
	}
	if code, _, _, said := runMacosSign(t, "yes"); code != 1 || !strings.Contains(said, "MACOS_SIGNING_REQUIRED") {
		t.Errorf("a value that is neither true nor false: exit %d\n%s", code, said)
	}
}
