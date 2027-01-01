package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// scripts/binary-size.sh fails one byte over the limit and for a platform
// without a limit, and every platform the Makefile releases has one.
func TestBinarySizeLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	dir := t.TempDir()
	limits, file := filepath.Join(dir, "limits.txt"), filepath.Join(dir, "binary")
	if err := os.WriteFile(limits, []byte("# a comment\nlinux/amd64 100\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		platform string
		size     int
		ok       bool
	}{{"linux/amd64", 100, true}, {"linux/amd64", 101, false}, {"linux/arm64", 1, false}} {
		if err := os.WriteFile(file, make([]byte, c.size), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("sh", repoPath("scripts/binary-size.sh"), c.platform, file, limits).CombinedOutput()
		if (err == nil) != c.ok {
			t.Errorf("%s, %d bytes: %v, want ok=%v\n%s", c.platform, c.size, err, c.ok, out)
		}
	}

	mk, err := os.ReadFile(repoPath("Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	platforms := regexp.MustCompile(`(?m)^PLATFORMS := (.*)$`).FindSubmatch(mk)
	if platforms == nil {
		t.Fatal("the Makefile has no PLATFORMS line")
	}
	for _, p := range strings.Fields(string(platforms[1])) {
		if out, err := exec.Command("sh", repoPath("scripts/binary-size.sh"), p, file).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", p, err, out)
		}
	}
}
