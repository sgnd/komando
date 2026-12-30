package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// make lint-all runs go vet and staticcheck for every system komando ships
// for, with a staticcheck built once for this computer, and stops when one
// system has a finding. go, gofmt and staticcheck are stand-ins here.
func TestLintAllChecksEverySystem(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Makefile needs a POSIX shell")
	}
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not on the path")
	}
	run := func(bad string) (log string, err error) {
		bin, tmp := t.TempDir(), t.TempDir()
		logFile := filepath.Join(bin, "log")
		writeStub(t, bin, "gofmt", "exit 0\n")
		writeStub(t, bin, "go", `if [ "$1" = install ]; then
  echo "install for ${GOOS:-this computer}" >>"$LOG"
  printf '#!/bin/sh\necho "staticcheck $GOOS" >>"$LOG"\n[ "$GOOS" != "$BAD" ]\n' >"$GOBIN/staticcheck"
  chmod 755 "$GOBIN/staticcheck"
else
  echo "$1 $GOOS" >>"$LOG"
fi
`)
		c := exec.Command("make", "-C", repoPath("."), "VERSION=test", "lint-all")
		c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LOG="+logFile, "BAD="+bad, "TMPDIR="+tmp, "GOOS=")
		out, err := c.CombinedOutput()
		b, _ := os.ReadFile(logFile)
		if left, _ := os.ReadDir(tmp); len(left) != 0 {
			t.Errorf("%d temporary folders are left behind", len(left))
		}
		t.Logf("make lint-all: %s", out)
		return string(b), err
	}

	log, err := run("none")
	if err != nil {
		t.Fatalf("no finding, but: %v", err)
	}
	want := "install for this computer\n"
	for _, goos := range []string{"linux", "windows", "darwin"} {
		want += "vet " + goos + "\n" + strings.Repeat("staticcheck "+goos+"\n", 2) // the module and sync/
	}
	if log != want {
		t.Errorf("ran:\n%swant:\n%s", log, want)
	}
	if _, err := run("windows"); err == nil {
		t.Error("a finding on windows did not fail lint-all")
	}
}
