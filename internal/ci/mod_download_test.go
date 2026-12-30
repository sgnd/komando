package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// scripts/mod-download.sh survives a failed download, and gives up after the
// third, so a module that is really gone still fails the job.
func TestModDownloadTriesAgain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	for _, c := range []struct {
		failures string
		ok       bool
		tries    int
	}{{"0", true, 1}, {"1", true, 2}, {"2", true, 3}, {"9", false, 3}} {
		bin := t.TempDir()
		log := filepath.Join(bin, "log")
		writeStub(t, bin, "go", `echo "$*" >>"$LOG"
[ "$(grep -c . "$LOG")" -gt "$FAILURES" ]
`)
		cmd := exec.Command("sh", repoPath("scripts/mod-download.sh"))
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LOG="+log, "FAILURES="+c.failures, "MOD_DOWNLOAD_WAIT=0")
		out, err := cmd.CombinedOutput()
		if (err == nil) != c.ok {
			t.Errorf("%s failed downloads: %v, want ok=%v\n%s", c.failures, err, c.ok, out)
		}
		b, _ := os.ReadFile(log)
		if got := strings.Count(string(b), "mod download\n"); got != c.tries {
			t.Errorf("%s failed downloads: %d tries, want %d", c.failures, got, c.tries)
		}
	}
}

// The e2e lab gives komando an empty home, and go keeps this computer's
// caches: with the caches in the empty home, every check that runs go
// downloaded every module again.
func TestLabKeepsTheGoCaches(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	home, tmp := t.TempDir(), t.TempDir()
	cmd := exec.Command("bash", "-e", "-c", `unset GOMODCACHE GOCACHE GOPATH XDG_CACHE_HOME
before="$(go env GOMODCACHE) $(go env GOCACHE)"
. "$1"
lab_env
[ "$HOME" != "$OUTER" ] || { echo "the lab kept the home"; exit 1; }
after="$(go env GOMODCACHE) $(go env GOCACHE)"
[ "$before" = "$after" ] || { echo "before: $before"; echo "after: $after"; exit 1; }
`, "bash", repoPath("test/e2e/lab_env.sh"))
	cmd.Env = append(os.Environ(), "HOME="+home, "OUTER="+home, "TMPDIR="+tmp)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, b)
	}
}
