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
