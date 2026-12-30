package ci

import (
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// scripts/start-time.sh with one binary only measures it (every run on main
// prints its times); with two it still fails when the first starts slower.
func TestStartTimeAloneOnlyMeasures(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the script needs GNU date")
	}
	dir := t.TempDir()
	fast := writeStub(t, dir, "fast", "exit 0\n")
	slow := writeStub(t, dir, "slow", "sleep 0.05\n")
	run := func(args ...string) (string, error) {
		b, err := exec.Command("sh", append([]string{repoPath("scripts/start-time.sh")}, args...)...).CombinedOutput()
		return string(b), err
	}

	out, err := run(slow)
	if err != nil {
		t.Fatalf("one binary: %v\n%s", err, out)
	}
	for _, cmd := range []string{"version", "list", "guard"} {
		if !strings.Contains(out, "\n"+cmd+" ") {
			t.Errorf("one binary: no time for %s:\n%s", cmd, out)
		}
	}
	if out, err := run(slow, fast); err == nil {
		t.Errorf("a slower binary passed the comparison:\n%s", out)
	}
}
