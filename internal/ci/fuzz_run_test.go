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

// scripts/fuzz.sh runs every target, also after one failed, fails then, and
// with FUZZ_QUIET=1 keeps the failing input out of the (public) log. Every
// target it names exists: go test passes when -fuzz matches nothing.
func TestFuzzRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	const input = "the input that failed"
	run := func(bad, quiet string) (calls []string, out string, err error) {
		bin := t.TempDir()
		log := filepath.Join(bin, "log")
		writeStub(t, bin, "go", `echo "$2 $6" >>"$LOG"
[ "$6" != "^$BAD\$" ] || { echo "`+input+`"; exit 1; }
`)
		c := exec.Command("sh", repoPath("scripts/fuzz.sh"))
		c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LOG="+log, "BAD="+bad, "FUZZ_QUIET="+quiet, "TMPDIR="+bin)
		b, err := c.CombinedOutput()
		l, _ := os.ReadFile(log)
		return strings.Split(strings.TrimSpace(string(l)), "\n"), string(b), err
	}

	calls, out, err := run("none", "1")
	if err != nil {
		t.Fatalf("no target failed, but: %v\n%s", err, out)
	}
	if len(calls) < 17 {
		t.Errorf("only %d targets ran", len(calls))
	}
	for _, call := range calls {
		pkg, pattern, _ := strings.Cut(call, " ")
		name := strings.TrimSuffix(strings.TrimPrefix(pattern, "^"), "$")
		if !hasFuzzTest(t, pkg, name) {
			t.Errorf("%s has no fuzz test %s", pkg, name)
		}
	}

	quiet, out, err := run("FuzzMaskJSON", "1")
	if err == nil || len(quiet) != len(calls) {
		t.Errorf("a failed target: err %v, %d of %d targets ran", err, len(quiet), len(calls))
	}
	if strings.Contains(out, input) || !strings.Contains(out, "FAILED: FuzzMaskJSON in ./internal/out") {
		t.Errorf("FUZZ_QUIET=1 must name the target and not its input:\n%s", out)
	}
	if _, out, err := run("FuzzMaskJSON", ""); err == nil || !strings.Contains(out, input) {
		t.Errorf("without FUZZ_QUIET the input is shown and the run fails (err %v):\n%s", err, out)
	}
}

// hasFuzzTest reports whether the package at pkg (./internal/...) has the
// fuzz test name.
func hasFuzzTest(t *testing.T, pkg, name string) bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(repoPath(pkg), "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?m)^func ` + regexp.QuoteMeta(name) + `\(`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if fn.Match(b) {
			return true
		}
	}
	return false
}
