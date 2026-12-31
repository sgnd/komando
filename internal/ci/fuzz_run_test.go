package ci

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// runFuzz runs scripts/fuzz.sh with a go that fails the target bad, printing
// says. It returns the targets that ran, as "PACKAGE NAME", and the output.
func runFuzz(t *testing.T, bad, says, quiet string) (ran []string, out string, err error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	writeStub(t, bin, "go", `name=${6#^}
name=${name%$}
echo "$2 $name" >>"$LOG"
[ "$name" != "$BAD" ] || { printf '%s\n' "$SAYS"; exit 1; }
`)
	c := exec.Command("sh", repoPath("scripts/fuzz.sh"))
	c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LOG="+log, "BAD="+bad, "SAYS="+says, "FUZZ_QUIET="+quiet, "TMPDIR="+bin)
	b, err := c.CombinedOutput()
	l, _ := os.ReadFile(log)
	return strings.Split(strings.TrimSpace(string(l)), "\n"), string(b), err
}

// scripts/fuzz.sh runs every fuzz test of the module and names none that is
// gone: go test passes when -fuzz matches nothing.
func TestFuzzRunsEveryTarget(t *testing.T) {
	ran, out, err := runFuzz(t, "none", "", "1")
	if err != nil {
		t.Fatalf("no target failed, but: %v\n%s", err, out)
	}
	var have []string
	fn := regexp.MustCompile(`(?m)^func (Fuzz\w+)\(f \*testing\.F\)`)
	for _, top := range []string{"cmd", "internal", "scripts", "test"} {
		root := repoPath(top)
		err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
			if err != nil || !strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			dir, err := filepath.Rel(repoPath("."), filepath.Dir(p))
			for _, m := range fn.FindAllStringSubmatch(string(b), -1) {
				have = append(have, "./"+filepath.ToSlash(dir)+" "+m[1])
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range have {
		if !slices.Contains(ran, target) {
			t.Errorf("scripts/fuzz.sh does not run %s", target)
		}
	}
	for _, target := range ran {
		if !slices.Contains(have, target) {
			t.Errorf("scripts/fuzz.sh names %s, which does not exist", target)
		}
	}
}

// A failed target fails the run after every other one ran. With
// FUZZ_QUIET=1 the (public) log says what kind of failure it is, and never
// the input or the rest of go's output.
func TestFuzzSaysTheKindOfFailure(t *testing.T) {
	all, _, _ := runFuzz(t, "none", "", "1")
	const secret = "the-input"
	for _, c := range []struct{ says, kind string }{
		{"--- FAIL: FuzzPeer\n    Failing input written to testdata/fuzz/FuzzPeer/1\n    " + secret + " https://example.com", "an input breaks it"},
		{"failure while testing seed corpus entry: FuzzPeer/seed#0 " + secret, "an input breaks it"},
		{"x.go:1:2: example.com/m@v1.0.0: Get \"https://proxy.golang.org/m\": EOF " + secret + "\nFAIL x [setup failed]", "a module download failed"},
		{"x.go:1:2: undefined: y " + secret + "\nFAIL x [build failed]", "it does not build"},
		{"--- FAIL: FuzzPeer\n    context deadline exceeded " + secret, "go stopped at the time limit"},
		{"signal: killed " + secret, "for another reason"},
	} {
		ran, out, err := runFuzz(t, "FuzzPeer", c.says, "1")
		if err == nil || len(ran) != len(all) {
			t.Errorf("%s: err %v, %d of %d targets ran", c.kind, err, len(ran), len(all))
		}
		if !strings.Contains(out, "FAILED: FuzzPeer in ./internal/ppp (") || !strings.Contains(out, c.kind) {
			t.Errorf("the log does not name the target and %q:\n%s", c.kind, out)
		}
		if strings.Contains(out, secret) {
			t.Errorf("the log shows go's output:\n%s", out)
		}
	}
	if _, out, err := runFuzz(t, "FuzzPeer", secret, ""); err == nil || !strings.Contains(out, secret) {
		t.Errorf("without FUZZ_QUIET the output is shown and the run fails (err %v):\n%s", err, out)
	}
}
