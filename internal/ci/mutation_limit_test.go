package ci

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// limitTree builds a tiny repository around a copy of scripts/mutation.sh (the
// script finds its root from its own place), with one family, and a stub mewt
// that fakes a campaign: `run` makes a database of 3 mutants with 1 outcome and
// then sleeps for STUB_SLEEP seconds, `results` prints the JSON in results.json.
func limitTree(t *testing.T, results string) (root, stub string) {
	t.Helper()
	for _, tool := range []string{"bash", "go", "jq", "rsync", "sqlite3", "timeout"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not on the path", tool)
		}
	}
	root, stub = t.TempDir(), t.TempDir()
	script, err := os.ReadFile(repoPath("scripts/mutation.sh"))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"scripts/mutation.sh":        string(script),
		"test/mutation/targets.txt":  "t-1|a/a.go|a/a_test.go|./a\n",
		"test/mutation/accepted.txt": "",
		"go.mod":                     "module x\n\ngo 1.21\n",
		"a/a.go":                     "package a\n\nfunc One() int { return 1 }\n",
		"a/a_test.go":                "package a\n\nimport \"testing\"\n\nfunc TestOne(t *testing.T) {\n\tif One() != 1 {\n\t\tt.Fatal(\"no\")\n\t}\n}\n",
	}
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(stub, "results.json"), []byte(results), 0o644); err != nil {
		t.Fatal(err)
	}
	mewt := `#!/bin/sh
here=$(dirname "$0")
case "$1" in
  run)
    sqlite3 mewt.sqlite "create table if not exists mutants(id integer); create table if not exists outcomes(mutant_id integer); insert into mutants values (1),(2),(3); insert into outcomes values (1);"
    [ -z "$STUB_SLEEP" ] || exec sleep "$STUB_SLEEP"
    ;;
  results) cat "$here/results.json" ;;
esac
`
	if err := os.WriteFile(filepath.Join(stub, "mewt"), []byte(mewt), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, stub
}

const (
	resultsClean   = `{"results":[{"target":{"path":"a/a.go"},"mutant":{"line_offset":2,"mutation_slug":"ER","old_text":"x","new_text":"y","id":1},"outcome":{"status":"TestFail"}}]}`
	resultsSurvive = `{"results":[{"target":{"path":"a/a.go"},"mutant":{"line_offset":2,"mutation_slug":"IF","old_text":"x","new_text":"y","id":2},"outcome":{"status":"Uncaught"}}]}`
)

// runLimit runs the copied script; it returns its exit code and stderr.
func runLimit(t *testing.T, root, stub string, env ...string) (code int, stderr, out string) {
	t.Helper()
	outFile := filepath.Join(root, "dist", "survivors.tsv")
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "mutation.sh"))
	cmd.Dir = root
	cmd.Env = append(os.Environ(), append([]string{
		"PATH=" + stub + string(os.PathListSeparator) + os.Getenv("PATH"),
		"MUTATION_DIR=" + filepath.Join(t.TempDir(), "scratch"),
		"MUTATION_OUT=" + outFile,
		"MUTATION_QUIET=1",
		"MUTATION_FAMILY=",
		"MUTATION_SLUGS=",
	}, env...)...)
	var buf strings.Builder
	cmd.Stderr = &buf
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		code = ee.ExitCode()
	default:
		t.Fatal(err)
	}
	b, _ := os.ReadFile(outFile)
	return code, buf.String(), string(b)
}

// TestMutationLimit holds a job to its time limit: when MUTATION_LIMIT minutes
// pass, the mewt run is stopped, the survivor list of the mutants that finished
// is still written, the log says how far the job got, and the run fails (a
// stopped run proves nothing about the mutants it did not reach).
func TestMutationLimit(t *testing.T) {
	t.Run("stopped by the limit", func(t *testing.T) {
		root, stub := limitTree(t, resultsSurvive)
		code, stderr, out := runLimit(t, root, stub, "STUB_SLEEP=20", "MUTATION_LIMIT=0.05")
		if code != 3 {
			t.Errorf("exit code %d, want 3 (stopped by the limit)\n%s", code, stderr)
		}
		if want := "family all stopped after 0.05 minutes: 1 of 3 mutants done"; !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q\n%s", want, stderr)
		}
		if !strings.Contains(out, "a/a.go\t3\tIF\tUncaught") {
			t.Errorf("the survivor list of the finished mutants is not written:\n%q", out)
		}
	})

	t.Run("family name in the message", func(t *testing.T) {
		root, stub := limitTree(t, resultsClean)
		code, stderr, _ := runLimit(t, root, stub, "STUB_SLEEP=20", "MUTATION_LIMIT=0.05", "MUTATION_FAMILY=t-1")
		if code != 3 || !strings.Contains(stderr, "family t-1 stopped after") {
			t.Errorf("exit code %d, want 3 and the family name in the message\n%s", code, stderr)
		}
	})

	t.Run("finished inside the limit", func(t *testing.T) {
		root, stub := limitTree(t, resultsClean)
		code, stderr, _ := runLimit(t, root, stub, "MUTATION_LIMIT=5")
		if code != 0 || strings.Contains(stderr, "stopped after") {
			t.Errorf("exit code %d, want 0 and no stop message\n%s", code, stderr)
		}
	})

	t.Run("no limit set", func(t *testing.T) {
		root, stub := limitTree(t, resultsClean)
		if code, stderr, _ := runLimit(t, root, stub); code != 0 {
			t.Errorf("exit code %d, want 0\n%s", code, stderr)
		}
	})

	t.Run("a survivor of a finished run still fails with 1", func(t *testing.T) {
		root, stub := limitTree(t, resultsSurvive)
		if code, stderr, _ := runLimit(t, root, stub, "MUTATION_LIMIT=5"); code != 1 {
			t.Errorf("exit code %d, want 1\n%s", code, stderr)
		}
	})

	t.Run("a limit that is not a number", func(t *testing.T) {
		root, stub := limitTree(t, resultsClean)
		if code, stderr, _ := runLimit(t, root, stub, "MUTATION_LIMIT=soon"); code != 2 {
			t.Errorf("exit code %d, want 2\n%s", code, stderr)
		}
	})
}
