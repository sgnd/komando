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
// then sleeps for STUB_SLEEP seconds (or exits with STUB_FAIL at once), `results`
// prints the JSON in results.json.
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
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755 // make runs scripts/mutation.sh directly
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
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
    [ -z "$STUB_FAIL" ] || exit "$STUB_FAIL"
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

// runLimit runs the copied script (MUTATION_OUT is dist/survivors.tsv); it returns its exit code and stderr.
func runLimit(t *testing.T, root, stub string, env ...string) (code int, stderr, out string) {
	t.Helper()
	return runLimitCmd(t, root, stub, []string{"bash", filepath.Join(root, "scripts", "mutation.sh")}, env...)
}

// runLimitCmd is runLimit for another command line (make mutation).
func runLimitCmd(t *testing.T, root, stub string, argv []string, env ...string) (code int, stderr, out string) {
	t.Helper()
	outFile := filepath.Join(root, "dist", "survivors.tsv")
	cmd := exec.Command(argv[0], argv[1:]...)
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

// marker reads the stop marker next to the survivor list ("" when there is none).
func marker(root string) string {
	b, _ := os.ReadFile(filepath.Join(root, "dist", "survivors.stopped"))
	return strings.TrimSpace(string(b))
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
		// F1: the list is uploaded with a marker, so a stopped family never reads as a clean one
		if got := marker(root); got != "1 of 3" {
			t.Errorf("stop marker = %q, want %q", got, "1 of 3")
		}
	})

	t.Run("without sqlite3 the counts are unknown, not 0 of 0", func(t *testing.T) {
		root, stub := limitTree(t, resultsClean)
		code, stderr, _ := runLimit(t, root, stub, "STUB_SLEEP=20", "MUTATION_LIMIT=0.05", "MUTATION_SQLITE=no-such-sqlite3")
		if code != 3 {
			t.Errorf("exit code %d, want 3\n%s", code, stderr)
		}
		if strings.Contains(stderr, "0 of 0") || !strings.Contains(stderr, "mutants done: unknown") {
			t.Errorf("stop message must say the counts are unknown\n%s", stderr)
		}
		if got := marker(root); got != "unknown" {
			t.Errorf("stop marker = %q, want %q", got, "unknown")
		}
	})

	t.Run("a finished run leaves no stop marker", func(t *testing.T) {
		root, stub := limitTree(t, resultsClean)
		stale := filepath.Join(root, "dist", "survivors.stopped")
		if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stale, []byte("9 of 9\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, stderr, _ := runLimit(t, root, stub, "MUTATION_LIMIT=5"); code != 0 {
			t.Fatalf("exit code %d, want 0\n%s", code, stderr)
		}
		if got := marker(root); got != "" {
			t.Errorf("stale stop marker kept: %q", got)
		}
	})

	t.Run("a mewt failure is its own exit code, not a survivor, bad input or stop", func(t *testing.T) {
		for _, rc := range []string{"1", "2", "3"} {
			root, stub := limitTree(t, resultsClean)
			code, stderr, _ := runLimit(t, root, stub, "STUB_FAIL="+rc, "MUTATION_LIMIT=5")
			if code != 4 || !strings.Contains(stderr, "mewt run failed with exit code "+rc) {
				t.Errorf("mewt exit %s: exit code %d, want 4 and the mewt code in the message\n%s", rc, code, stderr)
			}
		}
	})

	t.Run("mewt exit 124 without a limit is a failure, not a stop", func(t *testing.T) {
		root, stub := limitTree(t, resultsClean)
		code, stderr, _ := runLimit(t, root, stub, "STUB_FAIL=124")
		if code != 4 || strings.Contains(stderr, "stopped after") {
			t.Errorf("exit code %d, want 4 and no stop message\n%s", code, stderr)
		}
	})

	// F2: the job runs `make mutation`; make turns the script's exit 3 into its own 2
	// and names the 3 in its log line, which is what the docs must say.
	t.Run("through make", func(t *testing.T) {
		if _, err := exec.LookPath("make"); err != nil {
			t.Skip("make is not on the path")
		}
		root, stub := limitTree(t, resultsClean)
		mk, err := os.ReadFile(repoPath("Makefile"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "Makefile"), mk, 0o644); err != nil {
			t.Fatal(err)
		}
		code, stderr, _ := runLimitCmd(t, root, stub, []string{"make", "mutation"}, "STUB_SLEEP=20", "MUTATION_LIMIT=0.05")
		if code != 2 || !strings.Contains(stderr, "Error 3") {
			t.Errorf("make exit code %d, want 2 with the script's code in \"Error 3\"\n%s", code, stderr)
		}
		if got := marker(root); got != "1 of 3" {
			t.Errorf("stop marker = %q, want %q (the marker, not the exit code, is what the report reads)", got, "1 of 3")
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
