package ci

import (
	"os"
	"path/filepath"
	"testing"
)

// A mutation run removes the scratch copy it made itself, however it ends,
// and keeps the mewt config and database that explain a survivor. A folder
// named with MUTATION_DIR is the caller's and stays.
func TestMutationRemovesItsScratchCopy(t *testing.T) {
	for _, c := range []struct {
		name, results string
		env           []string
		code          int
	}{
		{"every mutant killed", resultsClean, nil, 0},
		{"a survivor", resultsSurvive, nil, 1},
		{"mewt fails", resultsClean, []string{"STUB_FAIL=1"}, 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, stub := limitTree(t, c.results)
			tmp := t.TempDir()
			code, stderr, _ := runLimit(t, root, stub, append(c.env, "MUTATION_DIR=", "TMPDIR="+tmp)...)
			if code != c.code {
				t.Fatalf("exit code %d, want %d\n%s", code, c.code, stderr)
			}
			if left, _ := filepath.Glob(filepath.Join(tmp, "mutation.*")); len(left) != 0 {
				t.Errorf("the scratch copy is left behind: %v", left)
			}
			if _, err := os.Stat(filepath.Join(root, "dist", "mewt.toml")); err != nil {
				t.Errorf("the mewt config is gone with the scratch copy: %v", err)
			}
		})
	}

	root, stub := limitTree(t, resultsClean)
	named := filepath.Join(t.TempDir(), "scratch")
	if code, stderr, _ := runLimit(t, root, stub, "MUTATION_DIR="+named); code != 0 {
		t.Fatalf("exit code %d, want 0\n%s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(named, "mewt.toml")); err != nil {
		t.Errorf("a folder named with MUTATION_DIR is not kept: %v", err)
	}
}
