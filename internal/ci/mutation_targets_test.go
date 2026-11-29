package ci

import (
	"bufio"
	"go/build/constraint"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// mutationPatterns are the names of the files that decide whether something is
// refused, asked, let through or sealed. Every such file is on a line of
// test/mutation/targets.txt or in test/mutation/not-mutated.txt with a reason.
var mutationPatterns = []string{
	"internal/cli/guard*.go",
	"internal/cli/gate*.go",
	"internal/cli/policy*.go",
	"internal/cli/risk*.go",
	"internal/cli/approval*.go",
	"internal/cli/personal_guard*.go",
	"internal/cli/copy_sync_guard.go",
	"internal/cli/cluster_manifest_risk.go",
	"internal/cli/sshgate*.go",
	"internal/cli/import*.go",
	"internal/policy/*.go",
	"internal/sealfile/*.go",
	"internal/sealrow/*.go",
	"internal/sealkey/*.go",
	"internal/sealdb/*.go",
	"internal/vault/*.go",
}

// goosSuffixes are the file-name suffixes that build a file for one system.
var goosSuffixes = []string{"aix", "android", "darwin", "dragonfly", "freebsd", "illumos", "ios", "js", "linux", "netbsd", "openbsd", "plan9", "solaris", "wasip1", "windows"}

var archs = map[string]bool{"386": true, "amd64": true, "arm": true, "arm64": true, "loong64": true, "mips": true, "mips64": true, "mips64le": true, "mipsle": true, "ppc64": true, "ppc64le": true, "riscv64": true, "s390x": true, "wasm": true}

const (
	mutationTargets    = "test/mutation/targets.txt"
	mutationNotMutated = "test/mutation/not-mutated.txt"
	// the GitHub job that runs the campaign is ubuntu-latest on amd64
	mutationOS   = "linux"
	mutationArch = "amd64"
)

func repoPath(rel string) string { return filepath.Join("..", "..", filepath.FromSlash(rel)) }

// globFiles returns the non-test Go files that match a repo-relative glob.
func globFiles(t *testing.T, glob string) []string {
	t.Helper()
	m, err := filepath.Glob(repoPath(glob))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range m {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		rel, err := filepath.Rel(repoPath("."), f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, filepath.ToSlash(rel))
	}
	sort.Strings(out)
	return out
}

// builtOnCI reports whether the file is compiled on the ubuntu job: its name
// has no suffix of another system and its //go:build line holds there.
func builtOnCI(t *testing.T, rel string) bool {
	t.Helper()
	// the Go rule: name_GOOS.go, name_GOARCH.go and name_GOOS_GOARCH.go
	parts := strings.Split(strings.TrimSuffix(filepath.Base(rel), ".go"), "_")
	if n := len(parts); n > 1 {
		last := parts[n-1]
		if archs[last] {
			if last != mutationArch {
				return false
			}
			if n > 2 {
				last = parts[n-2]
			}
		}
		for _, g := range goosSuffixes {
			if last == g && g != mutationOS {
				return false
			}
		}
	}
	f, err := os.Open(repoPath(rel))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "//go:build") {
			expr, err := constraint.Parse(line)
			if err != nil {
				t.Fatalf("%s: %v", rel, err)
			}
			return expr.Eval(func(tag string) bool {
				return tag == mutationOS || tag == mutationArch || tag == "unix" || tag == "gc"
			})
		}
		if strings.HasPrefix(line, "package ") {
			break
		}
	}
	return true
}

// mutationLines reads targets.txt: family -> the source files of its line.
func mutationLines(t *testing.T) map[string][]string {
	t.Helper()
	b, err := os.ReadFile(repoPath(mutationTargets))
	if err != nil {
		t.Fatal(err)
	}
	fams := map[string][]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "|")
		if len(f) != 4 {
			t.Fatalf("%s: want FAMILY|SOURCE GLOB|TEST FILE GLOB|GO PACKAGE: %q", mutationTargets, l)
		}
		if _, dup := fams[f[0]]; dup {
			t.Errorf("%s: family %s is on two lines", mutationTargets, f[0])
		}
		var srcs []string
		for _, g := range strings.Fields(f[1]) {
			m := globFiles(t, g)
			if len(m) == 0 {
				t.Errorf("%s: family %s: %s matches no source file", mutationTargets, f[0], g)
			}
			srcs = append(srcs, m...)
		}
		if tests := strings.Fields(f[2]); len(tests) == 0 {
			t.Errorf("%s: family %s has no test file glob", mutationTargets, f[0])
		} else {
			for _, g := range tests {
				m, _ := filepath.Glob(repoPath(g))
				if len(m) == 0 {
					t.Errorf("%s: family %s: test glob %s matches no file", mutationTargets, f[0], g)
				}
			}
		}
		fams[f[0]] = srcs
	}
	if len(fams) == 0 {
		t.Fatalf("%s holds no family", mutationTargets)
	}
	return fams
}

// notMutated reads not-mutated.txt: path -> reason.
func notMutated(t *testing.T) map[string]string {
	t.Helper()
	b, err := os.ReadFile(repoPath(mutationNotMutated))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		path, reason, ok := strings.Cut(l, "|")
		path, reason = strings.TrimSpace(path), strings.TrimSpace(reason)
		if !ok || path == "" || reason == "" {
			t.Errorf("%s: want PATH|REASON (a reason is required): %q", mutationNotMutated, l)
			continue
		}
		if _, dup := out[path]; dup {
			t.Errorf("%s: %s is listed twice", mutationNotMutated, path)
		}
		out[path] = reason
	}
	return out
}

// TestMutationCoverage holds the mutation campaign to the code it exists for:
// a file with a refusal-code name that is on no family line of targets.txt and
// not in not-mutated.txt (with its reason) fails, so new refusal code cannot
// stay out of the campaign by being forgotten.
func TestMutationCoverage(t *testing.T) {
	fams := mutationLines(t)
	skipped := notMutated(t)

	onLine := map[string]string{}
	for fam, files := range fams {
		for _, f := range files {
			if prev, dup := onLine[f]; dup {
				t.Errorf("%s is on two lines: %s and %s", f, prev, fam)
			}
			onLine[f] = fam
			if !builtOnCI(t, f) {
				t.Errorf("%s is on line %s of %s but the ubuntu job never compiles it: every mutant would survive; list it in %s instead", f, fam, mutationTargets, mutationNotMutated)
			}
		}
	}

	seen := map[string]bool{}
	for _, p := range mutationPatterns {
		// a pattern may match no file yet (internal/cli/gate*.go): it holds the place of code to come
		for _, f := range globFiles(t, p) {
			if seen[f] {
				continue
			}
			seen[f] = true
			_, covered := onLine[f]
			reason, listed := skipped[f]
			switch {
			case covered && listed:
				t.Errorf("%s is on a line of %s and in %s: keep one", f, mutationTargets, mutationNotMutated)
			case !covered && !listed:
				t.Errorf("%s is on no line of %s and not in %s: add it to a family line, or list it as path|reason", f, mutationTargets, mutationNotMutated)
			case listed && builtOnCI(t, f) && strings.Contains(reason, "Windows/macOS job"):
				t.Errorf("%s is built on ubuntu: its reason %q is wrong; put it on a family line", f, reason)
			}
		}
	}
	for f := range skipped {
		if _, err := os.Stat(repoPath(f)); err != nil {
			t.Errorf("%s lists %s, which does not exist: %v", mutationNotMutated, f, err)
		}
		if !seen[f] {
			t.Errorf("%s lists %s, which no refusal-code pattern matches: remove the line", mutationNotMutated, f)
		}
	}
}
