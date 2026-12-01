package ci

import (
	"bufio"
	"go/build/constraint"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

// mutationKinds are the mutation slugs scripts/mutation.sh runs by default (its
// MUTATION_SLUGS default). Every file on a line of targets.txt gets each of them
// exactly once: a line without a fifth field runs all of them, a line with one
// runs only the slugs it names, so a big file can be split over several lines.
var mutationKinds = []string{"ER", "IF", "IT", "NR"}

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

// mutationLine is one line of targets.txt.
type mutationLine struct {
	files []string // the source files of the line
	tests string   // the test file globs and the package: every line of one file keeps the same
	kinds []string // the mutation slugs of the line (mutationKinds when the fifth field is absent)
}

// mutationLines reads targets.txt: family -> its line.
func mutationLines(t *testing.T) map[string]mutationLine {
	t.Helper()
	b, err := os.ReadFile(repoPath(mutationTargets))
	if err != nil {
		t.Fatal(err)
	}
	fams := map[string]mutationLine{}
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "|")
		if len(f) != 4 && len(f) != 5 {
			t.Fatalf("%s: want FAMILY|SOURCE GLOB|TEST FILE GLOB|GO PACKAGE[|MUTATION KINDS]: %q", mutationTargets, l)
		}
		if _, dup := fams[f[0]]; dup {
			t.Errorf("%s: family %s is on two lines", mutationTargets, f[0])
		}
		kinds := mutationKinds
		if len(f) == 5 {
			kinds = nil
			seen := map[string]bool{}
			for _, k := range strings.Split(f[4], ",") {
				switch {
				case !contains(mutationKinds, k):
					t.Errorf("%s: family %s: %q is not one of %s", mutationTargets, f[0], k, strings.Join(mutationKinds, ","))
				case seen[k]:
					t.Errorf("%s: family %s: kind %s is named twice", mutationTargets, f[0], k)
				}
				seen[k] = true
				kinds = append(kinds, k)
			}
			if f[4] == "" || len(kinds) == len(mutationKinds) {
				t.Errorf("%s: family %s: the fifth field is empty or names every kind: leave it out", mutationTargets, f[0])
			}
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
		fams[f[0]] = mutationLine{files: srcs, tests: f[2] + "|" + f[3], kinds: kinds}
	}
	if len(fams) == 0 {
		t.Fatalf("%s holds no family", mutationTargets)
	}
	return fams
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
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

	// file -> mutation kind -> the line that runs it. A file may be on several
	// lines only to split its kinds; each kind runs exactly once.
	onLine := map[string]map[string]string{}
	testsOf := map[string]string{}
	for fam, line := range fams {
		for _, f := range line.files {
			if onLine[f] == nil {
				onLine[f] = map[string]string{}
			}
			if prev, ok := testsOf[f]; ok && prev != line.tests {
				t.Errorf("%s is on lines with different test files or package (line %s differs): a mutant would be killed by one set and not the other", f, fam)
			}
			testsOf[f] = line.tests
			for _, k := range line.kinds {
				if prev, dup := onLine[f][k]; dup {
					t.Errorf("%s: kind %s runs on two lines: %s and %s", f, k, prev, fam)
				}
				onLine[f][k] = fam
			}
			if !builtOnCI(t, f) {
				t.Errorf("%s is on line %s of %s but the ubuntu job never compiles it: every mutant would survive; list it in %s instead", f, fam, mutationTargets, mutationNotMutated)
			}
		}
	}

	for f, kinds := range onLine {
		for _, k := range mutationKinds {
			if _, ok := kinds[k]; !ok {
				t.Errorf("%s: kind %s is on no line: its mutants never run (a file split over lines must name every kind once)", f, k)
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

// TestMutationScriptDefaultKinds keeps the kinds this test counts equal to the
// default of scripts/mutation.sh: a slug added to one and not the other would
// leave a file's mutants half run, or fail every line.
func TestMutationScriptDefaultKinds(t *testing.T) {
	b, err := os.ReadFile(repoPath("scripts/mutation.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^SLUGS=\$\{MUTATION_SLUGS:-([A-Z,]+)\}$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("scripts/mutation.sh: no line SLUGS=${MUTATION_SLUGS:-...}")
	}
	if got, want := string(m[1]), strings.Join(mutationKinds, ","); got != want {
		t.Errorf("scripts/mutation.sh runs %s by default, this test counts %s", got, want)
	}
}

// mutationPlan runs scripts/mutation.sh in plan mode (MUTATION_PLAN=1: it prints
// what it would mutate and stops before it needs mewt, jq, go or a scratch copy)
// and returns the lines "FAMILY|KINDS|FILE", sorted. files are the FILE arguments.
func mutationPlan(t *testing.T, files []string, env ...string) []string {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not on the path")
	}
	cmd := exec.Command(bash, append([]string{"scripts/mutation.sh"}, files...)...)
	cmd.Dir = repoPath(".")
	cmd.Env = append(os.Environ(), append([]string{"MUTATION_PLAN=1", "MUTATION_FAMILY=", "MUTATION_SLUGS="}, env...)...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("mutation.sh in plan mode: %v\n%s", err, out)
	}
	lines := strings.Fields(strings.ReplaceAll(string(out), "\t", "|"))
	sort.Strings(lines)
	return lines
}

// TestMutationPlan holds scripts/mutation.sh to targets.txt: the script reads the
// fifth field the way this test does, one mutation run per file and kind set.
func TestMutationPlan(t *testing.T) {
	fams := mutationLines(t)
	var want []string
	for fam, line := range fams {
		for _, f := range line.files {
			want = append(want, fam+"|"+strings.Join(line.kinds, ",")+"|"+f)
		}
	}
	sort.Strings(want)

	t.Run("every line", func(t *testing.T) {
		got := mutationPlan(t, nil)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("plan of scripts/mutation.sh differs from targets.txt\n got: %v\nwant: %v", got, want)
		}
	})

	t.Run("one family", func(t *testing.T) {
		var fam string
		for name, line := range fams {
			if len(line.kinds) < len(mutationKinds) {
				fam = name
				break
			}
		}
		if fam == "" {
			t.Skip("no line has a fifth field")
		}
		var wantOne []string
		for _, w := range want {
			if strings.HasPrefix(w, fam+"|") {
				wantOne = append(wantOne, w)
			}
		}
		got := mutationPlan(t, nil, "MUTATION_FAMILY="+fam)
		if strings.Join(got, "\n") != strings.Join(wantOne, "\n") {
			t.Errorf("plan of family %s\n got: %v\nwant: %v", fam, got, wantOne)
		}
	})

	t.Run("MUTATION_SLUGS overrides the fifth field", func(t *testing.T) {
		got := mutationPlan(t, nil, "MUTATION_SLUGS=COS")
		if len(got) != len(want) {
			t.Fatalf("plan has %d entries, targets.txt %d", len(got), len(want))
		}
		for _, g := range got {
			if !strings.Contains(g, "|COS|") {
				t.Errorf("%s: want the kinds COS", g)
			}
		}
	})

	t.Run("one file on several lines", func(t *testing.T) {
		var split string
		count := map[string]int{}
		for _, line := range fams {
			for _, f := range line.files {
				if count[f]++; count[f] == 2 {
					split = f
				}
			}
		}
		if split == "" {
			t.Skip("no file is on two lines")
		}
		var wantFile []string
		for _, w := range want {
			if strings.HasSuffix(w, "|"+split) {
				wantFile = append(wantFile, w)
			}
		}
		got := mutationPlan(t, []string{split})
		if strings.Join(got, "\n") != strings.Join(wantFile, "\n") {
			t.Errorf("plan of %s\n got: %v\nwant: %v", split, got, wantFile)
		}
	})
}
