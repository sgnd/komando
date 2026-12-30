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

// cliTests are the names of the tests, examples and fuzz tests of internal/cli.
func cliTests(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(repoPath("internal/cli/*_test.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no test files in internal/cli: %v", err)
	}
	fn := regexp.MustCompile(`(?m)^func ((?:Test|Example|Fuzz)\w*)\(`)
	var names []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range fn.FindAllStringSubmatch(string(b), -1) {
			// a test may have one version per system, in files of the same name
			if m[1] != "TestMain" && !contains(names, m[1]) {
				names = append(names, m[1])
			}
		}
	}
	return names
}

// The unit-cli job splits internal/cli into parts: every test runs in exactly
// one of them, the merged coverage reads every part's profile, and a test
// named in a part exists. The job's own script runs here with a go that
// writes down what it was asked.
func TestCLIPartsRunEveryTestOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	b, err := os.ReadFile(repoPath(".github/workflows/ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(b)
	names := cliTests(t)
	env := os.Environ()
	for _, m := range regexp.MustCompile(`(?m)^  (CLI_\w+): '(.*)'$`).FindAllStringSubmatch(wf, -1) {
		env = append(env, m[1]+"="+m[2])
		if list, ok := strings.CutPrefix(m[2], "^("); ok {
			for _, name := range strings.Split(strings.TrimSuffix(list, ")$"), "|") {
				if !contains(names, name) {
					t.Errorf("%s names %s, which internal/cli does not have", m[1], name)
				}
			}
		}
	}
	parts := regexp.MustCompile(`(?m)^        part: \[(.*)\]$`).FindStringSubmatch(wf)
	if parts == nil {
		t.Fatal("ci.yml has no list of parts")
	}
	script := stepScript(t, "ci.yml", "Unit tests of this part, with a cover profile")
	ran := map[string]int{}
	for _, part := range strings.Split(parts[1], ", ") {
		if !strings.Contains(wf, "cover-cli/cover-cli-"+part+".out") {
			t.Errorf("the coverage floor does not read the profile of part %s", part)
		}
		run, skip := partPatterns(t, script, part, env)
		for _, name := range names {
			if (run == nil || run.MatchString(name)) && (skip == nil || !skip.MatchString(name)) {
				ran[name]++
			}
		}
	}
	for _, name := range names {
		if ran[name] != 1 {
			t.Errorf("%s runs in %d parts, want 1", name, ran[name])
		}
	}
}

// partPatterns runs the job's script for one part and returns the -run and
// -skip patterns it gives go test (nil: none).
func partPatterns(t *testing.T, script, part string, env []string) (run, skip *regexp.Regexp) {
	t.Helper()
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	writeStub(t, bin, "go", `printf '%s\n' "$@" >"$LOG"`+"\n")
	c := exec.Command("bash", "-e", "-c", script)
	c.Env = append(env[:len(env):len(env)], "PATH="+bin+":"+os.Getenv("PATH"), "LOG="+log, "PART="+part, "PROFILE=x.out")
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("part %s: %v\n%s", part, err, b)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(b)), "\n")
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "-run":
			run = regexp.MustCompile(args[i+1])
		case "-skip":
			skip = regexp.MustCompile(args[i+1])
		}
	}
	if run == nil && skip == nil {
		t.Fatalf("part %s selects every test: %v", part, args)
	}
	return run, skip
}
