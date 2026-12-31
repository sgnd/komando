package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The release's notes step leaves the checkout as it was (an untracked file
// there marks every binary +dirty), and a link to docs/ in the changelog
// names the tag's page, because a relative link leads nowhere on a release.
func TestReleaseNotesStep(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	checkout, temp := t.TempDir(), t.TempDir()
	changelog := "# Changelog\n\n## [1.2.3] - 2026-01-02\n\n- New: [the page](docs/features/x.md#y).\n\n## [1.2.2] - 2026-01-01\n\n- Old.\n"
	if err := os.WriteFile(filepath.Join(checkout, "CHANGELOG.md"), []byte(changelog), 0o644); err != nil {
		t.Fatal(err)
	}
	c := exec.Command("bash", "-e", "-c", stepScript(t, "release.yml", "Write the release notes from CHANGELOG.md"))
	c.Dir = checkout
	c.Env = append(os.Environ(), "GITHUB_REF_NAME=v1.2.3", "RUNNER_TEMP="+temp)
	if b, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	files, err := os.ReadDir(checkout)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Errorf("the step left files in the checkout: %v", files)
	}
	b, err := os.ReadFile(filepath.Join(temp, "notes.md"))
	if err != nil {
		t.Fatal(err)
	}
	notes := string(b)
	for _, want := range []string{"[the page](https://github.com/sgnd/komando/blob/v1.2.3/docs/features/x.md#y)", "KOMANDO_VERSION=v1.2.3 sh"} {
		if !strings.Contains(notes, want) {
			t.Errorf("the notes lack %q:\n%s", want, notes)
		}
	}
	for _, not := range []string{"](docs/", "@TAG@", "Old."} {
		if strings.Contains(notes, not) {
			t.Errorf("the notes hold %q:\n%s", not, notes)
		}
	}
}

// scripts/clean-checkout.sh stops when the checkout has a change, and the
// release workflow runs it right before every build of a release binary.
func TestReleaseBuildsFromACleanCheckout(t *testing.T) {
	wf, err := os.ReadFile(repoPath(".github/workflows/release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	builds, guarded := 0, false
	for _, l := range strings.Split(string(wf), "\n") {
		switch l = strings.TrimSpace(l); {
		case l == "- run: scripts/clean-checkout.sh":
			guarded = true
		case strings.HasPrefix(l, "- run: make bins") || strings.HasPrefix(l, "- run: make dist"):
			builds++
			if !guarded {
				t.Errorf("no scripts/clean-checkout.sh right before: %s", l)
			}
			guarded = false
		case strings.HasPrefix(l, "- "):
			guarded = false
		}
	}
	if builds != 2 {
		t.Errorf("release.yml builds binaries in %d steps, want 2", builds)
	}

	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	script, err := filepath.Abs(repoPath("scripts/clean-checkout.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if b, err := exec.Command("git", "init", "-q", dir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, b)
	}
	run := func() error {
		c := exec.Command("sh", script)
		c.Dir = dir
		return c.Run()
	}
	if err := run(); err != nil {
		t.Errorf("a clean checkout is refused: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if run() == nil {
		t.Error("an untracked file is let through")
	}
}
