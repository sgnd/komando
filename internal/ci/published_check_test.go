package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// scripts/published-check.sh installs the release, then the one before it in
// version order (v0.9.0 before v0.10.0; a tag without a release is passed
// over), and fails when an installed komando
// is not the version asked for or cannot read the store. curl is a stand-in
// that hands out an installer of a stand-in komando.
func TestPublishedCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	root, bin := t.TempDir(), t.TempDir()
	script, err := os.ReadFile(repoPath("scripts/published-check.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "scripts", "published-check.sh"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	git := [][]string{{"init", "-q"}, {"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "x"}}
	for _, tag := range []string{"v0.8.0", "v0.9.0", "v0.10.0", "v0.10.1-rc.1", "v0.11.0"} {
		git = append(git, []string{"-c", "tag.gpgsign=false", "tag", tag})
	}
	for _, args := range git {
		if b, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, b)
		}
	}
	writeStub(t, bin, "curl", `for url; do :; done
case "$url" in
*/checksums.txt)
  case " $NO_RELEASE " in *"/$(basename "$(dirname "$url")") "*) printf 404 ;; *) printf '%s' "$SITE_SAYS" ;; esac
  exit 0
  ;;
esac
while [ "$1" != -o ]; do shift; done
cat >"$2" <<'EOF'
printf '#!/bin/sh\n[ "$1" = list ] && exit %s\necho %s\n' "$LIST_EXIT" "${SAYS:-$KOMANDO_VERSION}" >"$KOMANDO_INSTALL_DIR/komando"
chmod 755 "$KOMANDO_INSTALL_DIR/komando"
EOF
`)
	run := func(tag string, env ...string) (string, error) {
		c := exec.Command("sh", filepath.Join(root, "scripts", "published-check.sh"), tag)
		c.Env = append(append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LIST_EXIT=0", "SAYS=", "NO_RELEASE=", "SITE_SAYS=200"), env...)
		b, err := c.CombinedOutput()
		return string(b), err
	}

	if out, err := run("v0.10.0"); err != nil || !strings.Contains(out, "v0.10.0 installs and runs, and so does v0.9.0") {
		t.Errorf("v0.10.0: %v\n%s", err, out)
	}
	if out, err := run("v0.11.0"); err != nil || !strings.Contains(out, "so does v0.10.0 after it") {
		t.Errorf("v0.11.0 must go back to v0.10.0, not to a release candidate: %v\n%s", err, out)
	}
	if out, err := run("v0.11.0", "NO_RELEASE=/v0.10.0"); err != nil || !strings.Contains(out, "so does v0.9.0 after it") {
		t.Errorf("v0.10.0 has a tag and no release, so v0.11.0 must go back to v0.9.0: %v\n%s", err, out)
	}
	if out, err := run("v0.11.0", "SITE_SAYS=503"); err == nil {
		t.Errorf("a site that does not answer was read as an answer:\n%s", out)
	}
	if out, err := run("v0.10.0", "SAYS=v0.8.0"); err == nil {
		t.Errorf("a komando of another version passed:\n%s", out)
	}
	if out, err := run("v0.10.0", "LIST_EXIT=1"); err == nil {
		t.Errorf("a komando that cannot list its store passed:\n%s", out)
	}
	if out, err := run("v0.8.0"); err == nil {
		t.Errorf("the first release has nothing to go back to, but passed:\n%s", out)
	}
}
