package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// An area of the e2e lab has an empty home of its own, which is gone when the
// area ends, and go in it keeps this computer's caches: in the empty home
// every check that runs go downloaded every module again. The lab runs from
// a copy with one check of ours, and with stand-ins for docker, go and the
// komando that go builds.
func TestLabHomeAndGoCaches(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the lab's scripts are bash")
	}
	lab, bin, home, tmp := filepath.Join(t.TempDir(), "test", "e2e"), t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(lab, "checks"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"run.sh", "lib.sh", "lab_env.sh", "pty.sh"} {
		b, err := os.ReadFile(repoPath("test/e2e/" + f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(lab, f), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	seen := filepath.Join(bin, "seen")
	check := `printf '%s\n' "$HOME" "$(go env GOMODCACHE)" "$(go env GOCACHE)" >"$SEEN"` + "\n"
	if err := os.WriteFile(filepath.Join(lab, "checks", "wireguard.sh"), []byte(check), 0o644); err != nil {
		t.Fatal(err)
	}
	writeStub(t, bin, "docker", "exit 0\n")
	writeStub(t, bin, "uname", "echo Linux\n") // the lab refuses to start on a Mac
	writeStub(t, bin, "go", `case "$1 $2" in
"env GOMODCACHE") echo "${GOMODCACHE:-$HOME/go/pkg/mod}" ;;
"env GOCACHE") echo "${GOCACHE:-$HOME/.cache/go-build}" ;;
build*)
  while [ "$1" != -o ]; do shift; done
  printf '#!/bin/sh\nexit 0\n' >"$2"
  chmod 755 "$2"
  ;;
esac
`)
	c := exec.Command("bash", "-c", `unset GOMODCACHE GOCACHE E2E_HOME KEEP; exec "$0"`, filepath.Join(lab, "run.sh"))
	c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "HOME="+home, "TMPDIR="+tmp, "AREA=wireguard", "SEEN="+seen)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b, err := os.ReadFile(seen)
	if err != nil {
		t.Fatalf("the check did not run: %v\n%s", err, out)
	}
	got := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(got) != 3 {
		t.Fatalf("the check saw %q", got)
	}
	if got[0] == home {
		t.Error("the area keeps the person's home")
	}
	if want := []string{home + "/go/pkg/mod", home + "/.cache/go-build"}; got[1] != want[0] || got[2] != want[1] {
		t.Errorf("go's caches in the area are %q, want this computer's %q", got[1:], want)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("the lab leaves temporary files behind: %v", left)
	}
}
