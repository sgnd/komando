package ci

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// The last lines of install.sh name only commands the installed komando has:
// KOMANDO_VERSION may ask for a release from before one of them.
func TestInstallHintsFitTheInstalledVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	b, err := os.ReadFile(repoPath("install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	_, hints, ok := strings.Cut(string(b), "\n# What to do next")
	if !ok {
		t.Fatal("install.sh has no part that says what to do next")
	}
	const add, skill = "  komando host ssh add web1", "  komando agent skill install\n"
	// today's komando shows a command's usage; an older one does not know
	// it, or shows the help of the group above it
	today := `shift $(($# - 1)); [ "$1" = --help ] && printf 'Usage:\n  komando %s [flags]\n' "$ALL"` + "\n"
	old := "echo 'unknown command' >&2\nexit 2\n"
	group := "printf 'Usage:\\n  komando agent [command]\\n'\n"
	for _, c := range []struct {
		name, komando, prev string
		want, not           []string
	}{
		{"first install", today, "", []string{add, "  komando test web1\n", skill}, []string{"Next: komando --help"}},
		{"update", today, "/usr/local/bin/komando", []string{"Updated.", skill}, []string{add, "Next:"}},
		{"older release", old, "", []string{"Next: komando --help\n"}, []string{add, skill}},
		{"older release over another", old, "/usr/local/bin/komando", []string{"Updated.\n"}, []string{add, skill}},
		{"only the group is known", group, "", []string{"Next: komando --help\n"}, []string{add, skill}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeStub(t, dir, "komando", "ALL=\"$*\"; ALL=${ALL% --help}\n"+c.komando)
			cmd := exec.Command("sh", "-eu", "-c", "#"+hints)
			cmd.Env = append(os.Environ(), "dir="+dir, "prev="+c.prev, "os=linux", "REPO=sgnd/komando", "SHELL=/bin/sh")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for _, w := range c.want {
				if !strings.Contains(string(out), w) {
					t.Errorf("lacks %q:\n%s", w, out)
				}
			}
			for _, n := range c.not {
				if strings.Contains(string(out), n) {
					t.Errorf("says %q:\n%s", n, out)
				}
			}
		})
	}
}
