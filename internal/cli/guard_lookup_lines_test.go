package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// Lines whose meaning depends on how the guard follows links to places
// not made yet.
func TestGuardLookupLines(t *testing.T) {
	home, _ := guardLineHome(t)
	clean := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	// d leads to ~/x; out leads through d and .. to a key not made yet
	for name, to := range map[string]string{"d": filepath.Join(home, "x"), "out": "d/../.ssh/id_new"} {
		if err := os.Symlink(to, filepath.Join(clean, name)); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		line string
		deny bool
	}{
		// a .. in a link's text goes up from where the link before it leads
		{`echo k > out`, true},
	}
	for _, c := range cases {
		d := checkTool(tcl, "Bash", map[string]any{"command": c.line}, home, clean)
		if d.Deny != c.deny {
			t.Errorf("%q: want deny=%v, got deny=%v %q", c.line, c.deny, d.Deny, d.Reason)
		}
	}
}
