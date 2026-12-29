package cli

import (
	"runtime"
	"testing"
)

// find's -fprint and its kin write the file their value names.
func TestGuardReadersLines(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the lines name /tmp and POSIX paths, which Windows reads otherwise")
	}
	home, _ := guardLineHome(t)
	clean := t.TempDir()
	for _, c := range []struct {
		line string
		deny bool
	}{
		{`find /tmp -fprint ~/.bashrc`, true},
		{`find /tmp -fls ~/.profile`, true},
		{`find /tmp -fprint /tmp/list.txt`, false},
	} {
		d := checkTool(tcl, "Bash", map[string]any{"command": c.line}, home, clean)
		if d.Deny != c.deny {
			t.Errorf("%s: want deny=%v, got deny=%v %q", c.line, c.deny, d.Deny, d.Reason)
		}
	}
}
