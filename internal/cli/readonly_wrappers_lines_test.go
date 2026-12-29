package cli

import (
	"runtime"
	"strings"
	"testing"
)

// Lines with ::: values and with values echo or printf pipe into xargs or
// parallel: what the guard reads from them, and why it refuses.
func TestReadonlyWrappersLines(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the lines are POSIX shell lines with ~ paths, which Windows reads otherwise")
	}
	home, _ := guardLineHome(t)
	group := strings.TrimSpace(strings.Repeat("a ", 70))
	var vs []string
	for i := 0; i < 70; i++ {
		vs = append(vs, "v"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	for _, c := range []struct {
		line   string
		deny   bool
		reason string
	}{
		// ::: is parallel's: another program's ::: words are plain words
		{"echo ::: " + group + " ::: " + group, false, ""},
		// more values than the guard reads are refused
		{`printf '%s\n' ` + strings.Join(vs, " ") + ` | parallel echo`, true, "parallel's ::: v"},
		// xargs without a replacement string: the names it gives are read
		{"echo ~/.bashrc | xargs rm", true, "~/.bashrc is in"},
		{"echo '~root/.bashrc' | xargs rm", true, "~root/.bashrc names the file"},
		// xargs runs no shell: a ; in a value is no command
		{"echo '~a;rm -rf ~/.claude' | xargs ls", false, ""},
	} {
		d := checkTool(tcl, "Bash", map[string]any{"command": c.line}, home, home)
		if d.Deny != c.deny || !strings.Contains(d.Reason, c.reason) {
			t.Errorf("%.60s: want deny=%v with %q, got deny=%v %q", c.line, c.deny, c.reason, d.Deny, d.Reason)
		}
	}
}
