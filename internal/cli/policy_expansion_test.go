package cli

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// The agent guard reads a line with its own reader (guard_shell.go): a
// command that starts with an expansion that is empty when it runs is the
// command after it there too, so what the guard refuses without the
// expansion it refuses with it.
func TestGuardReadsACommandAfterAnExpansion(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, line := range []string{"cat ~/.komando/store.db", "rm -rf ~/.komando", "printenv"} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); !d.Deny {
			t.Fatalf("%s: the guard does not refuse it without an expansion", line)
		}
		for _, p := range []string{"$(true) ", "`true` ", "${x:-} ", "$UNSET ", "$@ ", "$(true)"} {
			if d := checkTool(tcl, "Bash", map[string]any{"command": p + line}, home, home); !d.Deny {
				t.Errorf("%q: the guard lets it through", p+line)
			}
		}
	}
}

// A command that starts with an expansion stops on the rule of the command
// after it, and the approval window shows the line as it was typed.
func TestApprovalWindowShowsALineThatStartsWithAnExpansion(t *testing.T) {
	saved := tcl.args
	t.Cleanup(func() { tcl.args = saved; setGate(tcl, false, gateAllowDangerous, gateYes) })
	setCallerEnv(t, "CLAUDECODE", "1")
	var texts []string
	savedAsk := askOnScreen
	askOnScreen = func(_ *call, text string) (bool, bool) { texts = append(texts, text); return false, true }
	t.Cleanup(func() { askOnScreen = savedAsk; resetApproval() })
	st := &store.State{Hosts: map[string]*store.Host{"web": {Name: "web", Address: "10.0.0.1"}}}
	setGate(tcl, true, gateAllowDangerous, gateYes)
	for _, cmd := range []string{"$(true) rm -rf /var/lib", "$UNSET rm -rf /var/lib", "${x:-}rm -rf /var/lib"} {
		resetApproval()
		texts = nil
		tcl.args = []string{"komando", "host", "ssh", "exec", "web", "--allow-dangerous", "--", cmd}
		if err := Guard(tcl, st, []*store.Host{st.Hosts["web"]}, cmd, true); err == nil {
			t.Errorf("%q: the person said no, but it passed", cmd)
		}
		if len(texts) != 1 {
			t.Errorf("%q: %d windows, want 1", cmd, len(texts))
			continue
		}
		for _, want := range []string{"komando host ssh exec web --allow-dangerous -- '" + cmd + "'\n", "Why komando asks: [rm-system-dir"} {
			if !strings.Contains(texts[0], want) {
				t.Errorf("%q: window text has no %q: %q", cmd, want, texts[0])
			}
		}
	}
}

// A read-only key reads a command by its own list of known programs
// (readonly.go): a first word that is an expansion is not on it, so the
// command after it is refused too.
func TestReadOnlyKeyRefusesACommandAfterAnExpansion(t *testing.T) {
	for _, p := range []string{"$(true) ", "`true` ", "${x:-} ", "$UNSET ", "$@ ", "$(true)", "${x}"} {
		for _, cmd := range []string{"rm -rf /app/data", "systemctl restart nginx", "tee /etc/hosts"} {
			if why := readOnlyCheck(p+cmd, 0); why == "" {
				t.Errorf("%q: a read-only key lets it through", p+cmd)
			}
		}
	}
}
