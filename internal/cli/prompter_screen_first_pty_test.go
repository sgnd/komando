//go:build !windows

package cli

import (
	"strings"
	"testing"
)

// F10: the first screen says how to get help and that Esc leaves, and
// leaving with Esc says so.
func TestScreenMenuPTYFirstScreenSaysHelpAndEsc(t *testing.T) {
	p := screenPTYAt(t, 80)
	p.waitFor(menuGroups[0].text)
	p.settle(func() {})
	lines := p.termNow(80).Screen()
	var footer string
	for _, l := range lines {
		if strings.Contains(l, "Enter open") {
			footer = l
		}
	}
	if !strings.Contains(footer, "? help") || !strings.Contains(footer, "Esc or Q quit") {
		t.Errorf("the key line is %q: it must say ? help and Esc or Q quit", footer)
	}
	p.press("\x1b")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, p.shown())
	}
	if !strings.Contains(p.shown(), "Left the menu. Nothing was run.") {
		t.Errorf("Esc left without a word:\n%s", p.shown())
	}
}
