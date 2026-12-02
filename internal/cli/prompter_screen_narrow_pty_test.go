//go:build !windows

package cli

import (
	"regexp"
	"strings"
	"testing"

	kitterm "github.com/sgnd/komando/internal/cli/kit/term"
)

// F8: the menu opens in a window 40 columns wide and nothing is wider than
// the window; a window narrower than 40 says why there is no menu, and the
// plain help does not cut a word in the middle.
func TestScreenMenuPTYAt40Columns(t *testing.T) {
	p := screenPTYAt(t, 40)
	p.waitFor("Servers")
	p.settle(func() {})
	e := p.termNow(40)
	var rows []string
	for _, l := range e.Screen() {
		if w := kitterm.DisplayWidth(l); w > 40 {
			t.Errorf("a line %d columns wide in a 40-column window: %q", w, l)
		}
		rows = append(rows, l)
	}
	if got := strings.Join(rows, "\n"); !strings.Contains(got, "1. Servers") || !strings.Contains(got, "Enter open") {
		t.Errorf("the menu did not open at 40 columns:\n%s", e.Picture())
	}
	p.press("\x03")
	p.exit()
}

func TestScreenMenuPTYTooNarrowSaysWhy(t *testing.T) {
	p := screenPTYAt(t, 30)
	p.waitFor("This window is 30 columns") // the message is wrapped at the window's width
	p.exit()
	shown := strings.ReplaceAll(p.shown(), "\r\n", "\n")
	if flat := strings.Join(strings.Fields(shown), " "); !strings.Contains(flat, "This window is 30 columns by 24 rows; the menu needs 40 by 12. Make it larger, or read komando --help.") {
		t.Errorf("the message is not whole:\n%s", shown)
	}
	if !strings.Contains(shown, "START") {
		t.Fatalf("no plain help after the message:\n%s", shown)
	}
	for _, l := range strings.Split(shown, "\n") {
		l = regexp.MustCompile("\x1b\\[[?0-9;]*[A-Za-z]").ReplaceAllString(l, "") // the screen's own switches
		if strings.HasPrefix(strings.TrimSpace(l), "$ komando") {
			continue // an example stays whole, so it can be copied
		}
		if w := kitterm.DisplayWidth(l); w > 30 {
			t.Errorf("a line %d columns wide in a 30-column window: %q", w, l)
		}
	}
	for _, cut := range []string{"upda\n", "pol\n", "agen\n"} { // the words the report saw cut in the middle
		if strings.Contains(shown, cut) {
			t.Errorf("a word is cut in the middle (%q):\n%s", cut, shown)
		}
	}
}
