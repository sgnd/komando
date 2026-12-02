//go:build !windows

package cli

import (
	"strings"
	"testing"
)

// F6: after a command from the menu stops, Enter goes back to its form with
// every answer kept, on the last question (here the name that is taken), and
// a command that worked says Enter goes back to the menu.
func TestScreenFormPTYBackToTheFormAfterAStop(t *testing.T) {
	p := screenPTYAt(t, 80)
	p.waitFor(menuGroups[0].text)
	p.toPath("host", "ssh", "rename")
	p.waitFor("Server:")
	p.press("\r") // web1
	p.waitFor("New name, like web2:")
	p.press("web2") // taken: the other saved server is called that
	p.press("\r")
	p.waitFor("Run this?")
	p.press("\r")
	p.waitFor("Enter back to the form | Q quit")
	if strings.Contains(p.shown()[strings.LastIndex(p.shown(), "Run this?"):], "Enter back to the menu") {
		t.Error("a stop that left a form says Enter goes back to the menu")
	}
	p.press("\r")
	p.waitFor("New name, like web2: web2")
	e := p.termNow(80)
	if got := beforeCursor(e); got != "New name, like web2: web2" {
		t.Fatalf("back in the form, the text left of the cursor is %q, want the answer kept. The screen:\n%s", got, e.Picture())
	}
	if !strings.Contains(strings.Join(e.Screen(), "\n"), "Server: web1") {
		t.Errorf("the first answer is not above the question:\n%s", e.Picture())
	}
	p.press("\x15") // Ctrl-U: clear the name
	p.press("web3")
	p.press("\r")
	p.waitFor("Run this?")
	p.press("\r")
	p.waitFor("Enter back to the menu | Q quit") // it worked: the menu
	p.press("q")
	if code := p.exit(); code != 0 {
		t.Errorf("exit %d, want 0:\n%s", code, p.shown())
	}
}
