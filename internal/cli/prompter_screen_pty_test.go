//go:build !windows

package cli

import (
	"strings"
	"testing"
)

// TestInteractiveAgentPTYReal is TestInteractiveAgentPTY on a real
// pseudo-terminal, with the switch on in the child komando: a person there
// gets the screen and the terminal back after Esc, so a refusal below is
// the start rule's. An AI agent on the same terminal, with its variable
// set or with none and an agent above it, draws no screen, leaves the
// terminal in line mode with echo on, and ends as with the switch off.
func TestInteractiveAgentPTYReal(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	invHome(t)
	env := func(more ...string) []string {
		return append([]string{"TERM=xterm-256color", "SSH_CONNECTION="}, more...)
	}
	p := startPTYEnv(t, env("KOMANDO_PTY_AS=person", "KOMANDO_PTY_SCREEN=on"))
	p.waitFor(menuGroups[0].text)
	if _, err := p.master.Write([]byte{0x1b}); err != nil { // Esc at the top leaves
		t.Fatal(err)
	}
	if code := p.exit(); code != 0 {
		t.Fatalf("a person: exit %d:\n%s", code, p.shown())
	}
	if echo, _ := p.leftTerminal(); !echo {
		t.Fatal("a person: the terminal was not put back after the screen")
	}
	for _, as := range []string{"agent", "agent-above"} {
		// komando alone, and commands that have a form and a review on the
		// screen (an add form among them): none of it for an agent
		for _, args := range [][]string{nil, {"host", "ssh", "exec"}, {"group", "create"}, {"database", "postgres", "query"}, {"host", "ssh", "add"}} {
			t.Run(as+" komando "+strings.Join(args, " "), func(t *testing.T) {
				off := startPTYEnv(t, env("KOMANDO_PTY_AS="+as, "KOMANDO_PTY_SCREEN=off"), args...)
				offCode := off.exit()
				on := startPTYEnv(t, env("KOMANDO_PTY_AS="+as, "KOMANDO_PTY_SCREEN=on"), args...)
				onCode := on.exit()
				if s := on.shown(); strings.Contains(s, menuGroups[0].text) || strings.Contains(s, "\x1b[?2004h") || strings.Contains(s, "Run this?") {
					t.Errorf("the screen was drawn for an agent:\n%q", s)
				}
				if echo, _ := on.leftTerminal(); !echo {
					t.Error("the terminal was left out of line mode")
				}
				onShown, offShown := durationMS.ReplaceAllString(on.shown(), ""), durationMS.ReplaceAllString(off.shown(), "")
				if onCode != offCode || onShown != offShown {
					t.Errorf("switch on: exit %d\n%q\nswitch off: exit %d\n%q", onCode, onShown, offCode, offShown)
				}
			})
		}
	}
}
