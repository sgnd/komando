//go:build !windows

package cli

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// protectedPTY is a person at a real pseudo-terminal with the switch on,
// one protected server, and `host ssh remove` typed without its target, so
// the form opens.
func protectedPTY(t *testing.T) *ptyRun {
	t.Helper()
	if testing.Short() {
		t.Skip("starts processes")
	}
	invHome(t)
	mustRun(t, "host", "ssh", "add", "prod1", "u@10.0.0.1", "--protected")
	return startPTYEnv(t, []string{"TERM=xterm-256color", "SSH_CONNECTION=", "KOMANDO_PTY_AS=person", "KOMANDO_PTY_SCREEN=on"}, "host", "ssh", "remove")
}

// Enter on the review is the one answer to Run it?, shown once. A confirm
// that belongs to the command itself is still asked, after the screen has
// closed: a protected server asks its [y/N], and a no there changes nothing.
func TestScreenFormPTYOwnConfirmStillAsked(t *testing.T) {
	for _, c := range []struct {
		name, key string
		code      int
		kept      bool
	}{{"no", "n\r", out.ExitPolicy, true}, {"yes", "y\r", 0, false}} {
		t.Run(c.name, func(t *testing.T) {
			p := protectedPTY(t)
			p.waitFor("komando host ssh remove")
			p.reviewOf(0)
			p.waitFor("$ komando host ssh remove prod1")
			p.key("\r") // Enter on the review
			p.answer("[y/N] ", c.key)
			if code := p.exit(); code != c.code {
				t.Fatalf("exit %d, want %d:\n%s", code, c.code, p.shown())
			}
			s := p.shown()
			if strings.Count(s, "[y/N]") != 1 || !strings.Contains(s, "prod1 (protected)") {
				t.Errorf("the protected server's own question was not asked once:\n%s", s)
			}
			if strings.Contains(s, "Run it?") { // Enter on the review was that question's answer
				t.Errorf("Run it? was asked after the review:\n%s", s)
			}
			if echo, _ := p.leftTerminal(); !echo {
				t.Error("the terminal was not put back")
			}
			_, err := invRun(t, "host", "ssh", "show", "prod1")
			if (err == nil) != c.kept {
				t.Errorf("host kept = %v, want %v", err == nil, c.kept)
			}
		})
	}
}

// An agent never reaches the screen, and so never the review or its
// confirm: with the switch on, the same line gives the same output and
// exit code as with it off, and nothing of the screen is drawn.
func TestScreenFormPTYAgentNeverReachesTheReviewOrTheConfirm(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	for _, as := range []string{"agent", "agent-above"} {
		t.Run(as, func(t *testing.T) {
			invHome(t)
			mustRun(t, "host", "ssh", "add", "prod1", "u@10.0.0.1", "--protected")
			env := func(sw string) []string {
				return []string{"TERM=xterm-256color", "SSH_CONNECTION=", "KOMANDO_PTY_AS=" + as, "KOMANDO_PTY_SCREEN=" + sw}
			}
			off := startPTYEnv(t, env("off"), "host", "ssh", "remove")
			offCode := off.exit()
			on := startPTYEnv(t, env("on"), "host", "ssh", "remove")
			onCode := on.exit()
			if s := on.shown(); strings.Contains(s, "Run this?") || strings.Contains(s, "\x1b[?2004h") || strings.Contains(s, "[y/N]") {
				t.Errorf("the screen or a confirm was drawn for an agent:\n%q", s)
			}
			if onCode != offCode || durationMS.ReplaceAllString(on.shown(), "") != durationMS.ReplaceAllString(off.shown(), "") {
				t.Errorf("switch on: exit %d\n%q\nswitch off: exit %d\n%q", onCode, on.shown(), offCode, off.shown())
			}
			if _, err := invRun(t, "host", "ssh", "show", "prod1"); err != nil {
				t.Errorf("the host was removed: %s", err.Message)
			}
		})
	}
}

// Tab skips to the next field, Shift-Tab goes back to the one before, and
// ? shows the help of the field you are on (behind ? only) and ? again hides it.
func TestScreenFormPTYTabShiftTabAndHelp(t *testing.T) {
	p := screenPTY(t)
	p.toGroupCreate()
	since := func(press func()) string {
		was := len(p.shown())
		p.settle(press)
		return p.shown()[was:]
	}
	if s := p.shown(); !strings.Contains(s[strings.LastIndex(s, "komando group create"):], "Group, like") {
		t.Fatalf("the form does not start at its first field:\n%s", s)
	}
	next := since(func() { p.key("\t") })
	// the field left stays above as its line; the next one is asked below it
	if !strings.Contains(next, "Members") || !strings.Contains(next, "komando group create") {
		t.Errorf("Tab did not go to the next field:\n%q", next)
	}
	back := since(func() { p.key("\x1b[Z") })
	if !strings.Contains(back, "Group, like") || strings.Contains(back, "Members") {
		t.Errorf("Shift-Tab did not go back to the first field:\n%q", back)
	}
	// the help is only behind ?: the first ? shows it, a second ? hides it
	if help := since(func() { p.key("?") }); !strings.Contains(help, "Type a new name") {
		t.Errorf("? did not show the help line:\n%q", help)
	}
	if hidden := since(func() { p.key("?") }); strings.Contains(hidden, "Type a new name") {
		t.Errorf("a second ? did not hide the help line:\n%q", hidden)
	}
	p.key("\x03")
	if code := p.exit(); code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, p.shown())
	}
	if echo, _ := p.leftTerminal(); !echo {
		t.Error("the terminal was not put back")
	}
}
