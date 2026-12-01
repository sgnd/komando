//go:build !windows

package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// screenPTY is a person at a real pseudo-terminal with the switch on in
// the child komando, one saved server, and komando typed alone.
func screenPTY(t *testing.T) *ptyRun {
	t.Helper()
	if testing.Short() {
		t.Skip("starts processes")
	}
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
	p := startPTYEnv(t, []string{"TERM=xterm-256color", "SSH_CONNECTION=", "KOMANDO_PTY_AS=person", "KOMANDO_PTY_SCREEN=on"})
	p.waitFor(menuGroups[0].text)
	return p
}

// key types s once komando has drawn what it drew before: a lone Esc
// needs the short wait after it, or the next byte would join it.
func (p *ptyRun) key(s string) {
	p.t.Helper()
	time.Sleep(150 * time.Millisecond)
	if _, err := p.master.WriteString(s); err != nil {
		p.t.Fatal(err)
	}
}

// settle does press, then waits until komando has drawn its answer: the
// output grows and then stays still for a moment. An Enter sent before
// the review is drawn would run it.
func (p *ptyRun) settle(press func()) {
	p.t.Helper()
	was := len(p.shown())
	press()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && len(p.shown()) == was {
		time.Sleep(20 * time.Millisecond)
	}
	for last := -1; last != len(p.shown()); {
		last = len(p.shown())
		time.Sleep(150 * time.Millisecond)
	}
}

// toGroupCreate opens the form of group create from the first screen:
// a search for group, then create on its screen.
func (p *ptyRun) toGroupCreate() {
	p.t.Helper()
	p.key("group")
	p.key("\r")
	p.waitFor("create")
	p.key("create")
	p.key("\r")
	p.waitFor("komando group create")
}

// reviewOf presses Enter, field after field, until the review shows (the
// optional fields keep what they have), and returns how many reviews were
// drawn by then.
func (p *ptyRun) reviewOf(before int) int {
	p.t.Helper()
	for range 20 {
		if n := strings.Count(p.shown(), "Run this?"); n > before {
			return n
		}
		p.settle(func() { p.key("\r") })
	}
	p.t.Fatalf("no review after 20 Enters:\n%s", p.shown())
	return 0
}

// The whole way: the menu opens the command's form, the answers make the
// line, the review shows it, Esc goes back to the form with the answers
// kept, Enter on the review runs it. The line printed is the line that
// ran and the line the audit names, and the audit says the screen built it.
func TestScreenFormPTYRunsTheReviewedLine(t *testing.T) {
	p := screenPTY(t)
	p.toGroupCreate()
	p.key("web")
	p.key("\r")
	p.waitFor("web1") // the target, picked from the saved names
	n := p.reviewOf(0)
	p.waitFor("$ komando group create web web1")
	p.key("\x1b") // back to the form
	n = p.reviewOf(n)
	if !strings.Contains(p.shown()[strings.LastIndex(p.shown(), "Run this?"):], "group create web web1") {
		t.Fatalf("the answers were not kept after Esc:\n%s", p.shown())
	}
	p.key("\r")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, p.shown())
	}
	if echo, _ := p.leftTerminal(); !echo {
		t.Error("the terminal was not put back")
	}
	if s := p.shown(); !strings.Contains(s, "$ komando group create web web1\r\n") || strings.Contains(s, "Run it?") {
		t.Errorf("the line was not printed, or Run it? asked again after the review:\n%s", s)
	}
	b, _ := json.Marshal(mustRun(t, "audit", "list", "--limit", "5"))
	// the audit names the command by its id and the line by its fields
	for _, want := range []string{`"command":"group.create"`, `"group":"web"`, `"hosts":["web1"]`, `"asked":"screen"`, `"confirmed":["Run this?"]`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the audit has no %s: %s", want, b)
		}
	}
	if _, e := invRun(t, "group", "show", "web"); e != nil {
		t.Errorf("the group was not made: %s", e.Message)
	}
}

// Ctrl-C on the form stops: nothing runs, the terminal is put back, exit 1.
func TestScreenFormPTYCtrlC(t *testing.T) {
	p := screenPTY(t)
	p.toGroupCreate()
	p.key("\x03")
	if code := p.exit(); code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, p.shown())
	}
	if echo, _ := p.leftTerminal(); !echo {
		t.Error("the terminal was not put back")
	}
	if !strings.Contains(p.shown(), "Stopped. Nothing was run.") {
		t.Errorf("no stop line:\n%s", p.shown())
	}
	if _, e := invRun(t, "group", "show", "web"); e == nil {
		t.Error("a group was made")
	}
}

// Esc on the form's first field goes back to the menu, the search that
// found the command kept; Esc there clears it, then goes up and leaves
// quietly: nothing runs, exit 0.
func TestScreenFormPTYEscBackToTheMenu(t *testing.T) {
	p := screenPTY(t)
	p.toGroupCreate()
	p.key("\x1b") // the form: back to group's screen, the search kept
	p.key("\x1b") // clears the search
	p.key("\x1b") // up to the first screen
	p.key("\x1b") // leave
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, p.shown())
	}
	if echo, _ := p.leftTerminal(); !echo {
		t.Error("the terminal was not put back")
	}
	if strings.Contains(p.shown(), "Run this?") || strings.Contains(p.shown(), "$ komando") {
		t.Errorf("something was reviewed or printed:\n%s", p.shown())
	}
}

// typedPTY is a person at a real pseudo-terminal with the switch on, one
// saved server, and a command typed with something missing.
func typedPTY(t *testing.T, args ...string) *ptyRun {
	t.Helper()
	if testing.Short() {
		t.Skip("starts processes")
	}
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
	return startPTYEnv(t, []string{"TERM=xterm-256color", "SSH_CONNECTION=", "KOMANDO_PTY_AS=person", "KOMANDO_PTY_SCREEN=on"}, args...)
}

// A command typed with something missing opens its form at once, the
// typed words kept; Enter on the review runs the line, printed once and
// not asked again.
func TestScreenFormPTYTypedCommand(t *testing.T) {
	p := typedPTY(t, "group", "create", "web")
	p.waitFor("komando group create")
	p.reviewOf(0)
	p.waitFor("$ komando group create web web1")
	p.key("\r")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, p.shown())
	}
	if echo, _ := p.leftTerminal(); !echo {
		t.Error("the terminal was not put back")
	}
	if s := p.shown(); strings.Contains(s, menuGroups[0].text) || strings.Contains(s, "Run it?") {
		t.Errorf("the menu was drawn, or Run it? asked after the review:\n%s", s)
	}
	if _, e := invRun(t, "group", "show", "web"); e != nil {
		t.Errorf("the group was not made: %s", e.Message)
	}
}

// Esc out of a typed command's form stops: nothing runs, exit 1.
func TestScreenFormPTYTypedEscStops(t *testing.T) {
	p := typedPTY(t, "group", "create", "web")
	p.waitFor("komando group create")
	p.key("\x1b")
	if code := p.exit(); code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, p.shown())
	}
	if echo, _ := p.leftTerminal(); !echo {
		t.Error("the terminal was not put back")
	}
	if !strings.Contains(p.shown(), "Stopped. Nothing was run.") {
		t.Errorf("no stop line:\n%s", p.shown())
	}
	if _, e := invRun(t, "group", "show", "web"); e == nil {
		t.Error("a group was made")
	}
}
