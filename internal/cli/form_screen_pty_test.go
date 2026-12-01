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
	p.reviewOf(n)
	if !strings.Contains(p.shown()[strings.LastIndex(p.shown(), "Run this?"):], "group create web web1") {
		t.Fatalf("the answers were not kept after Esc:\n%s", p.shown())
	}
	p.key("\r")
	p.waitFor("Enter back to the menu | Q quit") // a command from the menu: one key ends it
	p.key("q")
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
	if s := p.shown(); strings.Contains(s, menuGroups[0].text) || strings.Contains(s, "Run it?") || strings.Contains(s, "Enter back to the menu") {
		t.Errorf("the menu was drawn, or Run it? asked after the review, or the menu offered again after a typed command:\n%s", s)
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

// A command started from the menu ends, and one line under its output says
// Enter goes back to the menu, at the place the person left (UX pass 1, item
// 8). Esc then leaves it; nothing else ran.
func TestScreenFormPTYBackToTheMenuAfterACommand(t *testing.T) {
	p := screenPTY(t)
	p.toGroupCreate()
	p.key("web")
	p.key("\r")
	p.waitFor("web1")
	p.reviewOf(0)
	p.key("\r") // run it
	p.waitFor("Enter back to the menu | Q quit")
	menus := strings.Count(p.shown(), "Search: create")
	p.key("\r") // back to the menu
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(p.shown(), "Search: create") == menus && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if strings.Count(p.shown(), "Search: create") == menus {
		t.Fatalf("the menu did not come back at the place left (group, create typed):\n%s", p.shown())
	}
	p.key("\x1b") // clears the search
	p.key("\x1b") // up to the first screen
	p.key("\x1b") // leave
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, p.shown())
	}
	if echo, _ := p.leftTerminal(); !echo {
		t.Error("the terminal was not put back")
	}
	if n := strings.Count(p.shown(), "Enter back to the menu | Q quit"); n != 1 {
		t.Errorf("the return line was printed %d times, want once", n)
	}
	if _, e := invRun(t, "group", "show", "web"); e != nil {
		t.Errorf("the group was not made: %s", e.Message)
	}
}

// Q under the output ends the program with the command's exit code, the
// terminal put back.
func TestScreenFormPTYQuitAfterACommand(t *testing.T) {
	p := screenPTY(t)
	p.toGroupCreate()
	p.key("web")
	p.key("\r")
	p.waitFor("web1")
	p.reviewOf(0)
	p.key("\r")
	p.waitFor("Enter back to the menu | Q quit")
	p.key("q")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, p.shown())
	}
	if echo, _ := p.leftTerminal(); !echo {
		t.Error("the terminal was not put back")
	}
}

// Esc on the first field of a form opened from the menu goes back to the
// menu the person came from, whatever the field is: a typed line, or a list
// (UX pass 1, item 7). Nothing was run, and the program is still there.
func TestScreenFormPTYEscOnAListFieldGoesBackToTheMenu(t *testing.T) {
	p := screenPTY(t)
	p.key("host")
	p.settle(func() { p.key("\r") }) // host
	p.key("ssh")
	p.settle(func() { p.key("\r") }) // ssh
	p.key("exec")
	p.waitFor("Search: exec")
	p.settle(func() { p.key("\r") }) // the form of host ssh exec: its first field is a list of the servers
	p.waitFor("komando host ssh exec")
	menus := strings.Count(p.shown(), "Search: exec")
	p.key("\x1b")
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(p.shown(), "Search: exec") == menus && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if strings.Count(p.shown(), "Search: exec") == menus {
		t.Fatalf("Esc on the first field did not go back to the menu:\n%s", p.shown())
	}
	p.key("\x03")
	if code := p.exit(); code != 1 {
		t.Fatalf("exit %d, want 1 after Ctrl-C at the menu:\n%s", code, p.shown())
	}
}

// Ctrl-D on the first screen leaves, as Q and Esc do: nothing runs, nothing
// is said, the terminal is put back, exit 0 (T3 of the read at c819272a).
func TestScreenPTYCtrlDLeaves(t *testing.T) {
	p := screenPTY(t)
	p.key("\x04")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, p.shown())
	}
	if echo, _ := p.leftTerminal(); !echo {
		t.Error("the terminal was not put back")
	}
	if s := p.shown(); strings.Contains(s, "Stopped") || strings.Contains(s, "Run this?") {
		t.Errorf("Ctrl-D stopped or ran something:\n%s", s)
	}
}

// An add form from the screen runs its lines as commands of their own; their
// audit rows say what the screen's review said (L3). The child believes the
// variable only as a person at a terminal: here it is one, and the typed
// command's row says `asked: screen` and `confirmed: Run this?`; without the
// variable the same command says neither.
func TestScreenAskedReachesTheChildRow(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	invHome(t)
	run := func(name, who string, env ...string) string {
		t.Helper()
		p := startPTYEnv(t, append([]string{"TERM=xterm-256color", "SSH_CONNECTION=", "KOMANDO_PTY_AS=" + who}, env...), "host", "ssh", "add", name, "root@10.0.0.9")
		if code := p.exit(); code != 0 {
			t.Fatalf("exit %d:\n%s", code, p.shown())
		}
		b, _ := json.Marshal(mustRun(t, "audit", "list", "--limit", "1"))
		return string(b)
	}
	for _, c := range []struct {
		name, who string
		env       []string
		asked     bool
	}{
		{"w1", "person", nil, false},                            // typed: the row says neither
		{"w2", "person", []string{screenAskedEnv + "=1"}, true}, // a child of the screen's add form
		{"w3", "agent", []string{screenAskedEnv + "=1"}, false}, // an AI agent sets it: not believed
	} {
		row := run(c.name, c.who, c.env...)
		if got := strings.Contains(row, `"asked":"screen"`) && strings.Contains(row, `"confirmed":["Run this?"]`); got != c.asked {
			t.Errorf("%s (%s, %v): the row says the screen asked = %v, want %v: %s", c.name, c.who, c.env, got, c.asked, row)
		}
		if !c.asked && (strings.Contains(row, `"asked":"screen"`) || strings.Contains(row, "Run this?")) {
			t.Errorf("%s: a row that no screen built says it did: %s", c.name, row)
		}
	}
}
