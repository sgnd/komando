//go:build !windows

package cli

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/vault"
)

// An add form from the menu runs its lines as komando commands of their
// own, on the person's terminal: the add asks the password itself, hidden
// (--ask-password), as it does when typed. These tests run those commands
// for real (ptyKomandoEnv), against the test servers of this package, so a
// line that asks a person something meets a terminal, as it does for a
// person in the komando program.

// formSecret is a password no test output may ever show.
const formSecret = "Tq7-unseen-Zx4"

// secretPTY is a person at a pseudo-terminal with komando alone and the
// screen on, whose add forms run their commands for real; nothing is saved
// yet.
func secretPTY(t *testing.T, who string) *ptyRun {
	t.Helper()
	if testing.Short() {
		t.Skip("starts processes")
	}
	invHome(t)
	p := startPTYEnv(t, []string{"TERM=xterm-256color", "SSH_CONNECTION=", "KOMANDO_PTY_AS=" + who, "KOMANDO_PTY_SCREEN=on", ptyKomandoEnv + "=1"})
	p.waitFor(menuGroups[0].text)
	return p
}

// toHostAdd goes from the first screen to the add form of host KIND: Servers,
// host, the kind, add.
func (p *ptyRun) toHostAdd(kind string) {
	p.t.Helper()
	p.settle(func() { p.key("\r") }) // Servers
	p.settle(func() { p.key("\r") }) // host
	if kind == "winrm" {
		p.settle(func() { p.key("2") })
	}
	p.settle(func() { p.key("\r") }) // ssh or winrm
	p.settle(func() { p.key("\r") }) // add
	p.waitFor("komando host " + kind + " add")
}

// field waits for a field of the form and gives it answer (an empty answer
// keeps its default), then Enter.
func (p *ptyRun) field(label, answer string) {
	p.t.Helper()
	p.waitFor(label)
	if answer != "" {
		p.key(answer)
	}
	p.settle(func() { p.key("\r") })
}

// sshAddForm fills the form of host ssh add for a server on port, with a
// password komando keeps, not protected, and runs it from the review.
func (p *ptyRun) sshAddForm(port string) {
	p.t.Helper()
	p.toHostAdd("ssh")
	p.field("Name, like web1:", "web1")
	p.field("Address, like", "root@127.0.0.1")
	p.field("User [root]:", "")
	p.field("System [Linux]:", "")
	p.field("Port [22]:", port)
	p.field("Login [", "2") // A password: you type it next, hidden
	p.field("Production [", "2")
	p.field("One-time code [", "")
	p.waitFor("Run this?")
	p.settle(func() { p.key("\r") })
}

// noSecretAnywhere fails when the password is on the screen, in the audit
// log, or in what komando shows of web1.
func noSecretAnywhere(t *testing.T, p *ptyRun) {
	t.Helper()
	if strings.Contains(p.shown(), formSecret) {
		t.Errorf("the password was drawn:\n%s", p.shown())
	}
	b, _ := json.Marshal(mustRun(t, "audit", "list", "--limit", "20"))
	if strings.Contains(string(b), formSecret) {
		t.Errorf("the password is in the audit log: %s", b)
	}
	if !strings.Contains(string(b), `"command":"host.`) {
		t.Errorf("the audit log has no row of the add, so the check above proves nothing: %s", b)
	}
}

// afterReview is what was drawn after the last review: the review shows the
// lines too, before it is taken off the screen.
func (p *ptyRun) afterReview() string {
	s := p.shown()
	if i := strings.LastIndex(s, "Run this?"); i >= 0 {
		return s[i:]
	}
	return s
}

// count is how many times s was drawn after the last review.
func (p *ptyRun) count(s string) int {
	after := p.afterReview()
	return strings.Count(after[strings.Index(after, "Enter run")+1:], s)
}

// From the menu to "saved": the add asks the password, hidden, on the
// person's terminal; the vault keeps it as web1-pass; the test after it logs
// in with it. Each line is printed once, as it runs; the result is said in
// words; the password is nowhere.
func TestScreenAddSSHPasswordSaved(t *testing.T) {
	p := secretPTY(t, "person")
	port, tries, _ := passwordSSHD(t, formSecret)
	p.sshAddForm(port)
	p.answer("Password for web1 (it stays hidden): ", formSecret+"\r")
	p.waitFor(screenReturnLine)
	if n := p.count("$ komando host ssh add web1 root@127.0.0.1 --port=" + port + " --ask-password"); n != 1 {
		t.Errorf("the add line is printed %d times, want once:\n%s", n, p.shown())
	}
	if n := p.count("$ komando test web1"); n != 1 {
		t.Errorf("the test line is printed %d times, want once:\n%s", n, p.shown())
	}
	if strings.Contains(p.shown(), "NEEDS_PERSON") {
		t.Fatalf("the add found no terminal:\n%s", p.shown())
	}
	if !strings.Contains(p.shown(), "Saved: web1 is in your list, and komando logged in to it.") {
		t.Errorf("no result in words:\n%s", p.shown())
	}
	if v, err := vault.Get("web1-pass"); err != nil || v != formSecret {
		t.Errorf("the vault does not hold the password as web1-pass (err %v)", err)
	}
	if tries.Load() == 0 {
		t.Error("the test after the add never logged in with the password")
	}
	b, _ := json.Marshal(mustRun(t, "audit", "list", "--limit", "5"))
	if !strings.Contains(string(b), `"asked":"screen"`) {
		t.Errorf("the add's audit row does not say the menu built it: %s", b)
	}
	noSecretAnywhere(t, p)
	p.key("\r") // back to the menu: a clean screen, the old lines scrolled up
	tail := func() string { return p.shown()[strings.LastIndex(p.shown(), screenReturnLine):] }
	for end := time.Now().Add(ptyWait); time.Now().Before(end) && !strings.Contains(tail(), "komando › Servers › host › "); {
		time.Sleep(20 * time.Millisecond)
	}
	if i, j := strings.Index(tail(), screenClean), strings.Index(tail(), "komando › Servers › host › "); i < 0 || j < 0 || i > j {
		t.Errorf("the menu is not drawn on a clean window after the lines:\n%q", tail())
	}
	p.key("q")
	if code := p.exit(); code != 0 {
		t.Errorf("exit %d", code)
	}
}

// A wrong password: the add keeps the server and the password, the test
// after it cannot log in, and the person reads that, and what to do next.
func TestScreenAddSSHWrongPassword(t *testing.T) {
	p := secretPTY(t, "person")
	port, _, _ := passwordSSHD(t, "another-"+formSecret)
	p.sshAddForm(port)
	p.answer("Password for web1 (it stays hidden): ", formSecret+"\r")
	p.waitFor(screenReturnLine) // saved, only the test failed: the menu, not a form that would refuse the name again
	for _, want := range []string{"web1 is in your list, but komando could not reach it or log in.", "komando host ssh edit web1", "komando host ssh remove web1"} {
		if !strings.Contains(p.shown(), want) {
			t.Errorf("no %q:\n%s", want, p.shown())
		}
	}
	if _, e := invRun(t, "host", "ssh", "show", "web1"); e != nil {
		t.Errorf("web1 is not in the list: %s", e.Message)
	}
	noSecretAnywhere(t, p)
}

// Esc, or Ctrl-C, where the password is typed: nothing is saved (no server,
// no secret), the person reads so, and the password typed so far is nowhere.
func TestScreenAddSSHPasswordLeft(t *testing.T) {
	for name, keys := range map[string]string{"esc": "Tq7\x1b\r", "ctrl-c": "Tq7\x03"} {
		t.Run(name, func(t *testing.T) {
			p := secretPTY(t, "person")
			port, _, _ := passwordSSHD(t, formSecret)
			p.sshAddForm(port)
			p.answer("Password for web1 (it stays hidden): ", keys)
			p.waitFor(screenReturnFormLine) // it did not work: back to the form (F6)
			if !strings.Contains(p.shown(), "Nothing was saved: web1 is not in your list.") {
				t.Errorf("no result in words:\n%s", p.shown())
			}
			if _, e := invRun(t, "host", "ssh", "show", "web1"); e == nil {
				t.Error("web1 was saved")
			}
			if _, err := vault.Get("web1-pass"); !errors.Is(err, vault.ErrNotFound) {
				t.Errorf("a secret web1-pass was stored (err %v)", err)
			}
			if strings.Contains(p.shown(), "Tq7") {
				t.Errorf("what was typed was drawn:\n%s", p.shown())
			}
			if p.count("$ komando test web1") != 0 {
				t.Errorf("the test ran after the add stopped:\n%s", p.shown())
			}
		})
	}
}

// The same for a Windows server over WinRM: the add asks the password on the
// person's terminal and keeps it; here no server answers, so the person reads
// that it is saved but not reached, and what to do next.
func TestScreenAddWinRMPasswordSaved(t *testing.T) {
	p := secretPTY(t, "person")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close() // nothing listens there: the test cannot reach it
	p.toHostAdd("winrm")
	p.field("Name, like", "asfa")
	p.field("Address, like", "127.0.0.1")
	p.field("User [", "")
	p.field("Password [", "") // I type it next: always asked now, as the ssh form asks
	p.field("Port [", port)   // nothing listens there: the test after the add fails at once
	p.field("Production [", "2")
	for range 6 { // the rest keep their defaults, up to the review
		if strings.Contains(p.shown(), "Run this?") {
			break
		}
		p.settle(func() { p.key("\r") })
	}
	p.waitFor("Run this?")
	p.settle(func() { p.key("\r") })
	p.answer("Password for asfa (it stays hidden): ", formSecret+"\r")
	p.waitFor(screenReturnLine) // saved, only the test failed: the menu, not a form that would refuse the name again
	if strings.Contains(p.shown(), "NEEDS_PERSON") {
		t.Fatalf("the add found no terminal:\n%s", p.shown())
	}
	if v, err := vault.Get("asfa-pass"); err != nil || v != formSecret {
		t.Errorf("the vault does not hold the password as asfa-pass (err %v)", err)
	}
	if !strings.Contains(p.shown(), "asfa is in your list, but komando could not reach it or log in.") {
		t.Errorf("no result in words:\n%s", p.shown())
	}
	noSecretAnywhere(t, p)
}

// An AI agent, or one with an agent among the processes above, at a real
// terminal never gets the password question: --ask-password stops with
// NEEDS_PERSON and nothing is saved, typed or not.
func TestAskPasswordAgentAtATerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	for _, who := range []string{"agent", "agent-above"} {
		t.Run(who, func(t *testing.T) {
			invHome(t)
			p := startPTYEnv(t, []string{"TERM=xterm-256color", "SSH_CONNECTION=", "KOMANDO_PTY_AS=" + who, "KOMANDO_PTY_SCREEN=on", ptyKomandoEnv + "=1"},
				"host", "ssh", "add", "web1", "root@127.0.0.1", "--ask-password")
			if code := p.exit(); code != 6 {
				t.Errorf("exit %d, want 6:\n%s", code, p.shown())
			}
			if strings.Contains(p.shown(), "Password for") || !strings.Contains(p.shown(), "NEEDS_PERSON") {
				t.Errorf("the agent was asked, or not told NEEDS_PERSON:\n%s", p.shown())
			}
			if _, e := invRun(t, "host", "ssh", "show", "web1"); e == nil {
				t.Error("web1 was saved")
			}
		})
	}
}

// The cursor at the add's own password question is where the hidden typing
// goes, right after the question, and stays there while the person types
// (nothing is drawn).
func TestScreenAddPasswordCursorAtTheQuestion(t *testing.T) {
	p := secretPTY(t, "person")
	port, _, _ := passwordSSHD(t, formSecret)
	p.sshAddForm(port)
	const q = "Password for web1 (it stays hidden): "
	p.waitFor(q)
	p.settle(func() {})
	if got := beforeCursor(p.termNow(80)); got != q {
		t.Fatalf("at the password question the text left of the cursor is %q, want %q. The screen:\n%s", got, q, p.termNow(80).Picture())
	}
	p.press("Tq7")
	if got := beforeCursor(p.termNow(80)); got != q {
		t.Fatalf("after typing the text left of the cursor is %q, want %q", got, q)
	}
	p.key("\x03")
}

// The cursor on the Login list of the ssh add form sits at the start of the
// highlighted row, the row of a password saved before too.
func TestScreenAddSavedPasswordCursorOnTheRow(t *testing.T) {
	p := secretPTY(t, "person")
	saveSecrets(t, "web1-pass")
	p.toHostAdd("ssh")
	p.field("Name, like web1:", "web1")
	p.field("Address, like", "root@127.0.0.1")
	p.field("User [root]:", "")
	p.field("System [Linux]:", "")
	p.field("Port [22]:", "")
	p.waitFor("Saved password web1-pass")
	p.press("3") // the row after A password
	e := p.termNow(80)
	r, c := e.Cursor()
	if line := e.Screen()[r]; c != 0 || !strings.Contains(line, "Saved password web1-pass") {
		t.Fatalf("the cursor is on %q at column %d. The screen:\n%s", line, c, e.Picture())
	}
	p.key("\x03")
}

// After an add that saved nothing (Esc at the password), Enter goes back
// to the form with the answers kept (F6), and the password typed so far is
// in none of them: the form never had it, and nothing draws it again.
func TestScreenAddBackToTheFormKeepsNoSecret(t *testing.T) {
	p := secretPTY(t, "person")
	port, _, _ := passwordSSHD(t, formSecret)
	p.sshAddForm(port)
	p.answer("Password for web1 (it stays hidden): ", "Tq7\x1b\r")
	p.waitFor(screenReturnFormLine)
	before := len(p.shown())
	again := func() string { return p.shown()[before:] }
	waitAgain := func(s string) {
		t.Helper()
		for end := time.Now().Add(ptyWait); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if strings.Contains(again(), s) {
				return
			}
		}
		t.Fatalf("%q never showed after the way back:\n%s", s, again())
	}
	p.key("\r")
	waitAgain("Name, like web1: web1") // the form again, on its last question, the answers above it
	p.settle(func() {})
	for range 6 { // Enter on what is left, up to the review
		if strings.Contains(again(), "Run this?") {
			break
		}
		p.settle(func() { p.key("\r") })
	}
	waitAgain("$ komando host ssh add web1 root@127.0.0.1 --port=" + port + " --ask-password")
	if strings.Contains(again(), "already") {
		t.Errorf("the form refused an answer it kept:\n%s", again())
	}
	if strings.Contains(p.shown(), "Tq7") {
		t.Errorf("what was typed at the password was drawn:\n%s", p.shown())
	}
	p.key("\x03")
}

// After an add that saved the server and only its test failed, Enter goes
// back to the menu: the form would refuse the name, which is taken now, and
// the lines above say what to do next (edit, test again, remove).
func TestScreenAddSavedButNotReachedGoesToTheMenu(t *testing.T) {
	p := secretPTY(t, "person")
	port, _, _ := passwordSSHD(t, "another-"+formSecret)
	p.sshAddForm(port)
	p.answer("Password for web1 (it stays hidden): ", formSecret+"\r")
	p.waitFor("web1 is in your list, but komando could not reach it or log in.")
	p.waitFor(screenReturnLine)
	if strings.Contains(p.shown(), screenReturnFormLine) {
		t.Errorf("it offers the form again for a server it saved:\n%s", p.shown())
	}
	p.key("q")
	p.exit()
}

// An edit walked with Enter alone runs nothing from the menu: the review
// said nothing changes, and Enter on it says nothing was changed and goes
// back to the menu, with no error. The typed command keeps its own answer
// (USAGE) for agents and scripts.
func TestScreenEditWithNothingRunsNothing(t *testing.T) {
	p := screenPTY(t)                // web1 is saved
	p.settle(func() { p.key("\r") }) // Servers
	p.settle(func() { p.key("\r") }) // host
	p.settle(func() { p.key("\r") }) // ssh
	p.settle(func() { p.key("2") })  // edit
	p.settle(func() { p.key("\r") })
	p.waitFor("komando host ssh edit")
	p.settle(func() { p.key("\r") }) // web1
	for range 20 {
		if strings.Contains(p.shown(), "Run this?") {
			break
		}
		p.settle(func() { p.key("\r") })
	}
	p.waitFor("Nothing changes: every answer was left as it is.")
	p.key("\r")
	p.waitFor("Nothing was changed: every answer was left as it is.")
	p.waitFor(screenReturnLine)
	if s := p.shown(); strings.Contains(s, "nothing to change") || strings.Contains(s, "USAGE") {
		t.Errorf("the menu ran the edit and showed its error:\n%s", s)
	}
	p.key("q")
	if code := p.exit(); code != 0 {
		t.Errorf("exit %d", code)
	}
	if _, e := invRun(t, "host", "ssh", "edit", "web1"); e == nil || e.Code != "USAGE" {
		t.Errorf("the typed edit with nothing to change: %+v, want USAGE", e)
	}
}

// The protected question shows exactly what will run, and a person who
// answers no at the terminal is not told to run it again in a terminal.
func TestProtectedQuestionShowsTheCommand(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5", "--protected")
	p := startPTYEnv(t, []string{"TERM=xterm-256color", "SSH_CONNECTION=", "KOMANDO_PTY_AS=person"}, "host", "ssh", "exec", "web1", "--", "uptime")
	p.answer("Continue? [y/N] ", "n\r")
	p.exit()
	s := p.shown()
	if !strings.Contains(s, "web1 (protected): about to run `komando host ssh exec web1 -- uptime`, which can change it. Continue? [y/N]") {
		t.Errorf("the protected question does not show what will run, on which server and why it asks:\n%s", s)
	}
	if strings.Contains(strings.ToLower(s), "in a terminal") {
		t.Errorf("a person at a terminal is told to run it again in a terminal:\n%s", s)
	}
}
