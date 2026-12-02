//go:build !windows

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	kitterm "github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/vault"
)

// The tests below run komando in a child process on a pseudo-terminal, the
// way a person's terminal runs it, and type into it: Ctrl-C, Ctrl-D, a
// paste. Agent detection is off in the child (TestMain), and the child says
// a person is at the terminal, so it asks.

// TestPTYChild is komando in the child process of the pty tests.
func TestPTYChild(t *testing.T) {
	args, ok := os.LookupEnv("KOMANDO_PTY_ARGS")
	if !ok {
		t.Skip("the pty tests run it")
	}
	ptyAs(os.Getenv("KOMANDO_PTY_AS"))
	// the interactive mode's switch, on or off, in a
	// window of 80 by 24 (KOMANDO_PTY_COLS: another width): a new pty has no
	// size, a terminal window has one, and the screen needs at least 60 by 12
	// The program has the switch on, so a child that is not told "on" has
	// it off: the other pty tests ask questions on lines, not on the screen.
	sw := os.Getenv("KOMANDO_PTY_SCREEN")
	interactiveEnabled = func() bool { return sw == "on" }
	if sw != "" {
		cols := 80
		if c, err := strconv.Atoi(os.Getenv("KOMANDO_PTY_COLS")); err == nil {
			cols = c
		}
		// a child whose input is no terminal (a way-out test) has no window to size
		if err := unix.IoctlSetWinsize(int(os.Stdin.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: uint16(cols)}); err != nil && !errors.Is(err, unix.ENOTTY) {
			t.Fatal(err)
		}
	}
	// a stand-in komando for the commands this one starts (form_pertype_test.go):
	// set here, not in the environment of this child, or the child itself would be it
	if log := os.Getenv("KOMANDO_PTY_FAKE_LOG"); log != "" {
		os.Setenv(fakeKomandoEnv, log)
	}
	os.Args = []string{"komando"}
	if args != "" { // none: komando alone
		os.Args = append(os.Args, strings.Split(args, "\x1f")...)
	}
	// as in the komando program, its call is the only one running
	// (TestMain counted tcl in for the other tests)
	tcl.leave()
	code := Execute()
	// the terminal as komando leaves it (the test cannot look itself: the
	// system takes the terminal away when this process ends)
	fd := int(os.Stdin.Fd())
	tm, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	echo := err == nil && tm.Lflag&unix.ECHO != 0 && tm.Lflag&unix.ICANON != 0
	left := -1
	if old, err := term.MakeRaw(fd); err == nil { // line mode counts only finished lines
		left = kitterm.TypedAhead(fd)
		_ = term.Restore(fd, old)
	}
	_ = os.WriteFile(os.Getenv("KOMANDO_PTY_REPORT"), fmt.Appendf(nil, "%v %d", echo, left), 0o600)
	os.Exit(code)
}

// ptyAs makes this process the caller a pty test asked for (KOMANDO_PTY_AS).
func ptyAs(who string) {
	switch who {
	case "person": // whatever TERM and CI the tests run with
		promptable = func(cl *call, f string) bool { return promptGate(f, cl.isAgent(), "", "xterm") }
	case "agent": // TestMain took the agent variables away
		os.Setenv("KOMANDO_AGENT", "1")
	case "agent-above": // no agent variable, an AI agent among the processes above
		ancestorAgent = func() string { return "Claude Code" }
	}
}

// ptyKomandoEnv makes this test binary komando itself in the commands an add
// form of a pty test runs (os.Executable is this binary): they run for real,
// on the same terminal, as they do in the komando program. Without it a
// form's commands are not run (fakeKomandoChild, or no test reaches them).
const ptyKomandoEnv = "KOMANDO_PTY_KOMANDO"

// ptyKomandoChild runs komando with this process's words, as the caller the
// pty test asked for, when the test said so; the pty child itself (started
// with -test.run) goes on to TestPTYChild.
func ptyKomandoChild() {
	if os.Getenv(ptyKomandoEnv) == "" || len(os.Args) < 2 || strings.HasPrefix(os.Args[1], "-test.") {
		return
	}
	ptyAs(os.Getenv("KOMANDO_PTY_AS"))
	tcl.leave()
	os.Exit(Execute())
}

// ptyWait is how long a pty test waits for something komando should do at
// once (show a question, end): far longer than it takes, so a busy machine
// or the race detector does not fail the test. A komando that hangs still
// fails it, later.
const ptyWait = 2 * time.Minute

// ptyChildLimit ends a child komando that hangs even when its test is no
// longer there to stop it (one ran for 18 hours once).
const ptyChildLimit = "15m"

type ptyRun struct {
	t      *testing.T
	master *os.File // the side a terminal window holds: what is typed goes in here
	tty    *os.File // komando's terminal
	cmd    *exec.Cmd
	report string // where the child says how it left the terminal
	mu     sync.Mutex
	screen bytes.Buffer
}

// startPTY runs komando with args on a new pseudo-terminal.
func startPTY(t *testing.T, args ...string) *ptyRun {
	t.Helper()
	return startPTYEnv(t, nil, args...)
}

// startPTYEnv is startPTY with more environment for komando.
func startPTYEnv(t *testing.T, env []string, args ...string) *ptyRun {
	t.Helper()
	m, tty, err := openPTY()
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	p := &ptyRun{t: t, master: m, tty: tty, report: filepath.Join(t.TempDir(), "report")}
	p.cmd = exec.Command(os.Args[0], "-test.run=^TestPTYChild$", "-test.timeout="+ptyChildLimit)
	p.cmd.Env = append(append(environWithout("CI"), "KOMANDO_PTY_ARGS="+strings.Join(args, "\x1f"), "KOMANDO_PTY_REPORT="+p.report, "KOMANDO_OUTPUT=text"), env...)
	// this process took the passphrase out of its environment; the child
	// needs it for every command, as a person's own shell would give it
	if pass := vault.Passphrase(); pass != "" {
		p.cmd.Env = append(p.cmd.Env, "KOMANDO_VAULT_PASS="+pass)
	}
	p.cmd.Stdin, p.cmd.Stdout, p.cmd.Stderr = tty, tty, tty
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := m.Read(b)
			p.mu.Lock()
			p.screen.Write(b[:max(n, 0)])
			p.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		if p.cmd.ProcessState == nil {
			_ = p.cmd.Process.Kill()
			_ = p.cmd.Wait()
		}
		m.Close()
		tty.Close()
	})
	return p
}

func (p *ptyRun) shown() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.screen.String()
}

// waitFor waits until s is on the screen.
func (p *ptyRun) waitFor(s string) {
	p.t.Helper()
	for end := time.Now().Add(ptyWait); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if strings.Contains(p.shown(), s) {
			return
		}
	}
	p.t.Fatalf("%q never showed; the screen:\n%s", s, p.shown())
}

// answer waits for the question q, then types s.
func (p *ptyRun) answer(q, s string) {
	p.t.Helper()
	p.waitFor(q)
	time.Sleep(200 * time.Millisecond) // komando reads from here on
	if _, err := p.master.WriteString(s); err != nil {
		p.t.Fatal(err)
	}
}

// exit waits for komando to end and returns its exit code.
func (p *ptyRun) exit() int {
	p.t.Helper()
	return p.exitWithin(ptyWait)
}

// exitWithin is exit for a command that may take longer than most: sealing
// or opening a file runs a key derivation made to be slow.
func (p *ptyRun) exitWithin(d time.Duration) int {
	p.t.Helper()
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(d):
		_ = p.cmd.Process.Kill()
		<-done
		p.t.Fatalf("komando went on waiting; the screen:\n%s", p.shown())
	}
	return p.cmd.ProcessState.ExitCode()
}

// leftTerminal says how komando left the terminal when it ended: back in
// line mode with echo on, and how many bytes still wait to be read (what
// the shell would read, and run, next).
func (p *ptyRun) leftTerminal() (echo bool, left int) {
	p.t.Helper()
	b, err := os.ReadFile(p.report)
	if err != nil {
		p.t.Fatalf("komando reported nothing: %v", err)
	}
	var e string
	if _, err := fmt.Sscan(string(b), &e, &left); err != nil {
		p.t.Fatalf("report %q: %v", b, err)
	}
	return e == "true", left
}

// sameLine: the line of the screen that holds s also holds q.
func sameLine(screen, q, s string) bool {
	for _, l := range strings.Split(screen, "\n") {
		if strings.Contains(l, s) {
			return strings.Contains(l, q)
		}
	}
	return false
}

func TestPTYCtrlCAtYesNo(t *testing.T) {
	for _, key := range []string{"\x03", "\x04"} { // Ctrl-C, Ctrl-D
		invHome(t)
		mustRun(t, "host", "ssh", "add", "web", "u@10.0.0.1", "--protected")
		p := startPTY(t, "host", "ssh", "remove", "web")
		p.answer("[y/N] ", key)
		if code := p.exit(); code != out.ExitPolicy {
			t.Errorf("%q: exit %d, want %d; the screen:\n%s", key, code, out.ExitPolicy, p.shown())
		}
		p.waitFor("Nothing was changed on web.")
		screen := p.shown()
		if !strings.Contains(screen, "Cancelled.") || sameLine(screen, "[y/N]", "Cancelled") || strings.Contains(screen, "Error:") {
			t.Errorf("%q: want 'cancelled' on a line of its own:\n%s", key, screen)
		}
		if echo, _ := p.leftTerminal(); !echo {
			t.Errorf("%q: echo stayed off", key)
		}
		mustRun(t, "host", "ssh", "show", "web") // still there
	}
}

func TestPTYCtrlCAtHiddenPrompt(t *testing.T) {
	invHome(t)
	p := startPTY(t, "credential", "password", "add", "s1")
	p.answer("(it stays hidden): ", "half-typed")
	time.Sleep(100 * time.Millisecond)
	p.master.WriteString("\x03")
	if code := p.exit(); code != out.ExitError {
		t.Errorf("exit %d, want %d; the screen:\n%s", code, out.ExitError, p.shown())
	}
	p.waitFor("Stopped (Ctrl-C)")
	screen := p.shown()
	if !strings.Contains(screen, "CANCELLED") || sameLine(screen, "hidden", "Stopped (Ctrl-C)") {
		t.Errorf("want CANCELLED on a line of its own:\n%s", screen)
	}
	if strings.Contains(screen, "half-typed") {
		t.Errorf("the hidden answer showed:\n%s", screen)
	}
	if !strings.Contains(screen, "Stopped (Ctrl-C) at the question; the answer was not saved") {
		t.Errorf("the stop does not say whether the answer was saved:\n%s", screen)
	}
	if echo, _ := p.leftTerminal(); !echo {
		t.Error("echo stayed off after Ctrl-C at a hidden prompt")
	}
	if _, err := vault.Get("s1"); err == nil {
		t.Error("a value was stored")
	}
}

func TestPTYMultiLinePaste(t *testing.T) {
	invHome(t)
	p := startPTY(t, "credential", "password", "add", "s1")
	// a copied key: the last line often comes without a line break
	p.answer("(it stays hidden): ", "-----BEGIN KEY-----\nline-two\nline-three\n-----END KEY-----")
	if code := p.exit(); code != out.ExitUsage {
		t.Errorf("exit %d, want %d; the screen:\n%s", code, out.ExitUsage, p.shown())
	}
	p.waitFor("credential token add NAME < FILE")
	screen := p.shown()
	if !strings.Contains(screen, "the value has more than one line, so nothing was stored") {
		t.Errorf("the screen:\n%s", screen)
	}
	if strings.Contains(screen, "line-") || strings.Contains(screen, "KEY") {
		t.Errorf("the pasted text showed:\n%s", screen)
	}
	if echo, left := p.leftTerminal(); !echo || left != 0 {
		t.Errorf("echo on %v; %d bytes of the paste are left for the shell to run", echo, left)
	}
	if _, err := vault.Get("s1"); err == nil {
		t.Error("a value was stored")
	}
}

// One line with a line break or a bracketed paste's end mark after it is
// one value, not a paste of several lines.
func TestPTYOneLinePaste(t *testing.T) {
	for _, typed := range []string{"s3cret\r", "s3cret\n\n", "\x1b[200~s3cret\n\x1b[201~"} {
		invHome(t)
		p := startPTY(t, "credential", "password", "add", "s1")
		p.answer("(it stays hidden): ", typed)
		if code := p.exit(); code != 0 {
			t.Errorf("%q: exit %d; the screen:\n%s", typed, code, p.shown())
			continue
		}
		if v, err := vault.Get("s1"); err != nil || v != "s3cret" {
			t.Errorf("%q: stored %q %v", typed, v, err)
		}
		if echo, left := p.leftTerminal(); !echo || left != 0 {
			t.Errorf("%q: echo on %v, %d bytes left", typed, echo, left)
		}
	}
}

// environWithout is this process's environment without the named variables:
// a PTY test plays a person at a terminal, which a CI job's CI=true would
// turn into a script that is never asked anything.
func environWithout(names ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		keep := true
		for _, n := range names {
			if strings.HasPrefix(kv, n+"=") {
				keep = false
			}
		}
		if keep {
			env = append(env, kv)
		}
	}
	return env
}
