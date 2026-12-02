//go:build !windows

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The interactive mode is on in the program. These tests run the real
// program in a child process, komando alone and a typed command, with the
// screen switched on and off in the child, and show the ways out of the
// screen: for each, what komando prints and how it ends are the same with
// the switch on as with it off (what it printed before the screen), and
// nothing of the screen is drawn.

// childRun is one run of the child: what it wrote on stdout, what showed on
// the terminal (its stderr, and stdout when that is the terminal), and how
// it ended.
type childRun struct {
	stdout, terminal string
	code             int
}

// runWayOut runs komando in a child process on a pseudo-terminal. inTTY
// and outTTY say whether the child's stdin and stdout are the terminal;
// its stderr always is.
func runWayOut(t *testing.T, screen string, env []string, inTTY, outTTY bool, args ...string) childRun {
	t.Helper()
	if testing.Short() {
		t.Skip("starts processes")
	}
	invHome(t)
	m, tty, err := openPTY()
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	defer m.Close()
	defer tty.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPTYChild$", "-test.timeout="+ptyChildLimit)
	cmd.Env = append(environWithout("CI", "KOMANDO_OUTPUT"), "KOMANDO_PTY_ARGS="+strings.Join(args, "\x1f"),
		"KOMANDO_PTY_REPORT="+filepath.Join(t.TempDir(), "report"), "KOMANDO_PTY_SCREEN="+screen, "TERM=xterm-256color", "SSH_CONNECTION=")
	cmd.Env = append(cmd.Env, env...)
	var stdout bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if !inTTY {
		null, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer null.Close()
		cmd.Stdin = null
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	if !outTTY {
		cmd.Stdout = &stdout
	}
	var mu sync.Mutex
	var shown bytes.Buffer
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := m.Read(b)
			mu.Lock()
			shown.Write(b[:max(n, 0)])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(ptyWait):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("komando went on waiting (screen %s); it showed:\n%s", screen, shown.String())
	}
	time.Sleep(100 * time.Millisecond) // the last bytes reach the reader
	mu.Lock()
	defer mu.Unlock()
	return childRun{stdout: durationMS.ReplaceAllString(stdout.String(), ""), terminal: durationMS.ReplaceAllString(shown.String(), ""), code: cmd.ProcessState.ExitCode()}
}

// screenDrawn says whether the screen was drawn: it turns bracketed paste
// on, which nothing else of komando does.
func screenDrawn(r childRun) bool {
	return strings.Contains(r.stdout+r.terminal, "\x1b[?2004h") || strings.Contains(r.stdout+r.terminal, "Q quit")
}

// sameAsBefore checks one way out: with the switch on, komando prints what
// it printed with it off, ends the same way, and draws no screen.
func sameAsBefore(t *testing.T, env []string, inTTY, outTTY bool, args ...string) {
	t.Helper()
	off := runWayOut(t, "off", env, inTTY, outTTY, args...)
	on := runWayOut(t, "on", env, inTTY, outTTY, args...)
	if screenDrawn(on) {
		t.Errorf("the screen was drawn:\n%q", on.stdout+on.terminal)
	}
	if on != off {
		t.Errorf("switch on: exit %d, stdout %q, terminal %q\nswitch off: exit %d, stdout %q, terminal %q", on.code, on.stdout, on.terminal, off.code, off.stdout, off.terminal)
	}
	if off.stdout+off.terminal == "" {
		t.Error("komando alone printed nothing")
	}
}

// An agent variable: komando alone prints what it printed before.
func TestInteractiveWayOutAgentVariable(t *testing.T) {
	sameAsBefore(t, []string{"KOMANDO_PTY_AS=agent"}, true, true)
}

// An AI agent among the processes above, with no variable: the same.
func TestInteractiveWayOutAgentAbove(t *testing.T) {
	sameAsBefore(t, []string{"KOMANDO_PTY_AS=agent-above"}, true, true)
}

// Input that is no terminal (a pipe, /dev/null): komando alone prints what
// it printed before, and reads nothing from it.
func TestInteractiveWayOutNoTerminalOnInput(t *testing.T) {
	sameAsBefore(t, []string{"KOMANDO_PTY_AS=person"}, false, true)
}

// Output that is no terminal (komando alone piped to a file or a program):
// komando prints what it printed before, to the pipe, and draws nothing.
func TestInteractiveWayOutNoTerminalOnOutput(t *testing.T) {
	sameAsBefore(t, []string{"KOMANDO_PTY_AS=person"}, true, false)
}

// A command typed in full: it runs as it always did, with no screen.
func TestInteractiveWayOutATypedCommand(t *testing.T) {
	sameAsBefore(t, []string{"KOMANDO_PTY_AS=person"}, true, true, "host", "ssh", "list")
}

// KOMANDO_NO_DIALOG keeps komando from opening windows on a screen (the
// approval window); it is not a way out of this screen, which is drawn in
// the person's own terminal. A person with it set still gets the screen.
func TestInteractiveNoDialogIsNotAWayOut(t *testing.T) {
	p := startPTYEnv(t, []string{"TERM=xterm-256color", "SSH_CONNECTION=", "KOMANDO_PTY_AS=person", "KOMANDO_PTY_SCREEN=on", "KOMANDO_NO_DIALOG=1"})
	p.waitFor(menuGroups[0].text)
	p.key("\x1b") // Esc at the top leaves
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, p.shown())
	}
}
