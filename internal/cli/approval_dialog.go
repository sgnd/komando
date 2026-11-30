package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/flock"
	"github.com/sgnd/komando/internal/rundir"
)

// dialogTool is the Linux and BSD window program: zenity, else kdialog.
type dialogTool struct {
	path string
	kde  bool // kdialog
}

// findDialogTool is zenity or kdialog from a system folder. Tests set another.
var findDialogTool = func() (dialogTool, bool) {
	if z := systemTool("zenity"); z != "" {
		return dialogTool{path: z}, true
	}
	if k := systemTool("kdialog"); k != "" {
		return dialogTool{path: k, kde: true}, true
	}
	return dialogTool{}, false
}

// windowWait bounds a request on screen: on Linux and BSD, the wait for
// its turn (windowTurn). windowTime is how long the Linux and BSD windows
// stay open once the request has its turn, however long it waited. Tests
// set shorter ones.
var windowWait, windowTime = 3 * time.Minute, 2 * time.Minute

// errTextClosed: the text window closed before the field was answered.
var errTextClosed = errors.New("the window with the request was closed")

// errTextChanged: the file the text window shows was changed while it was
// on screen, so what the person read may not be komando's text (kdialog).
var errTextChanged = errors.New("another program changed the request's text while it was on screen")

// errWindowsTimedOut: nobody answered the windows within windowTime.
var errWindowsTimedOut = errors.New("nobody answered the windows in their time")

// ask shows text in a window of its own and, in a second window, a hidden
// field under prompt, and returns what was typed. Neither program reads a
// field's label from stdin or a file, so the text has its own window:
// zenity reads it on stdin, kdialog from a 0600 file of komando's own
// (showFile). The answer counts only while the text window is still open,
// so a program that closes it (or presses its button) cannot skip the
// text; both windows carry the same random request tag in their title,
// and they open only on this request's turn (windowTurn), so no other
// request's windows are on screen beside them. The windows' own time
// (windowTime) starts with the turn; ctx bounds only the wait for it.
// Cancel in either window, or a window that fails, is a no; windows
// nobody answers in their time are errWindowsTimedOut.
func (d dialogTool) ask(ctx context.Context, title, text, prompt, okLabel, cancelLabel string) ([]byte, error) {
	title += " (request " + rand.Text()[:4] + ")"
	release, err := windowTurn(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), windowTime)
	defer stop()
	timedOut := func(err error) error {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errWindowsTimedOut
		}
		return err
	}
	view, cleanup, unchanged, err := d.textWindow(ctx, title, text, cancelLabel)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	if err := view.Start(); err != nil {
		return nil, err
	}
	var viewErr error
	viewEnded := make(chan struct{})
	go func() { viewErr = view.Wait(); close(viewEnded) }()
	defer func() { stop(); <-viewEnded }()

	var field *exec.Cmd
	if d.kde {
		field = exec.CommandContext(ctx, d.path, "--title", title, "--password", prompt)
	} else {
		field = exec.CommandContext(ctx, d.path, "--entry", "--hide-text", "--title="+title, "--text="+prompt, "--ok-label="+okLabel, "--cancel-label="+cancelLabel, "--no-markup", "--timeout=120")
	}
	var typed bytes.Buffer
	field.Stdout = &typed
	if err := field.Start(); err != nil {
		return nil, err
	}
	fieldErr := make(chan error, 1)
	go func() { fieldErr <- field.Wait() }()

	textClosed := func() error {
		if viewErr != nil {
			return timedOut(viewErr)
		}
		return errTextClosed
	}
	select {
	case <-viewEnded:
		stop()
		<-fieldErr
		return nil, textClosed()
	case err := <-fieldErr:
		if err != nil {
			return nil, timedOut(err)
		}
		select {
		case <-viewEnded:
			return nil, textClosed()
		default:
			if err := unchanged(); err != nil {
				return nil, err
			}
			return typed.Bytes(), nil
		}
	}
}

// textWindow is the window that shows text, with only a button that closes
// it (a no); cleanup removes what it needs once it has ended. unchanged
// tells, before an answer counts, whether the window still shows komando's
// text: zenity reads it on its input, which no other program writes.
func (d dialogTool) textWindow(ctx context.Context, title, text, cancelLabel string) (view *exec.Cmd, cleanup func(), unchanged func() error, err error) {
	if d.kde {
		return d.showFile(ctx, title, text)
	}
	c := exec.CommandContext(ctx, d.path, "--text-info", "--title="+title, "--width=560", "--height=420",
		"--ok-label="+cancelLabel, "--cancel-label="+cancelLabel, "--timeout=120")
	c.Stdin = strings.NewReader(text)
	return c, func() {}, func() error { return nil }, nil
}

// showFile is kdialog's text box for text, from a 0600 file in komando's
// own folder (rundir); cleanup removes the file once the box has closed.
// Another process of the same user could write that file while it is on
// screen: unchanged is holdWindowFile's check.
func (d dialogTool) showFile(ctx context.Context, title, text string) (*exec.Cmd, func(), func() error, error) {
	dir, err := rundir.Dir()
	if err != nil {
		return nil, nil, nil, err
	}
	rundir.Sweep(dir, "window")
	f, err := rundir.Create(dir, "window")
	if err != nil {
		return nil, nil, nil, err
	}
	name := f.Name()
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		os.Remove(name)
		return nil, nil, nil, err
	}
	show, extra, unchanged, done, err := holdWindowFile(f, text)
	if err != nil {
		os.Remove(name)
		return nil, nil, nil, err
	}
	cleanup := func() { done(); os.Remove(name) }
	c := exec.CommandContext(ctx, d.path, "--title", title, "--textbox", show, "560", "420")
	c.ExtraFiles = extra
	return c, cleanup, unchanged, nil
}

// gaveUp: nobody answered: the windows' time or zenity's --timeout ran
// out, or the wait for the turn did while another request's windows were
// open.
func (d dialogTool) gaveUp(err error) bool {
	return errors.Is(err, errWindowsTimedOut) || errors.Is(err, errOtherRequestOpen) || !d.kde && zenityTimedOut(err)
}

// errOtherRequestOpen: another request's windows stayed open until this
// request's time ran out.
var errOtherRequestOpen = errors.New("another request's windows were open until the time ran out")

// windowTurn waits until no other request of this user shows its windows,
// in this process or another komando, and returns what ends the turn. The
// turn is a lock on a file in komando's run folder. With one request at a
// time, the text window and the field window on screen are of one request.
func windowTurn(ctx context.Context) (func(), error) {
	dir, err := rundir.Dir()
	if err != nil {
		return nil, err
	}
	f, err := rundir.Open(dir, "window.lock")
	if err != nil {
		return nil, err
	}
	for {
		ok, err := flock.TryLock(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		if ok {
			return func() { _ = flock.Unlock(f); f.Close() }, nil
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, errOtherRequestOpen
		case <-time.After(100 * time.Millisecond):
		}
	}
}
