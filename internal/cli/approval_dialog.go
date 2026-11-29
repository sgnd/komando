package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"strings"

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

// errTextClosed: the text window closed before the field was answered.
var errTextClosed = errors.New("the window with the request was closed")

// ask shows text in a window of its own and, beside it, a hidden field
// under prompt, and returns what was typed. Neither program reads a
// field's label from stdin or a file, so the text has its own window:
// zenity reads it on stdin, kdialog from a private file (showFile). The
// answer counts only while the text window is still open, so a program
// that closes it (or presses its button) cannot skip the text; both
// windows carry the same random request tag in their title. Cancel in
// either window, or a window that fails, is a no.
func (d dialogTool) ask(ctx context.Context, title, text, prompt, okLabel, cancelLabel string) ([]byte, error) {
	title += " (request " + rand.Text()[:4] + ")"
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	view, cleanup, err := d.textWindow(ctx, title, text, cancelLabel)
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
			return viewErr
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
			return nil, err
		}
		select {
		case <-viewEnded:
			return nil, textClosed()
		default:
			return typed.Bytes(), nil
		}
	}
}

// textWindow is the window that shows text, with only a button that closes
// it (a no); cleanup removes what it needs once it has ended.
func (d dialogTool) textWindow(ctx context.Context, title, text, cancelLabel string) (*exec.Cmd, func(), error) {
	if d.kde {
		return d.showFile(ctx, title, text)
	}
	c := exec.CommandContext(ctx, d.path, "--text-info", "--title="+title, "--width=560", "--height=420",
		"--ok-label="+cancelLabel, "--cancel-label="+cancelLabel, "--timeout=120")
	c.Stdin = strings.NewReader(text)
	return c, func() {}, nil
}

// showFile is kdialog's text box for text, from a 0600 file in komando's
// own folder (rundir); cleanup removes the file once the box has closed.
func (d dialogTool) showFile(ctx context.Context, title, text string) (*exec.Cmd, func(), error) {
	dir, err := rundir.Dir()
	if err != nil {
		return nil, nil, err
	}
	rundir.Sweep(dir, "window")
	f, err := rundir.Create(dir, "window")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { os.Remove(f.Name()) }
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return exec.CommandContext(ctx, d.path, "--title", title, "--textbox", f.Name(), "560", "420"), cleanup, nil
}

// gaveUp: zenity's --timeout ran out.
func (d dialogTool) gaveUp(err error) bool { return !d.kde && zenityTimedOut(err) }
