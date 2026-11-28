package cli

import (
	"context"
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

// findDialogTool is zenity or kdialog from a system folder.
func findDialogTool() (dialogTool, bool) {
	if z := systemTool("zenity"); z != "" {
		return dialogTool{path: z}, true
	}
	if k := systemTool("kdialog"); k != "" {
		return dialogTool{path: k, kde: true}, true
	}
	return dialogTool{}, false
}

// ask shows text in a window of its own, then a hidden field under prompt,
// and returns what was typed. Neither program reads a field's label from
// stdin or a file, so the text goes first: zenity reads it on stdin,
// kdialog from a private file (showFile). Cancel in either window is a no.
func (d dialogTool) ask(ctx context.Context, title, text, prompt, okLabel, cancelLabel string) ([]byte, error) {
	if d.kde {
		if err := d.showFile(ctx, title, text); err != nil {
			return nil, err
		}
		return exec.CommandContext(ctx, d.path, "--title", title, "--password", prompt).Output()
	}
	read := exec.CommandContext(ctx, d.path, "--text-info", "--title="+title, "--width=560", "--height=420",
		"--ok-label=Continue", "--cancel-label="+cancelLabel, "--timeout=120")
	read.Stdin = strings.NewReader(text)
	if err := read.Run(); err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, d.path, "--entry", "--hide-text", "--title="+title, "--text="+prompt, "--ok-label="+okLabel, "--cancel-label="+cancelLabel, "--no-markup", "--timeout=120").Output()
}

// showFile shows text in kdialog's text box, from a 0600 file in komando's
// own folder (rundir), removed as soon as the box closes or fails.
func (d dialogTool) showFile(ctx context.Context, title, text string) error {
	dir, err := rundir.Dir()
	if err != nil {
		return err
	}
	rundir.Sweep(dir, "window")
	f, err := rundir.Create(dir, "window")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return exec.CommandContext(ctx, d.path, "--title", title, "--textbox", f.Name(), "560", "420").Run()
}

// gaveUp: zenity's --timeout ran out.
func (d dialogTool) gaveUp(err error) bool { return !d.kde && zenityTimedOut(err) }
