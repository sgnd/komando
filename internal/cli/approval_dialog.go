package cli

import (
	"context"
	"os/exec"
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

// ask shows text and a hidden field under prompt, and returns what the
// helper printed (the typed text) and how it ended.
func (d dialogTool) ask(ctx context.Context, title, text, prompt, okLabel, cancelLabel string) ([]byte, error) {
	if d.kde {
		return exec.CommandContext(ctx, d.path, "--title", title, "--password", text).Output()
	}
	return exec.CommandContext(ctx, d.path, "--entry", "--hide-text", "--title="+title, "--text="+text, "--ok-label="+okLabel, "--cancel-label="+cancelLabel, "--no-markup", "--timeout=120").Output()
}

// gaveUp: zenity's --timeout ran out.
func (d dialogTool) gaveUp(err error) bool { return !d.kde && zenityTimedOut(err) }
