//go:build !windows

package cli

import (
	"strconv"
	"strings"
	"testing"
)

// screenPTYAt is komando in a window cols wide with the screen on, two saved
// servers, and args typed (none: komando alone).
func screenPTYAt(t *testing.T, cols int, args ...string) *ptyRun {
	return screenPTYEnv(t, cols, nil, args...)
}

// screenPTYEnv is screenPTYAt with more environment for komando.
func screenPTYEnv(t *testing.T, cols int, env []string, args ...string) *ptyRun {
	t.Helper()
	if testing.Short() {
		t.Skip("starts processes")
	}
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "root@127.0.0.1:1")
	mustRun(t, "host", "ssh", "add", "web2", "root@127.0.0.1:1")
	return startPTYEnv(t, append([]string{"TERM=xterm-256color", "SSH_CONNECTION=", "KOMANDO_PTY_AS=person", "KOMANDO_PTY_SCREEN=on", "KOMANDO_PTY_COLS=" + strconv.Itoa(cols)}, env...), args...)
}

// toPath opens the commands of the menu one word at a time: a search for the
// word, then Enter, as a person does.
func (p *ptyRun) toPath(words ...string) {
	p.t.Helper()
	for _, w := range words {
		p.press(w)
		p.press("\r")
	}
}

// onScreen are the lines of the screen now that start with prefix.
func (p *ptyRun) onScreen(cols int, prefix string) []string {
	var got []string
	for _, l := range p.termNow(cols).Screen() {
		if strings.HasPrefix(l, prefix) {
			got = append(got, l)
		}
	}
	return got
}
