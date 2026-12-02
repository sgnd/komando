//go:build !windows

package cli

import (
	"strconv"
	"strings"
	"testing"

	kitterm "github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/cli/kit/term/termtest"
)

// The terminal cursor sits where the person types. A person looks at the
// cursor to see where their typing goes, and a screen reader and a braille
// display follow it. These tests run the real komando on a pseudo-terminal
// and read what it drew, and where its cursor ended, through a small
// terminal (internal/cli/kit/term/termtest).

// termNow is what komando has drawn so far on a terminal cols wide.
func (p *ptyRun) termNow(cols int) *termtest.Emu {
	p.t.Helper()
	e := termtest.New(cols)
	e.Write(p.shown())
	return e
}

// beforeCursor is the text of the line the cursor is on, up to the
// cursor: what is to its left, spaces included.
func beforeCursor(e *termtest.Emu) string {
	r, c := e.Cursor()
	line, w := "", 0
	for _, ch := range e.Screen()[r] {
		if w >= c {
			break
		}
		line, w = line+string(ch), w+kitterm.DisplayWidth(string(ch))
	}
	return line + strings.Repeat(" ", max(0, c-w))
}

// hostAddPTY is komando host ssh add typed alone in a window cols wide: its
// form opens at once, with "Name, like web1:" (the screen of the owner's
// report, 2026-12-02).
func hostAddPTY(t *testing.T, cols int) *ptyRun {
	t.Helper()
	if testing.Short() {
		t.Skip("starts processes")
	}
	invHome(t)
	p := startPTYEnv(t, []string{"TERM=xterm-256color", "SSH_CONNECTION=", "KOMANDO_PTY_AS=person", "KOMANDO_PTY_SCREEN=on", "KOMANDO_PTY_COLS=" + strconv.Itoa(cols)}, "host", "ssh", "add")
	p.waitFor("Name, like web1:")
	p.settle(func() {})
	return p
}

// press presses keys and waits until komando has drawn its answer.
func (p *ptyRun) press(keys string) {
	p.t.Helper()
	p.settle(func() { p.key(keys) })
}

func TestScreenFormPTYCursorIsInTheInput(t *testing.T) {
	for _, cols := range []int{80, 60} {
		t.Run(strconv.Itoa(cols), func(t *testing.T) {
			p := hostAddPTY(t, cols)
			at := func(step, want string) {
				t.Helper()
				e := p.termNow(cols)
				if got := beforeCursor(e); got != want {
					t.Fatalf("%s: the text left of the cursor is %q, want %q. The screen:\n%s", step, got, want, e.Picture())
				}
			}
			at("first field, empty", "Name, like web1: ")
			p.press("abc")
			at("after three letters", "Name, like web1: abc")
			p.press("\x7f")
			at("after a backspace", "Name, like web1: ab")
			p.press("\x15") // Ctrl-U clears the field
			p.press("\r")   // empty and required: an error line under the field
			if !strings.Contains(strings.Join(p.termNow(cols).Screen(), "\n"), "! an answer is needed here") {
				t.Fatalf("no error line:\n%s", p.termNow(cols).Picture())
			}
			at("with an error line shown", "Name, like web1: ")
			p.press("名") // a character two columns wide
			e := p.termNow(cols)
			if _, c := e.Cursor(); c != len("Name, like web1: ")+2 {
				t.Fatalf("after a wide character the cursor is in column %d, want %d. The screen:\n%s", c, len("Name, like web1: ")+2, e.Picture())
			}
			p.press("\x15")
			p.press("web2")
			p.press("\r")
			e = p.termNow(cols)
			if got := beforeCursor(e); !strings.HasPrefix(got, "Address") || !strings.HasSuffix(got, ": ") {
				t.Fatalf("second field: the text left of the cursor is %q. The screen:\n%s", got, e.Picture())
			}
			if r, _ := e.Cursor(); !strings.HasPrefix(e.Screen()[r-1], "Name, like web1: web2") {
				t.Fatalf("the answered field is not above the cursor:\n%s", e.Picture())
			}
			p.press("\x03")
			p.exit()
		})
	}
}

// The menu: the cursor rests at the start of the highlighted row, and with
// something typed to search, after what is typed.
func TestScreenMenuPTYCursorIsOnTheRow(t *testing.T) {
	p := screenPTY(t)
	p.settle(func() {}) // the whole first screen, not the part drawn when its first group showed
	e := p.termNow(80)
	r, c := e.Cursor()
	if line := e.Screen()[r]; c != 0 || !strings.HasPrefix(line, "➤ 1.") {
		t.Fatalf("the first screen: the cursor is on %q at column %d. The screen:\n%s", line, c, e.Picture())
	}
	p.press("\x1b[B") // Down
	e = p.termNow(80)
	if r2, c2 := e.Cursor(); r2 != r+1 || c2 != 0 || !strings.HasPrefix(e.Screen()[r2], "➤ 2.") {
		t.Fatalf("after Down the cursor is at row %d column %d (was row %d). The screen:\n%s", r2, c2, r, e.Picture())
	}
	p.press("host")
	e = p.termNow(80)
	if got := beforeCursor(e); !strings.HasPrefix(got, "Search: host") || strings.TrimSpace(got) != "Search: host" {
		t.Fatalf("with a search typed the text left of the cursor is %q. The screen:\n%s", got, e.Picture())
	}
	p.press("\x03")
	p.exit()
}
