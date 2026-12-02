// Package termtest is a small terminal for tests: it takes the bytes a
// program wrote to a terminal and says what is on the screen and where the
// cursor is. It knows what the interactive screen writes: characters
// (wide ones take two cells), carriage return, line feed, cursor up,
// cursor right, column, clear to the end of the screen, and the escape
// sequences that change nothing on the screen (colours, bracketed paste,
// show or hide the cursor), which it skips. Only tests import it.
package termtest

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

// Emu is a terminal of w columns with as many rows as the program wrote.
type Emu struct {
	w       int
	rows    [][]rune // a wide character is its rune and then a 0 for its second cell
	r, c    int
	pending bool // a character filled the last column: the next one wraps
}

// New is an empty terminal w columns wide, the cursor at its top left.
func New(w int) *Emu { return &Emu{w: w, rows: [][]rune{nil}} }

var escSeq = regexp.MustCompile(`^\x1b\[([?0-9;]*)([A-Za-z])`)

// Write draws the bytes the way a terminal does.
func (e *Emu) Write(s string) {
	for len(s) > 0 {
		if s[0] == 0x1b {
			m := escSeq.FindStringSubmatch(s)
			if m == nil {
				s = s[1:]
				continue
			}
			s = s[len(m[0]):]
			n := 1
			if v, err := strconv.Atoi(m[1]); err == nil {
				n = v
			}
			e.pending = false
			switch m[2] {
			case "A":
				e.r = max(0, e.r-n)
			case "C":
				e.c = min(e.w-1, e.c+n)
			case "G":
				e.c = min(e.w-1, max(0, n-1))
			case "J": // from the cursor to the end of the screen
				e.grow()
				e.rows[e.r] = e.rows[e.r][:min(len(e.rows[e.r]), e.c)]
				e.rows = e.rows[:e.r+1]
			}
			continue
		}
		r := []rune(s)[0]
		s = s[len(string(r)):]
		switch {
		case r == '\r':
			e.c, e.pending = 0, false
		case r == '\n':
			e.r, e.pending = e.r+1, false
			e.grow()
		case r >= ' ':
			e.put(r)
		}
	}
}

func (e *Emu) put(r rune) {
	cw := term.DisplayWidth(string(r))
	if e.pending || e.c+cw > e.w {
		e.c, e.pending = 0, false
		e.r++
	}
	e.grow()
	row := e.rows[e.r]
	for len(row) < e.c {
		row = append(row, ' ')
	}
	row = append(row[:e.c], r)
	for i := 1; i < cw; i++ {
		row = append(row, 0)
	}
	e.rows[e.r] = row
	e.c += cw
	if e.c >= e.w {
		e.c, e.pending = e.w-1, true
	}
}

func (e *Emu) grow() {
	for len(e.rows) <= e.r {
		e.rows = append(e.rows, nil)
	}
}

// Cursor is the row and the column the cursor is on, both from 0.
func (e *Emu) Cursor() (row, col int) { return e.r, e.c }

// Screen is the text of each row, without the spaces at its end.
func (e *Emu) Screen() []string {
	out := make([]string, len(e.rows))
	for i, row := range e.rows {
		var b strings.Builder
		for _, r := range row {
			if r != 0 {
				b.WriteRune(r)
			}
		}
		out[i] = strings.TrimRight(b.String(), " ")
	}
	return out
}

// Picture is the screen as text with the cursor drawn in it: the row it is
// on is marked with ">" in front and "|" stands where the cursor is. For
// test failures and for a picture of the screen to keep.
func (e *Emu) Picture() string {
	var b strings.Builder
	for i, line := range e.Screen() {
		if i != e.r {
			b.WriteString("  " + line + "\n")
			continue
		}
		cells := []rune(line)
		col := 0 // the column of each rune
		var out []rune
		placed := false
		for _, r := range cells {
			if !placed && col >= e.c {
				out, placed = append(out, '|'), true
			}
			out = append(out, r)
			col += term.DisplayWidth(string(r))
		}
		if !placed {
			out = append(out, []rune(strings.Repeat(" ", max(0, e.c-col)))...)
			out = append(out, '|')
		}
		b.WriteString("> " + string(out) + "\n")
	}
	return b.String()
}
