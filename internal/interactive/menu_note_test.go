package interactive

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

const firstRunNote = "Nothing saved yet: open Servers to add your first server, or press / to search."

// noteMenu is the first screen of an empty data folder.
func noteMenu(width, height int) *Menu {
	m := groupMenu(width, height)
	m.SetNote(firstRunNote)
	return m
}

// With nothing saved yet the first screen shows one more line under the
// groups, in the normal colour; the groups themselves do not change (UX
// pass 1, item 3).
func TestFirstRunNoteIsOneLineUnderTheGroups(t *testing.T) {
	unicodeMarks(t, true)
	plainTop := Draw(groupMenu(0, 24).List(), Style{Width: 80})
	with := Draw(noteMenu(0, 24).List(), Style{Width: 80})
	if len(with) != len(plainTop)+1 {
		t.Fatalf("%d lines with the note, %d without: want one more", len(with), len(plainTop))
	}
	rows := 0
	for i, line := range with {
		if strings.Contains(line, firstRunNote) {
			if i != len(with)-3 {
				t.Errorf("the note is line %d of %d, want just under the six groups, a blank line and the keys after it:\n%s", i, len(with), strings.Join(with, "\n"))
			}
			if with[i-1] == "" || strings.HasPrefix(line, "\x1b") {
				t.Errorf("the note is not right under the groups, or is coloured: %q", line)
			}
			rows++
		}
	}
	if rows != 1 {
		t.Errorf("the note is drawn %d times, want once:\n%s", rows, strings.Join(with, "\n"))
	}
	// the groups, their order and their lines are the same with or without it
	for i := range plainTop {
		if i < len(plainTop)-2 && plainTop[i] != with[i] {
			t.Errorf("line %d of the first screen changed: %q, was %q", i, with[i], plainTop[i])
		}
	}
}

// The note is the first screen's only: a group has none, a search takes its
// line for the results, and without one the screen is as it was.
func TestFirstRunNoteOnlyOnTheFirstScreen(t *testing.T) {
	unicodeMarks(t, true)
	m := noteMenu(0, 24)
	press(m, runeKeys("/")...)
	if strings.Contains(plain(m.List(), 80), "Nothing saved yet") {
		t.Error("the note is drawn while searching")
	}
	press(m, kEsc)
	if !strings.Contains(plain(m.List(), 80), "Nothing saved yet") {
		t.Error("the note did not come back after the search was cleared")
	}
	press(m, kEnter)
	if strings.Contains(plain(m.List(), 80), "Nothing saved yet") {
		t.Error("the note is drawn below the first screen")
	}
}

// At 60 columns the note wraps (it is cut nowhere); the first screen still
// fits 80x12, 80x19 and 80x24, with the block or the one-line name.
func TestFirstRunNoteFitsTheWindow(t *testing.T) {
	unicodeMarks(t, true)
	for _, h := range []int{12, 16, 19, 24} {
		for _, w := range []int{60, 80, 120} {
			lines := Draw(noteMenu(w, h).List(), Style{Width: w})
			if len(lines) > h-1 {
				t.Errorf("%dx%d: %d lines, want at most %d:\n%s", w, h, len(lines), h-1, strings.Join(lines, "\n"))
			}
			joined := strings.Join(lines, "\n")
			if h >= 19 && !strings.Contains(strings.Join(strings.Fields(joined), " "), "Nothing saved yet: open Servers to add your first server, or press / to search.") {
				t.Errorf("%dx%d: the note is cut or missing:\n%s", w, h, joined)
			}
			for i, line := range lines {
				if got := term.DisplayWidth(line); got > w {
					t.Errorf("%dx%d line %d is %d wide: %q", w, h, i, got, line)
				}
			}
		}
	}
	// the six groups stay on the screen at 80x16, the smallest that has the block
	if got := Draw(noteMenu(80, 16).List(), Style{Width: 80}); len(got) > 15 || !strings.Contains(strings.Join(got, "\n"), "Setup") {
		t.Errorf("80x16 with the note:\n%s", strings.Join(got, "\n"))
	}
}
