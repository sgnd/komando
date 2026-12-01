package interactive

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

// longDetail is a detail of a choice that is wider than any window.
const longDetail = "a postgres database on db-01.internal.example.com that the orders service writes to, with a read replica in the other zone"

func longRows(n int) []Row {
	rows := make([]Row, n)
	for i := range rows {
		rows[i] = Row{Value: fmt.Sprint(i), Label: fmt.Sprintf("orders-%02d", i+1), Detail: longDetail}
	}
	return rows
}

// Nothing a person needs to read is cut off (UX pass 1, item 4): the detail
// of a choice in a pick list wraps onto the lines under it, aligned under
// the detail, and no row ends in an ellipsis.
func TestPickListDetailWrapsInsteadOfEndingInAnEllipsis(t *testing.T) {
	unicodeMarks(t, true)
	l := NewList("Which database?", "", longRows(2), false)
	l.Digits = true
	for _, w := range []int{60, 80, 120} {
		lines := Draw(l, Style{Width: w})
		joined := strings.Join(lines, "\n")
		if strings.Contains(joined, "…") {
			t.Errorf("width %d: a row ends in an ellipsis:\n%s", w, joined)
		}
		for _, word := range strings.Fields(longDetail) {
			if !strings.Contains(joined, word) {
				t.Errorf("width %d: %q is missing:\n%s", w, word, joined)
			}
		}
		for i, line := range lines {
			if got := term.DisplayWidth(line); got > w {
				t.Errorf("width %d line %d is %d wide: %q", w, i, got, line)
			}
		}
	}
	// the second line of a detail starts under the first
	lines := Draw(l, Style{Width: 60})
	i := strings.Index(lines[1], "a postgres")
	col := term.DisplayWidth(lines[1][:i])
	if i < 0 || !strings.HasPrefix(lines[2], strings.Repeat(" ", col)) || lines[2][col] == ' ' {
		t.Errorf("the second line is not under the first line of the detail (column %d):\n%s", col, strings.Join(lines, "\n"))
	}
}

// The menu keeps its rows as they are: a long text beside a word is cut
// at the window's width, one line a row (the first screen is as the owner
// approved it).
func TestMenuRowsStayOneLine(t *testing.T) {
	unicodeMarks(t, true)
	l := NewList("", "", longRows(2), false)
	l.Numbered = true
	lines := Draw(l, Style{Width: 60})
	if len(lines) != 2+1+1 { // two rows, the blank line, the keys
		t.Errorf("%d lines, want 4:\n%s", len(lines), strings.Join(lines, "\n"))
	}
}

// With wrapped rows the page is counted in lines: what is drawn is never
// more lines than the window has, and the highlighted row is on the page,
// at the top, at the end and after a search.
func TestWrappedPickListFitsTheWindow(t *testing.T) {
	unicodeMarks(t, true)
	for _, h := range []int{12, 19, 24} {
		for _, w := range []int{60, 80, 120} {
			l := NewList("Which database?", "", longRows(30), false)
			l.Digits = true
			l.Resize(w, h)
			for step, k := range []term.Key{{Kind: term.KeyDown}, {Kind: term.KeyEnd}, {Kind: term.KeyPageUp}, {Kind: term.KeyHome}} {
				l.Key(k)
				lines := Draw(l, Style{Width: w})
				if len(lines) > h-1 {
					t.Errorf("%dx%d after key %d: %d lines, want at most %d:\n%s", w, h, step, len(lines), h-1, strings.Join(lines, "\n"))
				}
				found := false
				for _, line := range lines {
					found = found || strings.HasPrefix(line, "\u27a4")
				}
				if !found {
					t.Errorf("%dx%d after key %d: the highlighted row is not drawn:\n%s", w, h, step, strings.Join(lines, "\n"))
				}
			}
		}
	}
}
