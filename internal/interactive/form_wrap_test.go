package interactive

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

const longRefusal = "the address has a space in it: type only the host name or the IP number, like web1.example.com, and the user name goes under more options"

// A refused answer's message wraps to the next line instead of ending in an
// ellipsis (UX pass 1, item 4): every word is drawn, no line is wider than
// the window, and the form still fits the window.
func TestRefusedAnswerWraps(t *testing.T) {
	unicodeMarks(t, true)
	fields := []Field{{Key: "arg0", Ask: "Address", Example: "10.0.0.5", Required: true,
		Check: func(Answers, string) string { return longRefusal }}}
	for _, h := range []int{12, 24} {
		for _, w := range []int{60, 80, 120} {
			f := NewForm("komando host ssh add", fields)
			f.Resize(w, h)
			ftyped(f, "a b")
			fkey(f, term.KeyEnter)
			lines := DrawForm(f, Style{Width: w})
			joined := strings.Join(lines, "\n")
			if strings.Contains(joined, "…") {
				t.Errorf("%dx%d: the refusal ends in an ellipsis:\n%s", w, h, joined)
			}
			for _, word := range strings.Fields(longRefusal) {
				if !strings.Contains(joined, word) {
					t.Errorf("%dx%d: %q of the refusal is missing:\n%s", w, h, word, joined)
				}
			}
			for i, line := range lines {
				if got := term.DisplayWidth(line); got > w {
					t.Errorf("%dx%d line %d is %d wide: %q", w, h, i, got, line)
				}
			}
			if len(lines) > h-1 {
				t.Errorf("%dx%d: %d lines, want at most %d:\n%s", w, h, len(lines), h-1, joined)
			}
		}
	}
}

// A pick list that refuses a row says why in full as well.
func TestRefusedRowWraps(t *testing.T) {
	unicodeMarks(t, true)
	fields := []Field{{Key: "arg0", Ask: "Server", Rows: rows(Row{Value: "a", Label: "web1"}), Required: true,
		Check: func(Answers, string) string { return longRefusal }}}
	for _, w := range []int{60, 80} {
		f := NewForm("komando host ssh exec", fields)
		f.Resize(w, 24)
		fkey(f, term.KeyEnter)
		joined := strings.Join(DrawForm(f, Style{Width: w}), "\n")
		if strings.Contains(joined, "…") || !strings.Contains(joined, "options") {
			t.Errorf("width %d: the refusal of a row is cut:\n%s", w, joined)
		}
	}
}

const longAnswer = "/srv/backups/2026/12/01/orders-primary-eu-west-1-a-very-long-folder-name/with/many/levels/of/folders/and-a-file-name-that-goes-on.tar.gz"

// An answered field stays above as its one line with the answer, and a long
// answer wraps onto the lines under it instead of ending in an ellipsis (item
// 4, second pass): every character is drawn, no line is wider than the
// window, and the form fits.
func TestAnsweredLineWrapsALongAnswer(t *testing.T) {
	unicodeMarks(t, true)
	fields := []Field{{Key: "arg0", Ask: "Folder", Example: "/srv", Required: true}, {Key: "arg1", Ask: "Name", Required: true}}
	for _, h := range []int{12, 24} {
		for _, w := range []int{60, 80, 120} {
			f := NewForm("komando copy", fields)
			f.Resize(w, h)
			ftyped(f, longAnswer)
			fkey(f, term.KeyEnter)
			lines := DrawForm(f, Style{Width: w})
			joined := strings.Join(lines, "")
			if strings.Contains(joined, "…") {
				t.Errorf("%dx%d: an answered line ends in an ellipsis:\n%s", w, h, strings.Join(lines, "\n"))
			}
			if !strings.Contains(strings.NewReplacer(" ", "").Replace(joined), longAnswer) {
				t.Errorf("%dx%d: the answer is not whole:\n%s", w, h, strings.Join(lines, "\n"))
			}
			for i, line := range lines {
				if got := term.DisplayWidth(line); got > w {
					t.Errorf("%dx%d line %d is %d wide: %q", w, h, i, got, line)
				}
			}
			if len(lines) > h-1 {
				t.Errorf("%dx%d: %d lines, want at most %d:\n%s", w, h, len(lines), h-1, strings.Join(lines, "\n"))
			}
		}
	}
}

// A long line being typed wraps too: what is typed is all on the screen.
func TestTypedLineWrapsWhileTyping(t *testing.T) {
	unicodeMarks(t, true)
	f := NewForm("komando copy", []Field{{Key: "arg0", Ask: "Folder", Required: true}})
	f.Resize(60, 24)
	ftyped(f, longAnswer)
	lines := DrawForm(f, Style{Width: 60})
	if joined := strings.Join(lines, ""); strings.Contains(joined, "…") || !strings.Contains(strings.NewReplacer(" ", "").Replace(joined), longAnswer) {
		t.Errorf("the line being typed is cut:\n%s", strings.Join(lines, "\n"))
	}
}

// When the answered lines do not fit, whole fields go from the top, never
// the middle of one; the dim line counts the fields that are above.
func TestAnsweredFieldsScrollWholeWhenTheyWrap(t *testing.T) {
	unicodeMarks(t, true)
	var fields []Field
	for i := range 6 {
		fields = append(fields, Field{Key: fmt.Sprint("f", i), Ask: fmt.Sprint("Field ", i+1), Required: true})
	}
	f := NewForm("komando x", fields)
	f.Resize(60, 12)
	for range 5 {
		ftyped(f, longAnswer)
		fkey(f, term.KeyEnter)
	}
	lines := DrawForm(f, Style{Width: 60})
	if len(lines) > 11 {
		t.Fatalf("%d lines, want at most 11:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	if !strings.Contains(lines[1], "more above") {
		t.Fatalf("no line says fields are above:\n%s", strings.Join(lines, "\n"))
	}
	if !strings.HasPrefix(lines[2], "Field ") {
		t.Errorf("the first answered line shown is the middle of a field: %q\n%s", lines[2], strings.Join(lines, "\n"))
	}
}
