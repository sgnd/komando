package interactive

import (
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
