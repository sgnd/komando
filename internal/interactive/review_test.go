package interactive

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

// Enter runs the line shown, Esc goes back to the form, Ctrl-C quits;
// every other key changes nothing.
func TestReviewKeys(t *testing.T) {
	r := NewReview("This only reads.", "database postgres query orders 'select 1'")
	for _, k := range []term.KeyKind{term.KeyRune, term.KeyUp, term.KeyTab, term.KeyBackspace, term.KeyPaste} {
		if got := r.Key(term.Key{Kind: k, Rune: 'x'}); got != Stay {
			t.Errorf("key %d gave %v, want Stay", k, got)
		}
	}
	tests := map[term.KeyKind]Result{term.KeyEnter: Take, term.KeyEsc: Back, term.KeyInterrupt: Quit}
	for k, want := range tests {
		if got := r.Key(term.Key{Kind: k}); got != want {
			t.Errorf("key %d gave %v, want %v", k, got, want)
		}
	}
}

// The screen: the question, the line with a $ first, what running it
// does in words (never by colour alone), then the keys.
func TestDrawReview(t *testing.T) {
	unicodeMarks(t, true)
	lines := DrawReview(NewReview("This changes something.", "host ssh exec web-1 -- uptime"), Style{Width: 80})
	want := []string{
		"Run this?",
		"  $ komando host ssh exec web-1 -- uptime",
		"  This changes something.",
		"Enter run | Esc back to the form | Ctrl-C quit",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("review screen:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// A line wider than the window wraps; not one character of it is cut,
// so what runs is what was shown.
func TestDrawReviewWrapsWholeLine(t *testing.T) {
	unicodeMarks(t, true)
	line := "host exec web-1 -- " + strings.Repeat("a-long-command-数据-", 8)
	for w := 10; w <= 90; w++ {
		lines := DrawReview(NewReview("", line), Style{Width: w})
		var shown strings.Builder
		for _, l := range lines[1 : len(lines)-1] {
			if term.DisplayWidth(l) > min(w, maxWidth) {
				t.Fatalf("width %d: line %q is too wide", w, l)
			}
			shown.WriteString(strings.TrimPrefix(strings.TrimPrefix(l, "  $ "), "    "))
		}
		if got := shown.String(); got != "komando "+line {
			t.Fatalf("width %d: the lines show %q, want the whole line %q", w, got, "komando "+line)
		}
	}
}

// reviewStates are the review states the golden screens show: one line
// that reads, one long line that changes and wraps, and the two lines of
// an add form (the add, then the test).
func reviewStates() map[string]*Review {
	return map[string]*Review{
		"review-read":   NewReview("This only reads.", "database postgres query orders 'select 1'"),
		"review-change": NewReview("This changes something.", "host ssh exec web-1,web-2 -- systemctl restart nginx && journalctl -u nginx --since '5 minutes ago' --no-pager"),
		"review-add":    NewReview("This changes something.", "host ssh add web1 --address=10.0.0.5 --user=deploy --protected", "test web1"),
		"review-more": func() *Review {
			r := NewReview("This only reads.", "database postgres query orders 'select 1'")
			r.More = true
			return r
		}(),
		"review-long-60x12": func() *Review {
			r := NewReview("This changes something. If the query deletes data, it cannot be undone.",
				"database postgres query app-db 'select "+strings.Repeat("orders.customer_id, ", 24)+"1 from orders'")
			r.Resize(60, 12)
			return r
		}(),
	}
}

// Each review state at 80 and 120 columns, with colour and without.
func TestDrawReviewGolden(t *testing.T) {
	unicodeMarks(t, true)
	for sn, r := range reviewStates() {
		for yn, s := range drawStyles {
			golden(t, sn+"-"+yn, DrawReview(r, s))
		}
	}
}

// A long line breaks after a space where one fits, so a word of the
// command is not split across two rows.
func TestDrawReviewBreaksAtSpaces(t *testing.T) {
	lines := DrawReview(NewReview("", "host ssh exec web-1 -- systemctl restart nginx"), Style{Width: 40})
	for _, l := range lines {
		if strings.HasSuffix(l, "ngi") || strings.HasPrefix(strings.TrimSpace(l), "nx") || strings.HasSuffix(l, "restar") {
			t.Fatalf("a word was split:\n%s", strings.Join(lines, "\n"))
		}
	}
}

// Every line of an add form is shown, each with its own $.
func TestDrawReviewEveryLine(t *testing.T) {
	unicodeMarks(t, true)
	got := strings.Join(DrawReview(reviewStates()["review-add"], Style{Width: 120}), "\n")
	for _, want := range []string{"  $ komando host ssh add web1", "  $ komando test web1"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
}

// N3 (second read, 2026-12-01): a line too long for the window keeps
// Run this?, the command's first words and the keys on the screen; the
// rest scrolls in the middle, every character of it reachable, at 60x12
// and 80x24.
func TestDrawReviewFitsTheWindow(t *testing.T) {
	unicodeMarks(t, true)
	sql := "select " + strings.Repeat("orders.customer_id, ", 24) + "1 from orders"
	for _, size := range [][2]int{{60, 12}, {80, 24}} {
		w, h := size[0], size[1]
		r := NewReview("This changes something. If the query deletes data, it cannot be undone.", "database postgres query app-db '"+sql+"'")
		r.Resize(w, h)
		var seen strings.Builder
		for step := range 200 {
			lines := DrawReview(r, Style{Width: w})
			if len(lines) > h-1 || lines[0] != "Run this?" || !strings.HasPrefix(lines[1], "  $ komando database postgres query app-db") ||
				!strings.Contains(lines[len(lines)-1], "Enter run") {
				t.Fatalf("%dx%d step %d: %d lines:\n%s", w, h, step, len(lines), strings.Join(lines, "\n"))
			}
			for _, l := range lines[2 : len(lines)-2] {
				seen.WriteString(strings.TrimPrefix(strings.TrimPrefix(l, "    "), "  "))
			}
			r.Key(term.Key{Kind: term.KeyDown})
		}
		if !strings.Contains(strings.ReplaceAll(seen.String(), " ", ""), strings.ReplaceAll("1 from orders'", " ", "")) {
			t.Errorf("%dx%d: the end of the line is never shown", w, h)
		}
	}
	// a short line in a tall window: the plain review, no more line
	r := NewReview("This only reads.", "host ssh list")
	r.Resize(80, 24)
	if lines := DrawReview(r, Style{Width: 80}); len(lines) != 4 {
		t.Errorf("a short review: %q", lines)
	}
}

// O on the review asks the more options, when there are some; the key line
// says so then, and says nothing of O when there are none (UX pass 1, item 5).
func TestReviewOAsksTheMoreOptions(t *testing.T) {
	unicodeMarks(t, true)
	r := NewReview("This only reads.", "doctor")
	for _, k := range []rune{'o', 'O'} {
		if got := r.Key(term.Key{Kind: term.KeyRune, Rune: k}); got != Stay {
			t.Errorf("%c with no more options gave %v, want Stay", k, got)
		}
	}
	if got := DrawReview(r, Style{Width: 80}); strings.Contains(got[len(got)-1], "more options") {
		t.Errorf("key line %q names more options with none to ask", got[len(got)-1])
	}
	r.More = true
	for _, k := range []rune{'o', 'O'} {
		if got := r.Key(term.Key{Kind: term.KeyRune, Rune: k}); got != More {
			t.Errorf("%c gave %v, want More", k, got)
		}
	}
	if got := r.Key(term.Key{Kind: term.KeyRune, Rune: 'x'}); got != Stay {
		t.Errorf("x gave %v, want Stay", got)
	}
	got := DrawReview(r, Style{Width: 80})
	if want := "Enter run | O more options | Esc back to the form | Ctrl-C quit"; got[len(got)-1] != want {
		t.Errorf("key line %q, want %q", got[len(got)-1], want)
	}
	for w := 20; w <= 80; w++ {
		for _, line := range DrawReview(r, Style{Width: w}) {
			if term.DisplayWidth(line) > w {
				t.Fatalf("width %d: %q is wider", w, line)
			}
		}
	}
}

// The review of a command that has no form (nothing to ask: doctor) has no
// form to go back to: its key line says Esc goes back to the menu, which is
// where it goes.
func TestDrawReviewOfACommandWithNoFormSaysBackToTheMenu(t *testing.T) {
	unicodeMarks(t, true)
	rv := NewReview("", "doctor")
	rv.Menu = true
	got := strings.Join(DrawReview(rv, Style{Width: 80}), "\n")
	if !strings.Contains(got, "Enter run | Esc back to the menu | Ctrl-C quit") || strings.Contains(got, "the form") {
		t.Errorf("review of a command with no form:\n%s", got)
	}
	rv.More = true
	if got := strings.Join(DrawReview(rv, Style{Width: 80}), "\n"); !strings.Contains(got, "O more options | Esc back to the menu") {
		t.Errorf("with more options:\n%s", got)
	}
	if got := strings.Join(DrawReview(NewReview("", "host ssh add web1"), Style{Width: 80}), "\n"); !strings.Contains(got, "Esc back to the form") {
		t.Errorf("a command with a form says %q", got)
	}
}
