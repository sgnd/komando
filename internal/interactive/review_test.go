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
