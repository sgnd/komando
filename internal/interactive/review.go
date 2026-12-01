package interactive

import "github.com/sgnd/komando/internal/cli/kit/term"

// Review is the last screen: the lines built from the answers, as
// internal/cli prints them (quoted, secrets masked), before they run, and
// what running them does, in words.
type Review struct {
	lines []string
	tier  string
	h     int // the window's rows, once Resize said it; 0: not known
	top   int // the first line shown of a line too tall for the window
	// More says the command has more options still to ask: O on the review
	// asks them (the key line says so). Set by whoever made the review.
	More bool
	// Menu says the command had no form (nothing to ask): Esc on the review
	// goes back to the menu, and the key line says so instead of the form.
	Menu bool
}

// Resize says how many rows the window has: a review taller than that
// scrolls its middle, and Run this?, the command's first words and the
// keys stay on the screen.
func (r *Review) Resize(_, height int) { r.h = height }

// NewReview shows lines, each the words after komando (an add form has
// the add, then the test), and tier, what running them does in words
// ("This changes something."); "" says nothing.
func NewReview(tier string, lines ...string) *Review { return &Review{lines: lines, tier: tier} }

// Key applies one key: Enter runs the line, Esc goes back to the form, O
// asks the more options (More), Ctrl-C quits.
func (r *Review) Key(k term.Key) Result {
	switch k.Kind {
	case term.KeyEnter:
		return Take
	case term.KeyEsc:
		return Back
	case term.KeyRune:
		if r.More && (k.Rune == 'o' || k.Rune == 'O') {
			return More
		}
	case term.KeyInterrupt:
		return Quit
	case term.KeyDown, term.KeyPageDown:
		r.top++
	case term.KeyUp, term.KeyPageUp:
		r.top = max(0, r.top-1)
	}
	return Stay
}
