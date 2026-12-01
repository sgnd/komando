package interactive

import "github.com/sgnd/komando/internal/cli/kit/term"

// Review is the last screen: the lines built from the answers, as
// internal/cli prints them (quoted, secrets masked), before they run, and
// what running them does, in words.
type Review struct {
	lines []string
	tier  string
}

// NewReview shows lines, each the words after komando (an add form has
// the add, then the test), and tier, what running them does in words
// ("This changes something."); "" says nothing.
func NewReview(tier string, lines ...string) *Review { return &Review{lines: lines, tier: tier} }

// Key applies one key: Enter runs the line, Esc goes back to the form,
// Ctrl-C quits.
func (r *Review) Key(k term.Key) Result {
	switch k.Kind {
	case term.KeyEnter:
		return Take
	case term.KeyEsc:
		return Back
	case term.KeyInterrupt:
		return Quit
	}
	return Stay
}
