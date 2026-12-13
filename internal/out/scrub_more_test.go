package out

import (
	"strings"
	"testing"
)

// A word found while the command runs is hidden beside the ones the command
// line gave, not instead of them; the longest goes first, a short one is left
// alone and a word is not kept twice.
func TestHideMoreInErrorsAddsToTheWordsAlreadyGiven(t *testing.T) {
	p := &Printer{}
	p.HideInErrors("tokB2xyz")
	p.HideMoreInErrors("482913", "ab", "tokB2xyz", "tokB2")
	got := p.ScrubText("the server said tokB2xyz and 482913 and ab and tokB2")
	if strings.Contains(got, "tokB2") || strings.Contains(got, "482913") || !strings.Contains(got, "and ab and") {
		t.Errorf("got %q", got)
	}
	if n := len(p.errHide); n != 3 {
		t.Errorf("%d words kept: %v", n, p.errHide)
	}
}
