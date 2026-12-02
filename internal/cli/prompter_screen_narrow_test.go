package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

// `komando` alone as a person sees it in a narrow window breaks the lists of
// commands at spaces, and says every word it said before (F8).
func TestPersonHelpWrapsOnWordsInANarrowWindow(t *testing.T) {
	invHome(t)
	whole := personHelp()
	narrow := personHelpAt(40)
	if !slices.Equal(strings.Fields(whole), strings.Fields(narrow)) {
		t.Fatalf("a word was cut or lost:\n%s", narrow)
	}
	for _, l := range strings.Split(narrow, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "$ komando") { // an example stays whole, so it can be copied
			continue
		}
		if n := term.DisplayWidth(l); n > 40 {
			t.Errorf("%d columns wide: %q", n, l)
		}
	}
	if personHelpAt(0) != whole {
		t.Error("no width is not the whole text")
	}
}
