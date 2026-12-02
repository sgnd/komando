package cli

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

// Esc or Q at the first screen leaves, and says so in one line, as Ctrl-C
// says it stopped (F10).
func TestLeavingTheMenuSaysSo(t *testing.T) {
	for name, k := range map[string]term.Key{"Esc": {Kind: term.KeyEsc}, "Q": runeKey('Q')} {
		s := &screenStub{keys: []term.Key{k}, end: io.EOF}
		errBuf := useScreen(t, s)
		_, err := interactiveStart(tcl, nil)
		var done fillDone
		if !errors.As(err, &done) || done.code != 0 {
			t.Fatalf("%s: err = %v, want a quiet leave with code 0", name, err)
		}
		if !strings.Contains(errBuf.String(), "Left the menu. Nothing was run.") {
			t.Errorf("%s: leaving was silent: %q", name, errBuf.String())
		}
	}
}
