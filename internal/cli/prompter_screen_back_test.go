package cli

import (
	"io"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/interactive"
)

func runeKey(r rune) term.Key { return term.Key{Kind: term.KeyRune, Rune: r} }

// A command started from the menu says where the person was; Enter under
// its output goes back to the menu (UX pass 1, item 8), Q, Esc and Ctrl-C
// end the program, and so does a screen that cannot be read.
func TestMenuReturnAfterACommandFromTheMenu(t *testing.T) {
	for name, c := range map[string]struct {
		key  term.Key
		end  error
		want bool
	}{
		"Enter":  {term.Key{Kind: term.KeyEnter}, io.EOF, true},
		"q":      {runeKey('q'), io.EOF, false},
		"Q":      {runeKey('Q'), io.EOF, false},
		"Esc":    {term.Key{Kind: term.KeyEsc}, io.EOF, false},
		"Ctrl-C": {term.Key{Kind: term.KeyInterrupt}, io.EOF, false},
	} {
		s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
		errBuf := useScreen(t, s)
		if _, err := interactiveStart(tcl, nil); err != nil {
			t.Fatal(err)
		}
		if tcl.screenLeft == nil {
			t.Fatalf("%s: a command from the menu left no place", name)
		}
		s.keys = []term.Key{c.key}
		errBuf.Reset()
		if got := menuReturn(tcl); got != c.want {
			t.Errorf("%s: menuReturn = %v, want %v", name, got, c.want)
		}
		if !strings.HasSuffix(errBuf.String(), "Enter back to the menu | Q quit\n") {
			t.Errorf("%s: the line under the output is %q", name, errBuf.String())
		}
	}
}

// Other keys are ignored until one of those; a closed terminal ends it.
func TestMenuReturnIgnoresOtherKeys(t *testing.T) {
	s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
	useScreen(t, s)
	if _, err := interactiveStart(tcl, nil); err != nil {
		t.Fatal(err)
	}
	s.keys = []term.Key{runeKey('x'), {Kind: term.KeyUp}, {Kind: term.KeyResize}, {Kind: term.KeyEnter}}
	if !menuReturn(tcl) {
		t.Error("other keys ended the wait")
	}
	s.keys = keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter)
	if _, err := interactiveStart(tcl, nil); err != nil {
		t.Fatal(err)
	}
	s.keys = nil // EOF: the terminal closed
	if menuReturn(tcl) {
		t.Error("a closed terminal went back to the menu")
	}
}

// A typed command, or a menu left with Esc, leaves no place: it ends as it
// does today.
func TestMenuReturnNeverForATypedCommandOrALeftMenu(t *testing.T) {
	s := &screenStub{keys: keys(term.KeyEsc), end: io.EOF}
	useScreen(t, s)
	_, _ = interactiveStart(tcl, nil)
	if tcl.screenLeft != nil || menuReturn(tcl) {
		t.Error("leaving the menu with Esc went back to it")
	}
	s = &screenStub{keys: keys(term.KeyEnter), end: io.EOF}
	useScreen(t, s)
	interactiveTyped = func(*screenForms, []string) (interactive.FormSpec, bool) {
		return interactive.FormSpec{Title: "komando host ssh list", Line: func(interactive.Answers) interactive.Line {
			return interactive.Line{Words: []string{"host", "ssh", "list"}, Shown: []string{"host ssh list"}}
		}}, true
	}
	t.Cleanup(func() {
		interactiveTyped = func(s *screenForms, args []string) (interactive.FormSpec, bool) { return s.typed(args) }
	})
	if _, err := interactiveStart(tcl, []string{"host", "ssh", "list"}); err != nil {
		t.Fatal(err)
	}
	if tcl.screenLeft != nil {
		t.Error("a typed command left a place to go back to")
	}
}

// The next menu starts where the person left the last one.
func TestMenuResumesAtThePlaceLeft(t *testing.T) {
	s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
	useScreen(t, s)
	if _, err := interactiveStart(tcl, nil); err != nil {
		t.Fatal(err)
	}
	left := tcl.screenLeft
	if left == nil {
		t.Fatal("no place")
	}
	s2 := &screenStub{keys: keys(term.KeyEsc, term.KeyEsc, term.KeyEsc), end: io.EOF}
	useScreen(t, s2)
	tcl.screenResume = left
	t.Cleanup(func() { tcl.screenResume, tcl.screenLeft = nil, nil })
	_, _ = interactiveStart(tcl, nil)
	if tcl.screenResume != nil {
		t.Error("the place was not used up: the next menu would start there again")
	}
	if !strings.Contains(s2.out.String(), "komando › Servers › host › ssh") && !strings.Contains(s2.out.String(), "komando > Servers > host > ssh") {
		t.Errorf("the menu did not start at host ssh:\n%q", s2.out.String())
	}
}

// A line question the person stops (Ctrl-C, no) ends the run for good.
func TestFillStopEndsTheMenuLoop(t *testing.T) {
	tcl.screenLeft = &interactive.Place{Open: []string{"host"}}
	t.Cleanup(func() { tcl.screenLeft = nil })
	if code := fillStop(tcl, errPromptCancel); code == 0 && tcl.screenLeft != nil {
		t.Error("a stopped question left a place to go back to")
	}
	if tcl.screenLeft != nil {
		t.Error("a stopped question left a place to go back to")
	}
	tcl.screenLeft = &interactive.Place{}
	if code := fillStop(tcl, fillDone{code: 3}); code != 3 || tcl.screenLeft == nil {
		t.Errorf("a command that ran (code %d) lost the place %v", code, tcl.screenLeft)
	}
}
