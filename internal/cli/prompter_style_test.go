package cli

import (
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/store"
)

// prompt_style says how komando asks a person: auto lets the screen open
// where it can, lines keeps today's questions, one line at a time. It is a
// setting of words, not of safety: nobody needs a yes to set it.
func TestPromptStyleSetting(t *testing.T) {
	invHome(t)
	st, err := store.Load()
	if err != nil || st.Settings.PromptStyle != "auto" {
		t.Fatalf("default %q, %v", st.Settings.PromptStyle, err)
	}
	setCallerEnv(t, "KOMANDO_AGENT", "1") // not a safety setting: no yes needed
	mustRun(t, "config", "set", "prompt_style", "lines")
	if st, err = store.Load(); err != nil || st.Settings.PromptStyle != "lines" {
		t.Fatalf("stored %q, %v", st.Settings.PromptStyle, err)
	}
	mustRun(t, "config", "set", "prompt-style", "AUTO")
	if st, err = store.Load(); err != nil || st.Settings.PromptStyle != "auto" {
		t.Fatalf("stored %q, %v", st.Settings.PromptStyle, err)
	}
	for _, bad := range []string{"screen", "fr", "", "lines,auto"} {
		wantCode(t, "USAGE", "config", "set", "prompt_style", bad)
	}
}

// The setting is read from the store: lines asks for plain questions,
// auto and an unset value do not; a store that cannot be read asks for
// them too (Audit I-3), so a screen is never drawn on a guess.
func TestScreenWantsLines(t *testing.T) {
	invHome(t)
	if screenWantsLines() {
		t.Error("auto asks for plain lines")
	}
	mustRun(t, "config", "set", "prompt_style", "lines")
	if !screenWantsLines() {
		t.Error("lines does not ask for plain lines")
	}
	mustRun(t, "config", "set", "prompt_style", "auto")
	if screenWantsLines() {
		t.Error("auto asks for plain lines after lines")
	}
	old := screenStyleOf
	t.Cleanup(func() { screenStyleOf = old })
	for name, style := range map[string]func() (string, error){
		"the store cannot be read":     func() (string, error) { return "", errors.New("store is locked") },
		"the value is one nobody sets": func() (string, error) { return "fancy", nil },
	} {
		screenStyleOf = style
		if !screenWantsLines() {
			t.Errorf("%s: the screen may open", name)
		}
	}
	screenStyleOf = func() (string, error) { return "", nil } // a store from before the setting
	if screenWantsLines() {
		t.Error("an unset value asks for plain lines")
	}
}

// styleScreen makes the call a person at a terminal with the switch on (as
// useScreen does), with prompt_style as given: no store is read.
func styleScreen(t *testing.T, s *screenStub, style string, err error) {
	t.Helper()
	useScreen(t, s)
	old := screenStyleOf
	screenStyleOf = func() (string, error) { return style, err }
	t.Cleanup(func() { screenStyleOf = old })
}

// prompt_style lines, and a setting that cannot be read, give the line
// questions: the screen is not even opened, and nothing is returned. auto
// opens it.
func TestInteractiveStartPromptStyle(t *testing.T) {
	cases := []struct {
		name  string
		style string
		err   error
		opens bool
	}{
		{"auto", "auto", nil, true},
		{"no value yet", "", nil, true},
		{"lines", "lines", nil, false},
		{"the store cannot be read", "", errors.New("store is locked"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
			styleScreen(t, s, c.style, c.err)
			resetApproval()
			got, err := interactiveStart(tcl, nil)
			if err != nil {
				t.Fatal(err)
			}
			if c.opens != (s.opened == 1) || c.opens != (len(got) > 0) {
				t.Fatalf("opened %d times, words %q, want it to open: %v", s.opened, got, c.opens)
			}
			if tcl.askedScreen != c.opens {
				t.Errorf("askedScreen = %v", tcl.askedScreen)
			}
		})
	}
}

// The setting a person made with config set is the one the start reads.
func TestInteractiveStartReadsTheStoredStyle(t *testing.T) {
	invHome(t)
	s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
	useScreen(t, s)
	resetApproval()
	mustRun(t, "config", "set", "prompt_style", "lines")
	if got, err := interactiveStart(tcl, nil); got != nil || err != nil || s.opened != 0 {
		t.Fatalf("lines: got %q, %v, opened %d times", got, err, s.opened)
	}
	mustRun(t, "config", "set", "prompt_style", "auto")
	if got, err := interactiveStart(tcl, nil); len(got) == 0 || err != nil || s.opened != 1 {
		t.Fatalf("auto: got %q, %v, opened %d times", got, err, s.opened)
	}
}

// The screen is drawn in colour exactly where the CLI's own colour rule
// (colorOK: a terminal that reads escape sequences, not NO_COLOR, not
// TERM=dumb) says yes, and in no colour where it says no: the highlighted
// row still starts with the arrow and the key line still reads. There is no
// second rule for colour on the screen.
// colourEscape is a colour setting (SGR 30 to 37, bold or dim before it); a
// cursor move such as ESC[3A is not one.
// anyEscape is every SGR code, to read the words that were drawn.
var anyEscape = regexp.MustCompile("\x1b\\[[0-9;]*m")

var colourEscape = regexp.MustCompile("\x1b\\[(1;)?3[0-7]m|\x1b\\[2m|\x1b\\[7m")

func TestInteractiveStartColour(t *testing.T) {
	old := colorOK
	t.Cleanup(func() { colorOK = old })
	for _, c := range []struct {
		name   string
		colour bool
	}{{"the colour rule says yes", true}, {"the colour rule says no", false}} {
		t.Run(c.name, func(t *testing.T) {
			s := &screenStub{keys: keys(term.KeyInterrupt)}
			styleScreen(t, s, "auto", nil)
			colorOK = func(*call) bool { return c.colour }
			resetApproval()
			if _, err := interactiveStart(tcl, nil); !errors.Is(err, errPromptCancel) {
				t.Fatal(err)
			}
			drawn := s.out.String()
			if !strings.Contains(anyEscape.ReplaceAllString(drawn, ""), "1. Servers") { // the row: arrow and number in colour, name in bold
				t.Errorf("no highlighted row:\n%q", drawn)
			}
			if got := colourEscape.MatchString(drawn); got != c.colour {
				t.Errorf("colour drawn = %v, want %v:\n%q", got, c.colour, drawn)
			}
		})
	}
}

// The real colour rule keeps colour off the screen when NO_COLOR is set,
// and off when stderr is not a terminal (as it is in a test run).
func TestInteractiveStartNoColor(t *testing.T) {
	for _, v := range []string{"", "1"} {
		s := &screenStub{keys: keys(term.KeyInterrupt)}
		styleScreen(t, s, "auto", nil)
		t.Setenv("NO_COLOR", v)
		resetApproval()
		if _, err := interactiveStart(tcl, nil); !errors.Is(err, errPromptCancel) {
			t.Fatal(err)
		}
		if drawn := s.out.String(); colourEscape.MatchString(drawn) {
			t.Errorf("NO_COLOR=%q, stderr not a terminal: a colour escape was drawn:\n%q", v, drawn)
		}
	}
}

// A window that shrinks below the screen's minimum while the menu is up
// ends the screen: the rows are taken off, nothing is returned, and the
// run goes on with what komando printed before (no error, no cancel).
func TestInteractiveStartResizeBelowMinimum(t *testing.T) {
	s := &screenStub{keys: keys(term.KeyDown, term.KeyResize), end: term.ErrTooSmall}
	styleScreen(t, s, "auto", nil)
	resetApproval()
	got, err := interactiveStart(tcl, nil)
	if got != nil || err != nil {
		t.Fatalf("got %q, %v", got, err)
	}
	if s.restored == 0 {
		t.Error("the terminal was not put back")
	}
	if !strings.HasSuffix(s.out.String(), "\r\x1b[J") {
		t.Errorf("the rows are still on the screen:\n%q", s.out.String())
	}
	if tcl.askedScreen {
		t.Error("the call says the screen built a line")
	}
}
