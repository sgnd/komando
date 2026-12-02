package cli

import (
	"io"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/interactive"
)

// A command that stopped from the menu with a form offers the form again,
// answers kept; one that worked, or that had no form, offers the menu (F6).
func TestMenuReturnOffersTheFormAfterAStop(t *testing.T) {
	form := func() *interactive.Place {
		return &interactive.Place{Open: []string{"host", "ssh"}, Form: &interactive.FormPlace{Path: []string{"host", "ssh", "rename"}, Text: map[string]string{"arg1": "web2"}}}
	}
	for name, c := range map[string]struct {
		place    *interactive.Place
		code     int
		line     string
		formKept bool
	}{
		"stopped, with a form": {form(), 8, "Enter back to the form | Q quit", true},
		"worked, with a form":  {form(), 0, "Enter back to the menu | Q quit", false},
		"stopped, no form":     {&interactive.Place{Open: []string{"host"}}, 8, "Enter back to the menu | Q quit", false},
	} {
		s := &screenStub{keys: keys(term.KeyEnter), end: io.EOF}
		errBuf := useScreen(t, s)
		tcl.screenLeft = c.place
		if !menuReturn(tcl, c.code) {
			t.Errorf("%s: Enter did not go back", name)
		}
		if !strings.HasSuffix(errBuf.String(), c.line+"\n") {
			t.Errorf("%s: the line is %q, want %q", name, errBuf.String(), c.line)
		}
		if kept := c.place.Form != nil; kept != c.formKept {
			t.Errorf("%s: the form is kept = %v, want %v", name, kept, c.formKept)
		}
		tcl.screenLeft = nil
	}
}
