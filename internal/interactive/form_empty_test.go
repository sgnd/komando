package interactive

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

var noServers = &Empty{Text: "No servers yet. Enter adds one (komando host ssh add).", Path: []string{"host", "ssh", "add"}}

func emptyFields() []Field {
	return []Field{
		{Key: "arg0", Ask: "Server", Required: true, Rows: rows(), Empty: noServers},
		{Key: "arg1", Ask: "Command", Required: true},
	}
}

// A pick list with nothing of its kind saved says so in one line and offers
// the way out, instead of a list with a single row (UX pass 1, item 2).
func TestFormEmptyListSaysSoAndOffersTheWayOut(t *testing.T) {
	unicodeMarks(t, true)
	f := NewForm("komando host ssh exec", emptyFields())
	lines := DrawForm(f, Style{Width: 80})
	want := []string{"komando host ssh exec", noServers.Text, "Enter add one | Esc back | Ctrl-C quit"}
	if !slices.Equal(lines, want) {
		t.Errorf("screen:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// Enter on it asks for the add form; Tab does not skip a field that is
// needed, and skips one that is not.
func TestFormEmptyListEnterSwitches(t *testing.T) {
	f := NewForm("komando host ssh exec", emptyFields())
	if r, _ := fkey(f, term.KeyTab); r != Stay || f.Field().Key != "arg0" {
		t.Fatalf("Tab on the offer moved on: %v at %s", r, f.Field().Key)
	}
	opt := NewForm("komando list", []Field{{Key: "arg0", Ask: "Server", Rows: rows(), Empty: noServers}, {Key: "arg1", Ask: "Command"}})
	if lines := DrawForm(opt, Style{Width: 80}); lines[len(lines)-1] != "Enter add one | Tab skip | Esc back | Ctrl-C quit" {
		t.Errorf("key line of an optional offer %q", lines[len(lines)-1])
	}
	if _, _ = fkey(opt, term.KeyTab); opt.Field().Key != "arg1" {
		t.Errorf("Tab on an offer that is not needed stayed at %s", opt.Field().Key)
	}
	r, a := fkey(f, term.KeyEnter)
	if r != Switch || a != nil || !slices.Equal(f.SwitchTo(), noServers.Path) {
		t.Fatalf("Enter gave %v %v and %v, want Switch to host ssh add", r, a, f.SwitchTo())
	}
}

// Esc goes back: out of the form on its first field.
func TestFormEmptyListEscGoesBack(t *testing.T) {
	f := NewForm("komando host ssh exec", emptyFields())
	if r, _ := fkey(f, term.KeyEsc); r != Back {
		t.Errorf("Esc gave %v, want Back", r)
	}
}

// An offer with no way to add one (no path) still says so, and Enter does
// nothing.
func TestFormEmptyListWithoutAWay(t *testing.T) {
	f := NewForm("komando x", []Field{{Key: "arg0", Ask: "Database", Required: true, Rows: rows(), Empty: &Empty{Text: "No databases yet."}}})
	if lines := DrawForm(f, Style{Width: 80}); lines[len(lines)-1] != "Esc back | Ctrl-C quit" {
		t.Errorf("key line %q, want Esc back | Ctrl-C quit", lines[len(lines)-1])
	}
	if r, _ := fkey(f, term.KeyEnter); r != Stay {
		t.Errorf("Enter gave %v, want Stay", r)
	}
}

// A list with rows is a list: the offer shows only when there is none.
func TestFormListWithRowsIsAList(t *testing.T) {
	f := NewForm("komando x", []Field{{Key: "arg0", Ask: "Server", Required: true, Rows: rows(Row{Value: "web1", Label: "web1"}), Empty: noServers}})
	if got := strings.Join(DrawForm(f, Style{Width: 80}), "\n"); strings.Contains(got, "No servers yet") || !strings.Contains(got, "web1") {
		t.Errorf("a list with a row shows the offer:\n%s", got)
	}
}

// The offer wraps at 60 columns, is never cut, and the form fits 80x12.
func TestFormEmptyListWrapsAndFits(t *testing.T) {
	unicodeMarks(t, true)
	for _, c := range []struct{ w, h int }{{60, 12}, {80, 12}, {120, 24}} {
		f := NewForm("komando host ssh exec", emptyFields())
		f.Resize(c.w, c.h)
		lines := DrawForm(f, Style{Width: c.w})
		if joined := strings.Join(lines, " "); strings.Contains(joined, "…") || !strings.Contains(strings.Join(strings.Fields(joined), " "), noServers.Text) {
			t.Errorf("%dx%d: the offer is cut:\n%s", c.w, c.h, strings.Join(lines, "\n"))
		}
		if len(lines) > c.h-1 {
			t.Errorf("%dx%d: %d lines", c.w, c.h, len(lines))
		}
	}
}

// The way through the screen: the form of a command offers adding, Enter
// opens the add form of that command, and its line comes back.
func TestBuildEmptyListOpensTheAddForm(t *testing.T) {
	form := func(path []string) (FormSpec, bool) {
		if slices.Equal(path, []string{"host", "ssh", "exec"}) {
			return FormSpec{Title: "komando host ssh exec", Fields: emptyFields(), Line: func(Answers) Line { return Line{Words: path, Shown: []string{"x"}} }}, true
		}
		return FormSpec{Title: "komando " + strings.Join(path, " "), Line: func(Answers) Line { return Line{Words: path, Shown: []string{strings.Join(path, " ")}} }}, true
	}
	// host, ssh, exec; Enter on the offer; the add form has nothing to ask: its review; Enter runs it
	keys := kinds(term.KeyDown, term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter)
	got, err := Build(newFake(keys...), testLeaves(), Options{Form: form})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, noServers.Path) {
		t.Fatalf("words = %q, want %q", got, noServers.Path)
	}
	// Esc on the add form (nothing to ask: its review) goes back to the menu where the person was
	keys = kinds(term.KeyDown, term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEsc, term.KeyInterrupt)
	f := newFake(keys...)
	if _, err := Build(f, testLeaves(), Options{Form: form}); !errors.Is(err, ErrStop) {
		t.Fatalf("got %v, want ErrStop at the menu", err)
	}
	if !strings.Contains(f.out.String(), "komando › host › ssh") {
		t.Errorf("the menu was not drawn again at host ssh:\n%q", f.out.String())
	}
}
