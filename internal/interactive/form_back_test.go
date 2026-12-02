package interactive

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

// A command that stopped leaves its form and answers in the place the menu
// hands back; Build given that place opens the form on its last field with
// every answer kept, and Esc on its first field goes to the menu where it was.
func TestBuildBackToTheFormKeepsTheAnswers(t *testing.T) {
	var place *Place
	keys := join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyDown, term.KeyEnter),
		kinds(term.KeyDown, term.KeyEnter), text("select 1"), kinds(term.KeyEnter), kinds(term.KeyEnter))
	want := []string{"database", "postgres", "query", "users", "select 1"}
	got, err := Build(newFake(keys...), testLeaves(), Options{Form: queryForm(nil), OnTake: func(p Place) { place = &p }})
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("first run: %q, %v", got, err)
	}
	if place == nil || place.Form == nil {
		t.Fatalf("the place has no form: %+v", place)
	}
	if !slices.Equal(place.Form.Path, []string{"database", "postgres", "query"}) || place.Form.Text["arg1"] != "select 1" || place.Form.Taken["arg0"] != "users" {
		t.Fatalf("the form memory is %+v", place.Form)
	}

	// back to the form: it is drawn first, on the SQL, with the answer in it
	f := newFake(kinds(term.KeyEnter, term.KeyEnter)...) // Enter keeps the answer, Enter on the review runs it
	got, err = Build(f, testLeaves(), Options{Form: queryForm(nil), Place: place})
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("back to the form: %q, %v", got, err)
	}
	first := strings.SplitN(f.out.String(), "\x1b", 2)[0]
	if !strings.Contains(first, "komando database postgres query") || !strings.Contains(first, "Query, like select 1: select 1") || strings.Contains(first, "1. database") {
		t.Errorf("the first screen is not the form with its answer:\n%q", first)
	}
}

func TestBuildBackToTheFormThenEscGoesToTheMenu(t *testing.T) {
	place := &Place{Open: []string{"database", "postgres"}, Form: &FormPlace{
		Path: []string{"database", "postgres", "query"}, Text: map[string]string{"arg1": ""}, Taken: map[string]string{"arg0": "users"}}}
	f := newFake(kinds(term.KeyEsc, term.KeyEsc, term.KeyEsc, term.KeyInterrupt)...) // the SQL is empty: Esc back to the database, Esc again to the menu
	if _, err := Build(f, testLeaves(), Options{Form: queryForm(nil), Place: place}); err != ErrStop {
		t.Fatalf("got %v, want the stop of Ctrl-C at the menu", err)
	}
	if !strings.Contains(f.out.String(), "komando › database › postgres") && !strings.Contains(f.out.String(), "komando > database > postgres") {
		t.Errorf("Esc out of the first field did not land in the menu where it was:\n%q", f.out.String())
	}
}

// A command with nothing to ask has no form to go back to.
func TestBuildNoFormPlaceWhenNothingWasAsked(t *testing.T) {
	var place *Place
	keys := kinds(term.KeyDown, term.KeyEnter, term.KeyEnter, term.KeyEnter) // host, ssh, list
	if _, err := Build(newFake(keys...), testLeaves(), Options{Form: queryForm(nil), OnTake: func(p Place) { place = &p }}); err != nil {
		t.Fatal(err)
	}
	if place == nil || place.Form != nil {
		t.Errorf("a command with no questions left a form: %+v", place)
	}
}
