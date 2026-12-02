package interactive

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

// No text stays on the screen after the key that made it wrong: a help
// paragraph goes when the person types, a refusal goes at the next key.

func staleForm() *Form {
	return NewForm("komando host ssh add", []Field{{
		Key: "arg0", Ask: "Name", Example: "web1", Required: true, Help: "What you call this server.",
		Check: func(_ Answers, v string) string {
			if v == "bad" {
				return "use letters and digits, like web1"
			}
			return ""
		},
	}})
}

func drawnText(f *Form) string { return strings.Join(DrawForm(f, Style{Width: 80}), "\n") }

func formKeys(f *Form, ks ...term.Key) {
	for _, k := range ks {
		f.Key(k)
	}
}

func TestFormHelpGoesWhenTheTypingStarts(t *testing.T) {
	for name, k := range map[string]term.Key{
		"a letter": {Kind: term.KeyRune, Rune: 'a'},
		"a paste":  {Kind: term.KeyPaste, Text: "web"},
	} {
		f := staleForm()
		formKeys(f, term.Key{Kind: term.KeyRune, Rune: '?'})
		if !strings.Contains(drawnText(f), "What you call this server.") {
			t.Fatalf("%s: ? did not open the help:\n%s", name, drawnText(f))
		}
		formKeys(f, k)
		if got := drawnText(f); strings.Contains(got, "What you call this server.") {
			t.Errorf("%s: the help paragraph stays after typing:\n%s", name, got)
		}
	}
	// a backspace and Ctrl-U close it too
	for name, k := range map[string]term.Key{"a backspace": {Kind: term.KeyBackspace}, "Ctrl-U": {Kind: term.KeyClear}} {
		f := staleForm()
		formKeys(f, term.Key{Kind: term.KeyRune, Rune: 'a'}, term.Key{Kind: term.KeyRune, Rune: '?'}) // ? with text typed is a letter
		f.help = true
		formKeys(f, k)
		if strings.Contains(drawnText(f), "What you call this server.") {
			t.Errorf("%s: the help paragraph stays", name)
		}
	}
}

func TestListHelpGoesWhenTheSearchStarts(t *testing.T) {
	l := NewList("Database:", "Which database?", []Row{{Value: "orders", Label: "orders"}, {Value: "users", Label: "users"}}, false)
	l.Key(term.Key{Kind: term.KeyRune, Rune: '?'})
	if !strings.Contains(strings.Join(Draw(l, Style{Width: 80}), "\n"), "Which database?") {
		t.Fatal("? did not open the help")
	}
	l.Key(term.Key{Kind: term.KeyRune, Rune: 'u'})
	if got := strings.Join(Draw(l, Style{Width: 80}), "\n"); strings.Contains(got, "Which database?") {
		t.Errorf("the help paragraph stays after typing:\n%s", got)
	}
}

func TestRefusalGoesAtTheNextKey(t *testing.T) {
	typedBad := func() *Form {
		f := staleForm()
		formKeys(f, term.Key{Kind: term.KeyRune, Rune: 'b'}, term.Key{Kind: term.KeyRune, Rune: 'a'}, term.Key{Kind: term.KeyRune, Rune: 'd'}, term.Key{Kind: term.KeyEnter})
		if !strings.Contains(drawnText(f), "! use letters and digits") {
			t.Fatalf("no refusal was drawn:\n%s", drawnText(f))
		}
		return f
	}
	for name, k := range map[string]term.Key{
		"Esc clears the field": {Kind: term.KeyEsc},
		"Ctrl-U":               {Kind: term.KeyClear},
		"a backspace":          {Kind: term.KeyBackspace},
		"a letter":             {Kind: term.KeyRune, Rune: 'x'},
	} {
		f := typedBad()
		formKeys(f, k)
		if got := drawnText(f); strings.Contains(got, "! use letters") {
			t.Errorf("%s: the refusal stays under the field:\n%s", name, got)
		}
	}
	// the same wrong answer refused again says so again
	f := typedBad()
	formKeys(f, term.Key{Kind: term.KeyEnter})
	if !strings.Contains(drawnText(f), "! use letters and digits") {
		t.Error("Enter on the same wrong answer did not refuse it again")
	}
}
