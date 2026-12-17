package loginq

import (
	"strings"
	"testing"
)

// A person answers a choice with its number or its name, in any case.
func TestPick(t *testing.T) {
	opts := []string{"Users", "Admins", "admins-eu"}
	for _, c := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"2", "Admins", true}, {" Admins ", "Admins", true}, {"users", "Users", true}, {"ADMINS-EU", "admins-eu", true},
		{"3", "admins-eu", true}, {"4", "", false}, {"0", "", false}, {"admin", "", false}, {"", "", false},
	} {
		i, ok := Pick(opts, c.in)
		got := ""
		if ok {
			got = opts[i]
		}
		if got != c.want || ok != c.ok {
			t.Errorf("Pick(%q) = %d (%q), %v; want %q, %v", c.in, i, got, ok, c.want, c.ok)
		}
	}
	// two options that differ only in case: the exact one wins, a third spelling is not either
	if i, ok := Pick([]string{"Ab", "aB"}, "aB"); i != 1 || !ok {
		t.Errorf("exact: %d %v", i, ok)
	}
	if i, ok := Pick([]string{"Ab", "x", "aB"}, "ab"); ok {
		t.Errorf("an ambiguous name, apart in the list, was picked: %d", i)
	}
	if _, ok := Pick([]string{"Ab", "aB"}, "AB"); ok {
		t.Error("an ambiguous name was picked")
	}
	if i, ok := Pick([]string{"Ab", "aB", "AB"}, "ab"); ok {
		t.Errorf("a name three options fold to was picked: %d", i)
	}
}

// What a server sends is cleaned and cut before anyone shows it; komando's
// own label is left as it is.
func TestCleanCutsAndCleansTheServersWords(t *testing.T) {
	up := func(s string) string { return strings.ToUpper(s) }
	q := Question{Kind: Code, Text: strings.Repeat("a", 500), Label: "One-time code", Server: "vpn.example", Options: []string{"x", "y"}}
	got := Clean(q, up)
	if len([]rune(got.Text)) != MaxQuestionText || got.Label != "One-time code" || got.Server != "VPN.EXAMPLE" || got.Options[1] != "Y" {
		t.Errorf("%+v", got)
	}
	n := Question{Kind: Notice, Text: strings.Repeat("b", 5000)}
	if len([]rune(Clean(n, up).Text)) != MaxNoticeText {
		t.Error("a notice is cut at the notice limit")
	}
	many := Question{Kind: Choice, Options: make([]string, 80)}
	if len(Clean(many, up).Options) != MaxOptions {
		t.Error("too many options")
	}
	if q.Options[0] != "x" || len(q.Text) != 500 {
		t.Error("the question that was passed in was changed")
	}
}

// Cut cuts what a server sent without cleaning it (the session server cuts
// before it sends; the start cleans), and leaves the caller's options alone.
func TestCutOnlyCuts(t *testing.T) {
	opts := []string{strings.Repeat("o", 300), "\x1bx"}
	q := Question{Kind: Choice, Text: strings.Repeat("t", 300) + "\x1b", Options: opts}
	got := Cut(q)
	if len([]rune(got.Text)) != MaxQuestionText || len([]rune(got.Options[0])) != MaxQuestionText || got.Options[1] != "\x1bx" {
		t.Errorf("%+v", got)
	}
	if len(opts[0]) != 300 {
		t.Error("the caller's options were changed")
	}
}

// Every kind on the list has komando's own label.
func TestEveryKindHasALabel(t *testing.T) {
	for _, k := range Kinds {
		if KindLabel(k) == "" {
			t.Errorf("%s has no label", k)
		}
	}
	if KindLabel("weird") != "" {
		t.Error("a kind not on the list has a label")
	}
}
