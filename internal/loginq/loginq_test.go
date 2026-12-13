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
		if got, ok := Pick(opts, c.in); got != c.want || ok != c.ok {
			t.Errorf("Pick(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	// two options that differ only in case: the exact one wins, a third spelling is not either
	if got, ok := Pick([]string{"Ab", "aB"}, "aB"); got != "aB" || !ok {
		t.Errorf("exact: %q %v", got, ok)
	}
	if _, ok := Pick([]string{"Ab", "aB"}, "AB"); ok {
		t.Error("an ambiguous name was picked")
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
