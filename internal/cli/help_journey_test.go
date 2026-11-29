package cli

import (
	"strings"
	"testing"
)

func TestUsedByText(t *testing.T) {
	if got := usedByText([]string{"a", "b"}); got != "a,b" {
		t.Errorf("short: %q", got)
	}
	if got := usedByText([]string{"app-01", "app-02", "c", "d"}); got != "4 (app-01, app-02, +2)" {
		t.Errorf("long: %q", got)
	}
}

func TestGuideSections(t *testing.T) {
	for _, topic := range guideTopics {
		if s := guideSection(topic); !strings.HasPrefix(s, "## ") {
			t.Errorf("guide %s: %q", topic, s)
		}
	}
	if guideSection("nosuch") != "" {
		t.Error("unknown topic should be empty")
	}
	if !strings.HasPrefix(guideSection("change"), "## 4. Change things safely") {
		t.Errorf("change: %q", guideSection("change")[:30])
	}
}

func TestPolicyCheckText(t *testing.T) {
	if got := (policyCheck{}).Text(); !strings.HasPrefix(got, "Allowed") || strings.Count(got, "\n") != 1 {
		t.Errorf("allowed: %q", got)
	}
}

// Every kind of add has its body, and every provider of its type has an add
// whose help (the table's, which a person sees) names the type.
func TestConnAddKindsExist(t *testing.T) {
	root := newRoot(tcl)
	for k := range connAddKinds {
		if c := connAddCmdFor(k); c.Name() != "add" {
			t.Errorf("%s: the add body is %q", k, c.Name())
		}
		typ, adds := typeWord(k), 0
		for _, p := range findCmd(t, root, typ).Commands() {
			if p.Hidden || !p.HasSubCommands() {
				continue
			}
			c, _, err := p.Find([]string{"add"})
			if err != nil || c == p {
				continue // a provider with no add of its own (cluster swarm: O-41)
			}
			adds++
			if !strings.Contains(c.Short, " "+typ+" ") {
				t.Errorf("%s %s add: %q does not name the %s", typ, p.Name(), c.Short, typ)
			}
		}
		if adds == 0 {
			t.Errorf("%s: no provider has an add", typ)
		}
	}
}
