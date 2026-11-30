package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/policy"
	"github.com/sgnd/komando/internal/store"
)

// TestPolicyText pins the sentences of the policy commands: what check, list,
// create, remove and the switch say to a person.
func TestPolicyText(t *testing.T) {
	t.Run("check", func(t *testing.T) {
		if got, want := (policyCheck{}).Text(), "Allowed: no rule blocks this command.\n"; got != want {
			t.Errorf("allowed: %q, want %q", got, want)
		}
		hits := []policy.Rule{{ID: "r1", Reason: "does x"}, {ID: "r2", Reason: "does y"}}
		got := policyCheck{Blocked: true, Matches: hits[:1], Off: map[string]string{}}.Text()
		if want := "Blocked: does x (rule r1)\n"; got != want {
			t.Errorf("blocked: %q, want %q", got, want)
		}
		got = policyCheck{Blocked: true, Matches: hits, Off: map[string]string{"r2": "web1, web2"}}.Text()
		if want := "Blocked: does x (rule r1); does y (rule r2 matches; off on web1, web2)\n"; got != want {
			t.Errorf("blocked, one rule off: %q, want %q", got, want)
		}
	})

	t.Run("list", func(t *testing.T) {
		list := policyList{
			"builtin": []map[string]string{
				{"id": "b-on", "reason": "does one", "off": ""},
				{"id": "b-off", "reason": "does two", "off": "web1"},
			},
			"custom_rules": []map[string]string{
				{"id": "custom-aaaa1111", "pattern": `kubectl\s+delete`, "off": ""},
				{"id": "custom-bbbb2222", "pattern": "a(b", "off": "", "error": "missing closing )"},
			},
			"sql":       []driver.Rule{{ID: "s-1", Reason: "sql one"}},
			"redis":     []driver.Rule{{ID: "r-1", Reason: "redis one"}},
			"memcached": []driver.Rule{{ID: "m-1", Reason: "memcached one"}},
			"data":      []driver.Rule{{ID: "d-1", Reason: "data one"}},
			"note":      "the note",
		}
		text := list.Text()
		for _, want := range []string{
			"shell b-on does one",
			"shell b-off does two (off on: web1)",
			`shell custom-aaaa1111 your pattern: kubectl\s+delete`,
			"shell custom-bbbb2222 broken (missing closing )): a(b",
			"sql s-1 sql one",
			"redis r-1 redis one",
			"memcached m-1 memcached one",
			"data d-1 data one",
		} {
			if !hasRow(text, want) {
				t.Errorf("the list has no row %q:\n%s", want, text)
			}
		}
		if !strings.HasSuffix(text, "\nthe note\nthe patterns: komando policy list -o json; test a command: komando policy check '...'\n") {
			t.Errorf("the end of the list:\n%s", text)
		}
		if strings.Contains(text, "b-on does one (off") {
			t.Errorf("a rule that is on says it is off:\n%s", text)
		}
		// no rules of a kind, no rows: only the headings and the note
		if bare := (policyList{"note": "n"}).Text(); !strings.HasSuffix(bare, "\nn\nthe patterns: komando policy list -o json; test a command: komando policy check '...'\n") || strings.Contains(bare, "shell") {
			t.Errorf("an empty list:\n%s", bare)
		}
	})

	t.Run("create and remove", func(t *testing.T) {
		t.Cleanup(func() { setGate(tcl, false, gateDryRun) })
		yes, no := true, false
		id := policy.CustomID(`a\s+b`)
		for _, tc := range []struct {
			name string
			p    policyChange
			dry  bool
			want string
		}{
			{"added", policyChange{Custom: []string{`a\s+b`}, Added: &yes, pattern: `a\s+b`}, false, "added the deny rule a\\s+b as " + id + " (1 custom rule now)\n"},
			{"would add", policyChange{Custom: []string{`a\s+b`}, Added: &yes, pattern: `a\s+b`}, true, "would add the deny rule a\\s+b as " + id + " (dry run; 1 custom rule then)\n"},
			{"there already", policyChange{Custom: []string{`a\s+b`, "c"}, Added: &no, pattern: `a\s+b`}, false, "the deny rule a\\s+b is there already, as " + id + " (2 custom rules)\n"},
			{"there already, in a dry run", policyChange{Custom: []string{`a\s+b`}, Added: &no, pattern: `a\s+b`}, true, "the deny rule a\\s+b is there already, as " + id + " (1 custom rule)\n"},
			{"removed", policyChange{Custom: []string{}, Removed: `a\s+b`}, false, "removed the deny rule a\\s+b (0 custom rules left)\n"},
			{"would remove", policyChange{Custom: []string{"c"}, Removed: `a\s+b`}, true, "would remove the deny rule a\\s+b (dry run; 1 custom rule left then)\n"},
		} {
			p := tc.p
			if p.Added != nil {
				p.ID = id
			}
			if got := p.TextFor(&out.Printer{DryRun: tc.dry}); got != tc.want {
				t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
			}
		}

		// create names the next steps, except in a dry run
		next := []string{"komando policy check 'COMMAND'", "komando policy remove " + id}
		for _, dry := range []bool{false, true} {
			tcl.nextNow = nil
			setGate(tcl, dry, gateDryRun)
			p := policyChange{Custom: []string{`a\s+b`}, Added: &yes, pattern: `a\s+b`}.denied(tcl)
			if p.ID != id || !strings.Contains(p.Next, "komando policy remove "+id) || !strings.Contains(p.Next, "komando policy check 'COMMAND'") {
				t.Errorf("dry %v: id %q next %q", dry, p.ID, p.Next)
			}
			if dry && tcl.nextNow != nil {
				t.Errorf("a dry run names next steps: %q", tcl.nextNow)
			}
			if !dry && !slices.Equal(tcl.nextNow, next) {
				t.Errorf("next steps %q, want %q", tcl.nextNow, next)
			}
		}
		tcl.nextNow = nil
	})

	t.Run("switch", func(t *testing.T) {
		on := policySwitch{Rule: "docker-prune", Stops: "prunes", Hosts: []string{}, HostIDs: []string{}, Groups: []string{}}
		if got, want := on.Text(), "the rule docker-prune is on everywhere\n"; got != want {
			t.Errorf("on: %q, want %q", got, want)
		}
		if on.where() != "" {
			t.Errorf("a rule that is on is off on %q", on.where())
		}
		some := policySwitch{Rule: "docker-prune", Stops: "prunes", Off: true, Hosts: []string{"web1", "web2"}, HostIDs: []string{"a", "b"}, Groups: []string{}}
		if got, want := some.Text(), "komando no longer stops what the rule docker-prune stops (prunes) on: web1, web2\n"; got != want {
			t.Errorf("off on servers: %q, want %q", got, want)
		}
		if some.where() != "web1, web2" {
			t.Errorf("where, servers only: %q", some.where())
		}
		some.Groups = []string{"lab", "web"}
		if got, want := some.where(), "web1, web2 (from @lab, @web)"; got != want {
			t.Errorf("where, with groups: %q, want %q", got, want)
		}
		every := policySwitch{Rule: "docker-prune", Stops: "prunes", Off: true, Everywhere: true}
		if got, want := every.Text(), "komando no longer stops what the rule docker-prune stops (prunes) on: every server\n"; got != want {
			t.Errorf("off everywhere: %q, want %q", got, want)
		}
	})

	// the sentence the person confirms
	t.Run("off sentence", func(t *testing.T) {
		sw := policySwitch{Rule: "x", Off: true, Hosts: []string{"web1"}}
		for _, c := range []struct {
			verb string
			rule policy.Rule
			want string
		}{
			{"switching", policy.Rule{ID: "check-failed", Reason: "unread"}, "switching the rule check-failed off on web1: with this off, komando no longer catches a command its checks cannot read, so such a command runs unchecked"},
			{"switches", policy.Rule{ID: "check-failed"}, "switches the rule check-failed off on web1: with this off, komando no longer catches a command its checks cannot read, so such a command runs unchecked"},
			{"switching", policy.Rule{ID: "rm-root", Reason: "deletes the root folder"}, "switching the rule rm-root off on web1: with this off, komando no longer catches a command that deletes the root folder"},
			{"switching", policy.Rule{ID: "docker-prune", Reason: "prunes docker"}, "switching the rule docker-prune off on web1: komando no longer stops a command that prunes docker"},
		} {
			if got := offSentence(c.verb, c.rule, sw); got != c.want {
				t.Errorf("%s %s: %q, want %q", c.verb, c.rule.ID, got, c.want)
			}
		}
	})

	// the rules that are off: a switch whose servers are gone is not off, the
	// keystone rules come first
	t.Run("rules off", func(t *testing.T) {
		st := &store.State{Hosts: map[string]*store.Host{"web1": {Name: "web1", Rec: store.Rec{ID: "id-1"}}}}
		st.Settings.RulesOff = []store.RuleOff{
			{Rule: "docker-prune", HostIDs: []string{"id-1"}},
			{Rule: "pkg-remove-essential", HostIDs: []string{"id-gone"}},
			{Rule: "rm-root", Everywhere: true},
			{Rule: "mkfs", HostIDs: []string{"id-gone"}},
		}
		var got []string
		for _, sw := range rulesOff(st) {
			got = append(got, sw.Rule)
		}
		if want := []string{"rm-root", "docker-prune"}; !slices.Equal(got, want) {
			t.Errorf("rulesOff = %v, want %v", got, want)
		}
	})
}

// hasRow says whether the table has a line whose words are those of want.
func hasRow(table, want string) bool {
	w := strings.Fields(want)
	for _, line := range strings.Split(table, "\n") {
		if f := strings.Fields(line); len(f) >= len(w) && slices.Equal(f[:len(w)], w) {
			return true
		}
	}
	return false
}

// policy create and rm say "would" in a dry run, and show the pattern as
// written, not Go-quoted.
func TestPolicyChangeText(t *testing.T) {
	t.Cleanup(func() { setGate(tcl, false, gateDryRun) })
	yes := true
	for _, tc := range []struct {
		dry  bool
		p    policyChange
		want string
	}{
		{false, policyChange{Custom: []string{`a\s+b`}, Added: &yes, pattern: `a\s+b`}.denied(tcl), "added the deny rule a\\s+b as " + policy.CustomID(`a\s+b`) + " (1 custom rule now)\n"},
		{true, policyChange{Custom: []string{`a\s+b`}, Added: &yes, pattern: `a\s+b`}.denied(tcl), "would add the deny rule a\\s+b as " + policy.CustomID(`a\s+b`) + " (dry run; 1 custom rule then)\n"},
		{false, policyChange{Custom: []string{}, Removed: `a\s+b`}, "removed the deny rule a\\s+b (0 custom rules left)\n"},
		{true, policyChange{Custom: []string{}, Removed: `a\s+b`}, "would remove the deny rule a\\s+b (dry run; 0 custom rules left then)\n"},
	} {
		if got := tc.p.TextFor(&out.Printer{DryRun: tc.dry}); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}
