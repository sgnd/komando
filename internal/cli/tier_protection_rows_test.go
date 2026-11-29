package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
)

// Turning protection off is a safety step on every type whose edit leaf has
// a --protected option (design rule R6, row C609). The rows are listed by
// hand in internal/capability (typesWithEdit, editTypesToday); these tests
// derive the same sets from the leaves, so a type that gains a protected
// field cannot ship without its safety row, and after the v0.18.0 cut the
// rows can be generated from the same rule.

// protectedFieldTypes are the types with an edit leaf that has --protected.
func protectedFieldTypes() []string {
	var out []string
	for _, l := range capability.All() {
		if l.Verb != "edit" || l.Area != "" {
			continue
		}
		if _, ok := l.Option("protected"); ok && !slices.Contains(out, l.Type) {
			out = append(out, l.Type)
		}
	}
	slices.Sort(out)
	return out
}

// protectionOffTypes are the types that have the row "edit --protected=false
// is safety", with whether the row is live today.
func protectionOffTypes() (all []string, today map[string]bool) {
	today = map[string]bool{}
	for _, r := range capability.TierRows() {
		if r.Verb != "edit" || r.Tier != capability.Safety || r.When.Value != "false" || !slices.Equal(r.When.Flags, []string{"protected"}) {
			continue
		}
		all = append(all, r.Type)
		today[r.Type] = r.Today
	}
	slices.Sort(all)
	return all, today
}

// todayEditTypes are the types whose edit leaf is a command of today: it
// has a command ID of today, or its handler is live on its new path.
func todayEditTypes() []string {
	var out []string
	for _, l := range capability.All() {
		if l.Verb != "edit" || l.Area != "" || l.State != capability.Built {
			continue
		}
		if _, ok := l.Option("protected"); !ok {
			continue
		}
		if (len(l.Today) > 0 || handlers[l.Key] != nil) && !slices.Contains(out, l.Type) {
			out = append(out, l.Type)
		}
	}
	slices.Sort(out)
	return out
}

// TestProtectionOffTodayRowsFollowTheEditCommand is the rule that replaces
// editTypesToday: a protection-off row is live today exactly when the
// type's edit command is. After the v0.18.0 cut every row is live and the
// list goes with the Today field.
func TestProtectionOffTodayRowsFollowTheEditCommand(t *testing.T) {
	_, today := protectionOffTypes()
	derived := todayEditTypes()
	for typ, live := range today {
		if live != slices.Contains(derived, typ) {
			t.Errorf("%s: row live today = %v, but the type's edit command is a command of today = %v (editTypesToday)", typ, live, !live)
		}
	}
}

// TestProtectionOffRowsAreGenerated: after the cut the two hand-kept lists
// are gone and protectionOffRows reads the leaves.
func TestProtectionOffRowsAreGenerated(t *testing.T) {
	t.Skip("C609 generation: waits on the v0.18.0 cut (every row live, Today field removed), after C trains 1 and 2")
	src, err := os.ReadFile(filepath.Join("..", "capability", "tier.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"editTypesToday", "typesWithEdit"} {
		if strings.Contains(string(src), name) {
			t.Errorf("internal/capability/tier.go still keeps %s: generate the rows from the edit leaves that have --protected", name)
		}
	}
}

func TestProtectionOffRowsFollowProtectedField(t *testing.T) {
	fields := protectedFieldTypes()
	rows, _ := protectionOffTypes()
	if len(fields) == 0 {
		t.Fatal("no edit leaf has --protected: the derivation reads nothing")
	}
	for _, typ := range fields {
		if !slices.Contains(rows, typ) {
			t.Errorf("%s has an edit leaf with --protected and no row \"edit --protected=false is safety\"", typ)
		}
	}
	for _, typ := range rows {
		if !slices.Contains(fields, typ) {
			t.Errorf("the table has a protection-off row for %s, whose edit leaf has no --protected option", typ)
		}
	}
}
