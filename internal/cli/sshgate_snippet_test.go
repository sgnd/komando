package cli

import (
	"testing"

	"github.com/sgnd/komando/internal/capability"
)

// A read-only key runs a built-in snippet only when its tier is Read; a full
// key runs every one. Checked by name over the pinned list (snippetTiers).
func TestGateBuiltinSnippetTiers(t *testing.T) {
	invHome(t)
	gateInventory(t)
	setGate(tcl, true, gateYes)
	defer func() { setGate(tcl, false, gateYes) }()
	if len(snippetTiers) != len(builtinSnippets.Names()) {
		t.Fatalf("%d pinned tiers, %d built-in snippets", len(snippetTiers), len(builtinSnippets.Names()))
	}
	changes := 0
	for name, tier := range snippetTiers {
		line := "snippet exec " + name + " web"
		want := ""
		if tier != capability.Read {
			want = "SSH_GATE_READ_ONLY"
			changes++
		}
		if got := gateAnswer(t, line, true); got != want {
			t.Errorf("%q, read-only key (tier %v): %q, want %q", line, tier, got, want)
		}
		if got := gateAnswer(t, line, false); got != "" {
			t.Errorf("%q, full key: %q, want it to run", line, got)
		}
	}
	if changes == 0 {
		t.Fatal("no built-in snippet above Read: the refusal is not exercised")
	}
	if got := gateAnswer(t, "snippet exec pkg-security-refresh web", true); got != "SSH_GATE_READ_ONLY" {
		t.Errorf("pkg-security-refresh, read-only key: %q, want SSH_GATE_READ_ONLY", got)
	}
}

// The built-in decides even when the store holds a read-only recipe of the
// same name: exec reads the built-in first.
func TestGateBuiltinSnippetBeatsSavedRecipe(t *testing.T) {
	invHome(t)
	gateInventory(t)
	was := snippetsOn
	snippetsOn = false // the name was free when this one was saved
	mustRun(t, "snippet", "create", "pkg-security-refresh", "df -h", "--read-only")
	snippetsOn = was
	setGate(tcl, true, gateYes)
	defer func() { setGate(tcl, false, gateYes) }()
	if got := gateAnswer(t, "snippet exec pkg-security-refresh web", true); got != "SSH_GATE_READ_ONLY" {
		t.Errorf("read-only key: %q, want SSH_GATE_READ_ONLY", got)
	}
}
