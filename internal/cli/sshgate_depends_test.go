package cli

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// A command that "depends" on how it is run and has no read form is a change for a read key: the
// fail-closed default of gateWrites. A command added later with dependsOn and no gateReadForm
// entry is refused the same way, and the refusal carries the command's own note.
func TestGateWritesDependsWithoutReadFormIsAChange(t *testing.T) {
	seen := 0
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}
		name := commandName(c)
		top, _, _ := strings.Cut(name, ".")
		if c == c.Root() || top == "completion" || top == "help" {
			return
		}
		k, ok := kindOf(c)
		if !ok || k.Kind != kindDepends || gateReadForm[cmdKeys[name]] != nil || gateNotForReadKey[cmdKeys[name]] != "" {
			return
		}
		seen++
		want := "it may change something (" + k.Note + ")"
		if got := gateWrites(c, name); got != want {
			t.Errorf("%s: gateWrites = %q, want %q", name, got, want)
		}
	}
	walk(newRoot(tcl))
	if seen < 4 {
		t.Errorf("only %d commands depend with no read form: the walk lost them", seen)
	}
}
