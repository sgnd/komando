package cli

import (
	"testing"
)

// flagSynonyms are the flags that keep a second spelling for good (a word
// from kubectl, or the plain word for an edit): on each command the flag is
// visible, and the synonym is hidden and shares its value.
var flagSynonyms = []struct {
	path     []string
	now, old string
}{
	{[]string{"fs", "write"}, "content", "value"},
}

func TestFlagSynonyms(t *testing.T) {
	root := newRoot(tcl)
	for _, r := range flagSynonyms {
		c := findCmd(t, root, r.path...)
		now, old := c.Flags().Lookup(r.now), c.Flags().Lookup(r.old)
		if now == nil || now.Hidden {
			t.Errorf("%v: --%s must be visible", r.path, r.now)
			continue
		}
		if old == nil || !old.Hidden || old.Value != now.Value {
			t.Errorf("%v: --%s must be a hidden spelling of --%s", r.path, r.old, r.now)
		}
	}
}

// logs keeps --priority and --timestamps.
func TestLogsIdleFlagsGone(t *testing.T) {
	root := newRoot(tcl)
	for _, flag := range []string{"priority", "timestamps"} {
		if f := findCmd(t, root, "logs").Flags().Lookup(flag); f == nil || f.Hidden {
			t.Errorf("logs --%s stays visible", flag)
		}
	}
}
