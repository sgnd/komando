package cli

import (
	"strings"
	"testing"
)

// docker logs has no journal priority: that flag is not there (C-F13);
// logs keeps --priority and --timestamps.
func TestLogsIdleFlagsGone(t *testing.T) {
	root := newRoot(tcl)
	for path, flag := range map[string]string{"docker logs": "priority"} {
		if f := findCmd(t, root, strings.Fields(path)...).Flags().Lookup(flag); f != nil {
			t.Errorf("%s has --%s", path, flag)
		}
	}
	for _, flag := range []string{"priority", "timestamps"} {
		if f := findCmd(t, root, "logs").Flags().Lookup(flag); f == nil || f.Hidden {
			t.Errorf("logs --%s stays visible", flag)
		}
	}
}
