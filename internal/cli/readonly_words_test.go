package cli

import (
	"fmt"
	"testing"
)

// wouldBlock is the code of the stop a --dry-run reports, or "".
func wouldBlock(t *testing.T, args ...string) string {
	t.Helper()
	d, e := cliRun(t, append([]string{"--dry-run"}, args...)...)
	if e != nil {
		t.Fatalf("%v: %+v", args, e)
	}
	wb, _ := d["_meta"].(map[string]any)["would_be_blocked"].(map[string]any)
	return fmt.Sprint(wb["code"])
}

// cluster kubernetes exec --read-only rates the command a read (driver.RiskRead) only
// when komando knows it reads; on a protected cluster anything else needs
// --yes, and a clear change is refused.
func TestClusterExecReadOnly(t *testing.T) {
	invHome(t)
	l := newLabCluster(t)
	mustRun(t, "import", "kubeconfig", l.kubeconfigFile(t, "    token: test-token-abcdef"))
	mustRun(t, "cluster", "kubernetes", "edit", "prod", "--protected")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"cluster", "kubernetes", "exec", "prod", "pod-a", "--read-only", "--", "cat", "/app/config.yml"}, "<nil>"},
		{[]string{"cluster", "kubernetes", "exec", "prod", "pod-a", "--read-only", "--", "printenv"}, "<nil>"},
		{[]string{"cluster", "kubernetes", "exec", "prod", "pod-a", "--read-only", "--", "sh", "-c", "echo out; echo err >&2; exit 3"}, "<nil>"},
		{[]string{"cluster", "kubernetes", "exec", "prod", "pod-a", "--read-only", "--", "myapp", "report"}, "READ_ONLY_VIOLATION"},
		{[]string{"cluster", "kubernetes", "exec", "prod", "pod-a", "--", "cat", "/app/config.yml"}, "PROTECTED_TARGET"},
		{[]string{"cluster", "kubernetes", "exec", "prod", "pod-a", "--read-only", "--", "touch", "/tmp/cache"}, "READ_ONLY_VIOLATION"},
	} {
		if got := wouldBlock(t, c.args...); got != c.want {
			t.Errorf("%v: would be blocked by %s, want %s", c.args, got, c.want)
		}
	}
}
