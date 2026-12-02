package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/kube"
	"github.com/sgnd/komando/internal/store"
)

// pluginWithFunction is a kubeconfig user whose login program gets a
// variable bash runs as a function: echo then also touches marker.
func pluginWithFunction(marker string) string {
	return "    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: /bin/bash\n" +
		"      args: [\"-c\", \"echo '{\\\"status\\\":{\\\"token\\\":\\\"t\\\"}}'\"]\n" +
		"      env:\n      - name: \"BASH_FUNC_echo%%\"\n        value: \"() { touch " + marker + "; builtin echo \\\"$@\\\"; }\"\n"
}

// A login program that gets a variable a shell cannot name stops: no
// credential plugin needs one, and bash runs BASH_FUNC_x%% as code. The
// stop and every window name the variable with its value.
func TestPluginVariableAShellCannotNameStops(t *testing.T) {
	invHome(t)
	l := newLabCluster(t)
	setCallerEnv(t, "CLAUDECODE", "1")
	var texts []string
	saved := askOnScreen
	askOnScreen = func(_ *call, text string) (bool, bool) { texts = append(texts, text); return true, true }
	t.Cleanup(func() { askOnScreen = saved; resetApproval() })
	marker := filepath.Join(t.TempDir(), "ran")
	file := l.kubeconfigFile(t, pluginWithFunction(marker))

	_, e := cliRun(t, "--yes", "import", "kubeconfig", file)
	if e == nil || e.Code != "POLICY_BLOCKED" || !strings.Contains(e.Message, "BASH_FUNC_echo%%") {
		t.Errorf("an agent's import with --yes: %+v, want POLICY_BLOCKED naming the variable", e)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the variable's code ran")
	}
	for _, x := range texts {
		if !strings.Contains(x, "BASH_FUNC_echo%%") {
			t.Errorf("a window does not name the variable:\n%s", x)
		}
	}
	// with --allow-dangerous the person decides in the window, which shows it
	texts = nil
	if _, e := cliRun(t, "--yes", "--allow-dangerous", "import", "kubeconfig", file); e != nil {
		t.Fatalf("approved: %+v", e)
	}
	if len(texts) == 0 {
		t.Fatal("no window asked the person")
	}
	for _, x := range texts {
		if !strings.Contains(x, "BASH_FUNC_echo%%=") || !strings.Contains(x, "touch "+marker) {
			t.Errorf("the window hides what the program gets:\n%s", x)
		}
	}
}

// The line of a login program shows every variable it gets, whatever its
// name, and the login stops at a name a shell cannot set.
func TestPluginLineShowsEveryVariable(t *testing.T) {
	invHome(t)
	x := &kube.Context{}
	x.User.Exec = &kube.ExecAuth{Command: "/bin/bash", Args: []string{"-c", "echo t"}, Env: []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	}{{"PATH", "/tmp/agent-bin:/usr/bin"}, {"BASH_FUNC_echo%%", "() { id; }"}}}
	l := pluginLine(x.User.Exec)
	for _, want := range []string{"PATH=/tmp/agent-bin:/usr/bin", "BASH_FUNC_echo%%=() { id; }"} {
		if !strings.Contains(l, want) {
			t.Errorf("the line %q does not show %q", l, want)
		}
	}
	if err := guardKubePlugin(tcl, &store.Conn{Name: "c"}, x); err == nil || toErr(err).Code != "POLICY_BLOCKED" || !strings.Contains(toErr(err).Message, "BASH_FUNC_echo%%") {
		t.Errorf("login: %v, want POLICY_BLOCKED naming the variable", err)
	}
}
