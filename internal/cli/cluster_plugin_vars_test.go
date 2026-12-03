package cli

import (
	"os"
	"path/filepath"
	"runtime"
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
	if runtime.GOOS == "windows" {
		t.Skip("Unix only: the kubeconfig's login program is a /bin/sh script")
	}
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
		if !strings.Contains(x, "BASH_FUNC_echo%%") || strings.Contains(x, "touch "+marker) {
			t.Errorf("the window does not name the variable, or shows its value:\n%s", x)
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

// pluginEnv is a kubeconfig user whose login program, bash, gets vars.
func pluginEnv(vars ...[2]string) string {
	s := "    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: /bin/bash\n" +
		"      args: [\"-c\", \"echo '{\\\"status\\\":{\\\"token\\\":\\\"t\\\"}}'\"]\n      env:\n"
	for _, v := range vars {
		s += "      - name: \"" + v[0] + "\"\n        value: '" + v[1] + "'\n"
	}
	return s
}

// A variable that makes the login program load or run other code stops
// the same way, for a person's own import and for an AI agent; the stop
// says why. The settings an honest login program uses are shown and pass.
func TestPluginCodeVariableStops(t *testing.T) {
	invHome(t)
	l := newLabCluster(t)
	marker := filepath.Join(t.TempDir(), "ran")
	sub := "$(touch " + marker + ")"
	for _, c := range []struct {
		name string
		vars [][2]string
	}{
		{"BASH_ENV", [][2]string{{"BASH_ENV", sub}}},
		{"ENV", [][2]string{{"ENV", sub}}},
		{"SHELLOPTS", [][2]string{{"SHELLOPTS", "xtrace"}, {"PS4", sub}}},
	} {
		_, e := cliRun(t, "import", "kubeconfig", l.kubeconfigFile(t, pluginEnv(c.vars...)), "--overwrite")
		if e == nil || e.Code != "POLICY_BLOCKED" || !strings.Contains(e.Message, c.name) || !strings.Contains(e.Message, "run other code") {
			t.Errorf("a person's import with %s: %+v, want POLICY_BLOCKED naming it and why", c.name, e)
		}
	}
	// an AI agent's import with --yes: stopped before any window
	setCallerEnv(t, "CLAUDECODE", "1")
	var texts []string
	saved := askOnScreen
	askOnScreen = func(_ *call, text string) (bool, bool) { texts = append(texts, text); return true, true }
	t.Cleanup(func() { askOnScreen = saved; resetApproval() })
	_, e := cliRun(t, "--yes", "import", "kubeconfig", l.kubeconfigFile(t, pluginEnv([2]string{"BASH_ENV", sub})), "--overwrite")
	if e == nil || e.Code != "POLICY_BLOCKED" || !strings.Contains(e.Message, "BASH_ENV") || len(texts) != 0 {
		t.Errorf("an agent's import with BASH_ENV: %+v, windows %q", e, texts)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the variable's code ran")
	}
	// shown and allowed
	noAgent(t)
	x := &kube.Context{}
	x.User.Exec = &kube.ExecAuth{Command: "kubelogin", Args: []string{"get-token"}, Env: []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	}{{"KUBECONFIG", "/home/a/.kube/config"}, {"HTTPS_PROXY", "http://proxy:3128"}, {"AWS_SHARED_CREDENTIALS_FILE", "/home/a/.aws/credentials"}, {"PIP_CONFIG_FILE", "/etc/pip.conf"}, {"PATH", "/usr/local/bin:/usr/bin"}}}
	if err := guardKubePlugin(tcl, &store.Conn{Name: "c"}, x); err != nil {
		t.Errorf("an honest login program's settings: %v", err)
	}
	if l := pluginLine(x.User.Exec); !strings.Contains(l, "KUBECONFIG=/home/a/.kube/config") || !strings.Contains(l, "PATH=/usr/local/bin:/usr/bin") {
		t.Errorf("the line does not show them: %q", l)
	}
}

// A variable that only picks code (HOME, CLASSPATH, OPENSSL_CONF) does not
// stop a login program: a person's import runs as before, and an AI
// agent's asks the person the same one question, which shows the value
// with the note. Only the names that make it load or run other code stop.
func TestPluginPickingVariableIsShownNotStopped(t *testing.T) {
	invHome(t)
	l := newLabCluster(t)
	vars := [][2]string{{"HOME", "/home/a"}, {"CLASSPATH", "/opt/x.jar"}, {"OPENSSL_CONF", "/etc/ssl/k.cnf"}}
	if _, e := cliRun(t, "import", "kubeconfig", l.kubeconfigFile(t, pluginEnv(vars...))); e != nil {
		t.Errorf("a person's import with HOME set: %+v", e)
	}
	invHome(t) // a new home: the agent's import is the first
	setCallerEnv(t, "CLAUDECODE", "1")
	var texts []string
	saved := askOnScreen
	askOnScreen = func(_ *call, text string) (bool, bool) { texts = append(texts, text); return true, true }
	t.Cleanup(func() { askOnScreen = saved; resetApproval() })
	if _, e := cliRun(t, "--yes", "import", "kubeconfig", l.kubeconfigFile(t, pluginEnv(vars...))); e != nil {
		t.Errorf("an agent's import with HOME set, allowed in the window: %+v", e)
	}
	if len(texts) != 1 || !strings.Contains(texts[0], "HOME=/home/a") || !strings.Contains(texts[0], "OPENSSL_CONF=/etc/ssl/k.cnf") || !strings.Contains(texts[0], "is shown: it decides what runs") {
		t.Errorf("the one window does not show the values with the note: %q", texts)
	}
}

// An empty variable name is one a shell cannot set: it stops too, and
// the reason shows it as ”.
func TestPluginEmptyVariableNameStops(t *testing.T) {
	invHome(t)
	x := &kube.Context{}
	x.User.Exec = &kube.ExecAuth{Command: "kubelogin", Args: []string{"get-token"}, Env: []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	}{{"", "x"}}}
	if err := guardKubePlugin(tcl, &store.Conn{Name: "c"}, x); err == nil || toErr(err).Code != "POLICY_BLOCKED" || !strings.Contains(toErr(err).Message, "''") {
		t.Errorf("an empty name: %v, want POLICY_BLOCKED showing ''", err)
	}
}
