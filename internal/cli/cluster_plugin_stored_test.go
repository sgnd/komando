package cli

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/kube"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// pluginSecretWord is a kubeconfig user whose login program, sh, gets a
// client secret as the word after its option (kubelogin's
// --oidc-client-secret VALUE), and the variables env.
func pluginSecretWord(secret string, env ...[2]string) string {
	s := "    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: /bin/sh\n" +
		"      args: [\"-c\", \"echo '{\\\"status\\\":{\\\"token\\\":\\\"t\\\"}}'\", \"--oidc-client-secret\", \"" + secret + "\"]\n"
	if len(env) > 0 {
		s += "      env:\n"
		for _, v := range env {
			s += "      - name: \"" + v[0] + "\"\n        value: '" + v[1] + "'\n"
		}
	}
	return s
}

// syslogCopies has the audit send its records to a UDP syslog server and
// returns what that server got so far.
func syslogCopies(t *testing.T) func() string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	mustRun(t, "config", "set", "audit_syslog", "udp://"+pc.LocalAddr().String(), "--yes")
	var got strings.Builder
	return func() string {
		buf := make([]byte, 64<<10)
		for {
			pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return got.String()
			}
			got.Write(buf[:n])
			got.WriteString("\n")
		}
	}
}

// A login program's secret given as the word after its option is shown
// whole to the person who decides, and stored and sent masked: the stop's
// message in the audit log and in syslog, the stop an AI agent reads, and
// the question a person answered at the terminal (confirmed). Each check
// that the secret is gone has its pair: the option is still there.
func TestPluginSecretWordIsStoredMasked(t *testing.T) {
	unixOnly(t, "the kubeconfig's login program is a /bin/sh script")
	const secret = "S3cretValue-9157"
	t.Run("an AI agent's stop", func(t *testing.T) {
		invHome(t)
		l := newLabCluster(t)
		sent := syslogCopies(t)
		setCallerEnv(t, "CLAUDECODE", "1")
		var texts []string
		saved := askOnScreen
		askOnScreen = func(_ *call, text string) (bool, bool) { texts = append(texts, text); return true, true }
		t.Cleanup(func() { askOnScreen = saved; resetApproval() })
		// the agent's import, allowed in the window: its later commands ask
		d, e := cliRun(t, "--yes", "import", "kubeconfig", l.kubeconfigFile(t, pluginSecretWord(secret)))
		if e != nil {
			t.Fatalf("the agent's import, allowed: %+v", e)
		}
		if len(texts) != 1 || !strings.Contains(texts[0], "--oidc-client-secret "+secret) {
			t.Errorf("the window does not show the program whole: %q", texts)
		}
		if s := fmt.Sprint(d); strings.Contains(s, secret) || !strings.Contains(s, "--oidc-client-secret") {
			t.Errorf("the import's note the agent reads: %s", s)
		}
		// a cluster command without a yes stops on the login program
		resetApproval()
		code, printed := runMain(t, "cluster", "kubernetes", "raw", "prod", "--", "get", "pods")
		if code != out.ExitPolicy || !strings.Contains(printed, "SAFETY_SETTING") || strings.Contains(printed, secret) || !strings.Contains(printed, "--oidc-client-secret") {
			t.Errorf("the stop the agent reads: exit %d %s, want SAFETY_SETTING with the option and without its value", code, printed)
		}
		if a := auditText(t); strings.Contains(a, secret) || !strings.Contains(a, "--oidc-client-secret") {
			t.Errorf("the audit log:\n%s", a)
		}
		if s := sent(); strings.Contains(s, secret) || !strings.Contains(s, "--oidc-client-secret") {
			t.Errorf("syslog got:\n%s", s)
		}
	})
	t.Run("a person's yes at the terminal", func(t *testing.T) {
		invHome(t)
		t.Setenv("CI", "")
		noAgent(t)
		l := newLabCluster(t)
		var screen string
		var e error
		asPersonAt(t, "to run it anyway", func(s string) string { screen = s; return "prod" }, func() {
			_, oe := cliRun(t, "import", "kubeconfig", l.kubeconfigFile(t, pluginSecretWord(secret, [2]string{"BASH_ENV", "/dev/null"})))
			if oe != nil {
				e = oe
			}
		})
		if e != nil {
			t.Fatalf("import after the person's yes: %v", e)
		}
		if !strings.Contains(screen, "--oidc-client-secret "+secret) {
			t.Errorf("the question does not show the program whole:\n%s", screen)
		}
		if a := auditText(t); strings.Contains(a, secret) || !strings.Contains(a, `"confirmed"`) || !strings.Contains(a, "--oidc-client-secret") {
			t.Errorf("the audit log:\n%s", a)
		}
	})
}

// A proxy URL's password with no user name (http://:pw@proxy) is shown
// whole in the stop and the window a person reads, and masked in the stop
// record, syslog and what an AI agent reads, as JSON and as text.
func TestProxyPasswordIsStoredMasked(t *testing.T) {
	const pw = "Pr0xyPw-9157"
	invHome(t)
	x := &kube.Context{}
	x.Cluster.Server, x.Cluster.ProxyURL = "https://k.example:6443", "http://:"+pw+"@proxy:3128"
	x.User.Exec = &kube.ExecAuth{Command: "aws", Args: []string{"eks", "get-token", "--cluster-name", "c"}}
	setCallerEnv(t, "CLAUDECODE", "1")
	if err := guardKubePlugin(tcl, &store.Conn{Name: "c"}, x); err == nil || !strings.Contains(toErr(err).Message, pw) {
		t.Fatalf("an agent's cloud login: %v, want a stop that shows the proxy whole", err)
	}
	// end to end: an agent's import, allowed, then a command that stops
	invHome(t)
	noAgent(t)
	sent := syslogCopies(t)
	kc := "apiVersion: v1\nkind: Config\ncurrent-context: prod\nclusters:\n- name: prod\n  cluster:\n    server: https://k.example:6443\n    proxy-url: http://:" + pw + "@proxy:3128\n" +
		"users:\n- name: prod\n  user:\n    exec:\n      apiVersion: client.authentication.k8s.io/v1beta1\n      command: aws\n      args: [eks, get-token, --cluster-name, c]\n" +
		"contexts:\n- name: prod\n  context:\n    cluster: prod\n    user: prod\n"
	file := filepath.Join(t.TempDir(), "eks.yaml")
	if err := os.WriteFile(file, []byte(kc), 0o600); err != nil {
		t.Fatal(err)
	}
	setCallerEnv(t, "CLAUDECODE", "1")
	var texts []string
	saved := askOnScreen
	askOnScreen = func(_ *call, text string) (bool, bool) { texts = append(texts, text); return true, true }
	t.Cleanup(func() { askOnScreen = saved; resetApproval() })
	if _, e := cliRun(t, "--yes", "import", "kubeconfig", file); e != nil {
		t.Fatalf("the agent's import, allowed: %+v", e)
	}
	if len(texts) != 1 || !strings.Contains(texts[0], pw) {
		t.Errorf("the window does not show the proxy whole: %q", texts)
	}
	resetApproval()
	if code, printed := runMain(t, "cluster", "kubernetes", "raw", "prod", "--", "get", "pods"); code != out.ExitPolicy || strings.Contains(printed, pw) || !strings.Contains(printed, "@proxy:3128") {
		t.Errorf("the agent's JSON: exit %d %s", code, printed)
	}
	var stdout, stderr bytes.Buffer
	savedArgs, savedW, savedErr := tcl.args, tcl.out.W, tcl.out.Err
	tcl.args, tcl.out.W, tcl.out.Err = []string{"komando", "-o", "text", "cluster", "kubernetes", "raw", "prod", "--", "get", "pods"}, &stdout, &stderr
	resetApproval()
	setGate(tcl, false, gateDryRun, gateYes, gateAllowDangerous)
	code := executeArgs(tcl.args[1:])
	tcl.args, tcl.out.W, tcl.out.Err = savedArgs, savedW, savedErr
	printed := stdout.String()
	if text := printed + stderr.String(); code != out.ExitPolicy || strings.Contains(text, pw) || !strings.Contains(text, "@proxy:3128") || !strings.Contains(text, "(code SAFETY_SETTING, exit 6)") {
		t.Errorf("the agent's text: exit %d stdout %q stderr %q", code, printed, stderr.String())
	}
	if a := auditText(t); strings.Contains(a, pw) || !strings.Contains(a, "@proxy:3128") {
		t.Errorf("the audit log:\n%s", a)
	}
	if s := sent(); strings.Contains(s, pw) || !strings.Contains(s, "@proxy:3128") {
		t.Errorf("syslog got:\n%s", s)
	}
}
