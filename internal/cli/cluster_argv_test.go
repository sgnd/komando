package cli

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/kube"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/policy"
	"github.com/sgnd/komando/internal/store"
)

// argvCases are commands given to sh -c as one word: the pod runs the
// whole text as a script, and each rule that reads the words a program
// gets must see it there.
var argvCases = []struct{ script, rule string }{
	{"rm /app/data.db", "rm-files"},
	{"apt-get remove -y openssh-server", "pkg-remove-essential"},
	{"apt-get autoremove -y", "pkg-implicit-remove"},
	{"usermod -L root", "account-lock"},
	{"docker rm -f db", "docker-rm"},
	{"docker container prune -f", "docker-prune"},
	{"docker kill db", "docker-kill"},
	{"docker run --privileged alpine", "docker-host"},
	{"docker exec -i db sh", "container-shell"},
	{"kubectl scale deploy/api --replicas=0", "kubectl-scale-zero"},
}

// cluster kubernetes exec runs its words as an argument vector: the
// policy reads that same vector, so each rule stops the command, and
// nothing reaches the pod.
func TestClusterExecPolicyReadsTheArgv(t *testing.T) {
	invHome(t)
	l := newLabCluster(t)
	mustRun(t, "import", "kubeconfig", l.kubeconfigFile(t, "    token: test-token-abcdef"))
	for _, c := range argvCases {
		before := l.seen("/exec")
		_, e := cliRun(t, "cluster", "kubernetes", "exec", "prod", "pod-a", "--", "sh", "-c", c.script)
		if e == nil || e.Code != "POLICY_BLOCKED" || !strings.Contains(e.Message, c.rule) {
			t.Errorf("sh -c %q: %+v, want POLICY_BLOCKED by %s", c.script, e, c.rule)
		}
		if n := l.seen("/exec"); n != before {
			t.Errorf("sh -c %q: %d exec request(s) reached the pod", c.script, n-before)
		}
		if e != nil && !strings.Contains(e.Hint, "run it again with --allow-dangerous") {
			t.Errorf("sh -c %q: a script is told the flag: %q", c.script, e.Hint)
		}
	}
	// "$@" hands the script one word per argument
	if _, e := cliRun(t, "cluster", "kubernetes", "exec", "prod", "pod-a", "--", "sh", "-c", `"$@"`, "sh", "rm", "/app/data.db"); e == nil || !strings.Contains(e.Message, "rm-files") {
		t.Errorf(`sh -c '"$@"' sh rm ...: %+v, want POLICY_BLOCKED by rm-files`, e)
	}
	// an AI agent is told to ask the person, who answers in the window
	asAgent(t, false, false)
	_, e := cliRun(t, "cluster", "kubernetes", "exec", "prod", "pod-a", "--", "sh", "-c", argvCases[0].script)
	if e == nil || e.Code != "POLICY_BLOCKED" || !strings.HasPrefix(e.Hint, "check with --dry-run, ask the user") || !strings.Contains(e.Hint, "--allow-dangerous (komando then asks them in a window") {
		t.Errorf("an agent: %+v", e)
	}
}

// What the policy passed is what the pod gets: the exec request carries
// the words as they were given, one command= value each.
func TestClusterExecSendsTheCheckedArgv(t *testing.T) {
	invHome(t)
	l := newLabCluster(t)
	mustRun(t, "import", "kubeconfig", l.kubeconfigFile(t, "    token: test-token-abcdef"))
	words := []string{"sh", "-c", "grep -c -F 'a b' /app/notes.txt; echo \"$HOME\"", ""}
	_, _ = cliRun(t, append([]string{"cluster", "kubernetes", "exec", "prod", "pod-a", "--"}, words...)...)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range l.reqs {
		path, query, _ := strings.Cut(r, "?")
		if !strings.HasSuffix(path, "/exec") {
			continue
		}
		q, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		if got := q["command"]; !slices.Equal(got, words) {
			t.Errorf("the pod got %q, want %q", got, words)
		}
		if toks, bad := policy.Lex(out.ArgvLine(words)); bad != "" || len(toks) != 1 || !slices.Equal(tokenTexts(toks[0]), words) {
			t.Errorf("the policy reads %v (%s), the pod runs %q", toks, bad, words)
		}
		return
	}
	t.Fatal("no exec request reached the lab")
}

// A word that only holds text (a grep pattern, a label value) is not a
// command: the policy reads it as one argument, as the pod gets it.
func TestClusterWordsWithTextAreArguments(t *testing.T) {
	invHome(t)
	l := newLabCluster(t)
	mustRun(t, "import", "kubeconfig", l.kubeconfigFile(t, "    token: test-token-abcdef"))
	for _, args := range [][]string{
		{"cluster", "kubernetes", "exec", "prod", "pod-a", "--read-only", "--", "grep", "-c", "rm -rf /", "/app/notes.txt"},
		{"cluster", "kubernetes", "raw", "prod", "--write", "--", "label", "deployment", "api", "note=rm -rf /"},
	} {
		if got := wouldBlock(t, args...); got != "<nil>" {
			t.Errorf("%q: would be blocked by %s", args, got)
		}
	}
}

// A kubeconfig login program is run as its words too: a script it gives
// to sh -c is read as a script.
func TestClusterPluginPolicyReadsTheArgv(t *testing.T) {
	invHome(t)
	x := &kube.Context{}
	x.User.Exec = &kube.ExecAuth{Command: "/bin/sh", Args: []string{"-c", "rm ~/.ssh/id_ed25519; echo token"}}
	if err := guardKubePlugin(tcl, &store.Conn{Name: "c"}, x); err == nil || toErr(err).Code != "POLICY_BLOCKED" {
		t.Errorf("a login program that deletes a file: %v, want POLICY_BLOCKED", err)
	}
	x.User.Exec = &kube.ExecAuth{Command: "kubelogin", Args: []string{"get-token", "--note", "rm -rf /"}, Env: []struct {
		Name  string `yaml:"name"`
		Value string `yaml:"value"`
	}{{"PATH", "/opt/my tools"}}}
	if l := pluginLine(x.User.Exec); l != "PATH='/opt/my tools' kubelogin get-token --note 'rm -rf /'" {
		t.Errorf("the line shows the words the program gets and its environment: %q", l)
	}
}

// The shell reads argvLine back into the words it was made from, as the
// policy's reader does: so the policy judges the argument vector that
// runs, whatever the words hold.
func TestArgvLineReadsBackTheWords(t *testing.T) {
	r := rand.New(rand.NewPCG(1073, 1101))
	const chars = "ab=-_./:~#*?[]{},!$`'\"\\;|&<>() \t\nX0é"
	lists := [][]string{{""}, {"a=b", "c"}, {"-", "--"}, {"'"}, {"\\"}, {"$(id)"}, {"a\nreboot"}, {"~"}}
	for range 3000 {
		words := make([]string, 1+r.IntN(5))
		for i := range words {
			w := make([]rune, r.IntN(7))
			for j := range w {
				w[j] = []rune(chars)[r.IntN(len([]rune(chars)))]
			}
			words[i] = string(w)
		}
		lists = append(lists, words)
	}
	for _, words := range lists {
		line := out.ArgvLine(words)
		toks, bad := policy.Lex(line)
		if bad != "" || len(toks) != 1 || !slices.Equal(tokenTexts(toks[0]), words) {
			t.Fatalf("out.ArgvLine(%q) = %q, read back as %v (%s)", words, line, toks, bad)
		}
		for _, tok := range toks[0] {
			if tok.Op || tok.Expands || tok.Brace {
				t.Fatalf("out.ArgvLine(%q) = %q: %q is read as an operator or expanded", words, line, tok.Text)
			}
		}
		if i := slices.IndexFunc(words, func(w string) bool { return strings.Contains(w, "=") }); i == 0 && !strings.HasPrefix(line, "'") {
			t.Fatalf("out.ArgvLine(%q) = %q: the first word would be read as a variable setting", words, line)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	for _, words := range lists[:400] {
		// the real shell gives the same words back, one NUL after each
		got, err := exec.Command("/bin/sh", "-c", "set -- "+out.ArgvLine(words)+`; for a; do printf '%s\0' "$a"; done`).Output()
		if err != nil {
			t.Fatalf("sh reading %q: %v", out.ArgvLine(words), err)
		}
		if back := strings.Split(strings.TrimSuffix(string(got), "\x00"), "\x00"); !slices.Equal(back, words) || !bytes.HasSuffix(got, []byte{0}) {
			t.Fatalf("sh reads %q as %q, want %q", out.ArgvLine(words), back, words)
		}
	}
}

func tokenTexts(toks []policy.Token) []string {
	s := make([]string, len(toks))
	for i, t := range toks {
		s[i] = t.Text
	}
	return s
}

// The dry run shows the command as the pod gets it.
func TestClusterExecDryRunShowsTheArgv(t *testing.T) {
	invHome(t)
	l := newLabCluster(t)
	mustRun(t, "import", "kubeconfig", l.kubeconfigFile(t, "    token: test-token-abcdef"))
	d, e := cliRun(t, "--dry-run", "cluster", "kubernetes", "exec", "prod", "pod-a", "--read-only", "--", "grep", "-c", "a b", "/app/notes.txt")
	if e != nil {
		t.Fatalf("%+v", e)
	}
	if got := d["would_run"]; got != "exec pod-a -- grep -c 'a b' /app/notes.txt" {
		t.Errorf("would_run = %q", got)
	}
	// masked as everything stored or sent: the script after sh -c is read
	// with the shell's grammar, so the setting's value is hidden and the
	// command after it stays
	d, e = cliRun(t, "--dry-run", "cluster", "kubernetes", "exec", "prod", "pod-a", "--", "sh", "-c", "PGPASSWORD=x; rm -rf /data")
	if e != nil && d == nil {
		t.Fatalf("%+v", e)
	}
	if got := fmt.Sprint(d["would_run"]); got != "exec pod-a -- sh -c 'PGPASSWORD=[hidden]; rm -rf /data'" {
		t.Errorf("would_run = %q", got)
	}
}
