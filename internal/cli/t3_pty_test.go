//go:build !windows

package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// t3Cases are the T3 rows of the rule table a person meets at the
// terminal, each typed in full: the one question is "Type <answer> to
// continue", the answer is the name of what goes, the count of several or
// the target for a whole-target step, and never yes (S-7.3, OD-8).
var t3Cases = []struct {
	id     string
	answer string // the shown answer: "the name k" or "2 (...)"
	args   []string
}{
	{"queue.kafka.message.delete", "the name t", []string{"queue", "kafka", "message", "delete", "--all", "q1", "t"}},
	{"queue.kafka.topic.delete", "the name t", []string{"queue", "kafka", "topic", "delete", "q1", "t"}},
	{"storage.s3.object.delete", "the name k", []string{"storage", "sftp", "object", "delete", "st1", "k"}},
	{"registry.oci.image.delete", "the name a:1", []string{"registry", "oci", "image", "delete", "reg1", "a:1"}},
	{"registry.oci.image.prune", "the name a", []string{"registry", "oci", "image", "prune", "reg1", "a", "--keep", "5"}},
	{"database.postgres.restore", "the name db1", []string{"database", "postgres", "restore", "db1", "--from", "testdata/golden_restore.sql"}},
	{"database.postgres.user.add", "the name app_ro", []string{"database", "postgres", "user", "add", "db1", "app_ro", "--credential", "gsec"}},
	{"database.postgres.user.edit", "the name app_ro", []string{"database", "postgres", "user", "edit", "db1", "app_ro", "--credential", "gsec"}},
	// what db user rm and db kill asked before D3: query names the dropped
	// user, and a session's end the conn
	{"database.postgres.query", "the name bob", []string{"database", "postgres", "query", "db1", "--write", "DROP USER bob"}},
	{"database.postgres.query", "the name db1", []string{"database", "postgres", "query", "db1", "--write", "select pg_terminate_backend(42)"}},
	{"fs.rm", "the name /tmp/x", []string{"fs", "rm", "web1", "/tmp/x"}},
	{"fs.rm", "the name /tmp/x", []string{"fs", "rm", "web1", "/tmp/x", "--recursive"}},
	{"docker.rm", "the name c1", []string{"docker", "rm", "web1", "c1"}},
	{"docker.prune", "the name web1", []string{"docker", "prune", "web1"}},
	{"credential.password.remove", "the name gsec", []string{"credential", "password", "remove", "gsec"}},
	{"credential.token.remove", "the name gsec", []string{"credential", "token", "remove", "gsec"}}, // one saved value for both kinds until step E
	{"credential.key.remove", "the name gkey", []string{"credential", "key", "remove", "gkey", "--delete-file"}},
	{"pkg.rm", "the name openssh-server", []string{"pkg", "rm", "web1", "openssh-server"}},
	{"copy", "the name web1", []string{"copy", "testdata", "web1:/tmp/x", "--sync", "--delete"}},
	// what user rm, svc stop and user lock asked before the cut (D1): exec
	// on a server that is not protected asks for its name
	{"host.exec", "the name web1", []string{"host", "ssh", "exec", "web1", "--", "userdel", "bob"}},
	{"host.exec", "the name web1", []string{"host", "ssh", "exec", "web1", "--", "systemctl", "stop", "sshd"}},
	{"host.exec", "the name web1", []string{"host", "ssh", "exec", "web1", "--", "usermod", "-L", "root"}},
}

// Every T3 row a command always has (not one decided at run time) asks a
// person at a real terminal one typed question that names what goes, and a
// wrong answer stops it with exit 6 and changes nothing (S-7.3, S-7.4). The
// targets are addresses nothing answers on: a command that got past the
// question would fail later with another code.
func TestT3AsksTheTypedName(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a process per command")
	}
	covered := map[string]bool{}
	for _, c := range t3Cases {
		covered[c.id] = true
	}
	for _, r := range riskRows {
		if r.tier == tierDangerous && r.dynamic == "" && !covered[keyID(r.key)] {
			t.Errorf("the T3 row %s has no PTY case in t3Cases", keyID(r.key))
		}
	}
	invHome(t)
	t.Setenv("T3_SECRET", "t3-value")
	l := newLabCluster(t)
	for _, a := range [][]string{
		{"host", "ssh", "add", "web1", "u@127.0.0.1:1"},
		{"cache", "redis", "add", "cache1", "redis://127.0.0.1:1/0"},
		{"database", "postgres", "add", "db1", "postgres://u@127.0.0.1:1/app"},
		{"queue", "kafka", "add", "q1", "kafka://127.0.0.1:1"},
		{"storage", "sftp", "add", "st1", "sftp://u@127.0.0.1:1/up"},
		{"registry", "oci", "add", "reg1", "registry://u@127.0.0.1:1?tls=false"},
		{"import", "kubeconfig", l.kubeconfigFile(t, "    token: test-token-abcdef")},
		{"credential", "password", "add", "gsec", "--from-env", "T3_SECRET"},
		{"credential", "key", "create", "gkey"},
	} {
		mustRun(t, a...)
	}
	for _, c := range t3Cases {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			p := startPTYEnv(t, []string{"KOMANDO_PTY_AS=person"}, c.args...)
			p.answer(" to continue: ", "wrong-answer\r")
			code := p.exit()
			shown := p.shown()
			if code != out.ExitPolicy || strings.Count(shown, "Type ") != 1 || strings.Contains(shown, "Type yes") ||
				!strings.Contains(shown, "Type "+c.answer) || strings.Contains(shown, "[y/N") {
				t.Errorf("exit %d, want %d with one typed question for %q; the screen:\n%s", code, out.ExitPolicy, c.answer, shown)
			}
		})
	}
	// on a protected server the one typed question says so and covers the
	// protection too: no [y/N] after it (S-7.4, C-C04)
	mustRun(t, "host", "ssh", "add", "prod1", "u@127.0.0.1:1", "--protected")
	t.Run("protected", func(t *testing.T) {
		p := startPTYEnv(t, []string{"KOMANDO_PTY_AS=person"}, "host", "ssh", "exec", "prod1", "--", "reboot")
		p.answer(" to continue: ", "prod1\r")
		code := p.exit()
		shown := p.shown()
		if code == out.ExitPolicy || strings.Count(shown, "Type ") != 1 || !strings.Contains(shown, "prod1 (protected)") || strings.Contains(shown, "[y/N") {
			t.Errorf("exit %d; the screen:\n%s", code, shown)
		}
	})
	// nothing went: the secret and the key are still there
	if _, err := os.Stat(os.Getenv("KOMANDO_HOME")); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "credential", "password", "show", "gsec")
	if st, _ := loadState(); st == nil || st.Keys["gkey"] == nil {
		t.Error("a wrong answer deleted the key")
	}
}
