package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// lineKey is a fresh public key line, "TYPE BASE64", with no comment.
func lineKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
}

// TestSSHGateLineRules pins what `ssh-gate line` refuses and what its
// authorized_keys line holds, one rule per case: the line names komando by
// a full path, and it is exactly one line with one key.
func TestSSHGateLineRules(t *testing.T) {
	invHome(t)
	t.Setenv("PATH", t.TempDir()) // no komando in PATH: komandoPath is selfProgram's answer
	saved := selfProgram
	t.Cleanup(func() { selfProgram = saved })
	key, other := lineKey(t), lineKey(t)
	const self = "/usr/local/bin/komando"
	command := `restrict,command="` + self + ` ssh-gate --name phone" `
	dir := t.TempDir()
	twoKeys := filepath.Join(dir, "two.pub")
	if err := os.WriteFile(twoKeys, []byte(key+" first\n"+other+" second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		rule, self, key, line, code string
	}{
		{rule: "a relative komando path is refused (sshd does not search PATH)", self: "komando", key: key, code: "SSH_GATE_PATH"},
		{rule: "no path for komando is refused", self: "", key: key, code: "SSH_GATE_PATH"},
		{rule: "a key without a comment ends at the key", self: self, key: key, line: command + key},
		{rule: "a comment is kept after the key", self: self, key: key + " my phone", line: command + key + " my phone"},
		{rule: "a line break in the comment adds no second line", self: self, key: key + " x\ncommand=\"sh\" " + other, line: command + key + " x"},
		{rule: "a file of two keys gives the first key only", self: self, key: twoKeys, line: command + key + " first"},
	}
	for _, c := range cases {
		selfProgram = func() (string, error) {
			if c.self == "" {
				return "", errors.New("no path")
			}
			return c.self, nil
		}
		d, e := invRun(t, "ssh-gate", "line", "--name", "phone", c.key)
		line, _ := d["line"].(string)
		switch {
		case c.code != "" && (e == nil || e.Code != c.code || line != ""):
			t.Errorf("%s: line %q, error %+v, want %s", c.rule, line, e, c.code)
		case c.code == "" && (e != nil || line != c.line):
			t.Errorf("%s: line %q (%+v), want %q", c.rule, line, e, c.line)
		}
	}
	// a carriage return ends the key's line too (the comment before it may
	// go with it): one line, the first key alone
	selfProgram = func() (string, error) { return self, nil }
	d, e := invRun(t, "ssh-gate", "line", "--name", "phone", key+" x\rcommand=\"sh\" "+other)
	if line, _ := d["line"].(string); e != nil || !strings.HasPrefix(line, command+key) || strings.ContainsAny(line, "\r\n") || strings.Contains(line, other) {
		t.Errorf("a carriage return in the comment: line %q (%+v)", line, e)
	}
	if got := (gateLine{Line: command + key}).Text(); got != command+key+"\n" {
		t.Errorf("the text output is the line and a line break: %q", got)
	}
}

// TestSSHGateLineUnreadableKeyFile: a key file that exists but cannot be
// read stops with the read error, not with "not an SSH public key" for
// its path.
func TestSSHGateLineUnreadableKeyFile(t *testing.T) {
	unixOnly(t, "file modes")
	if os.Geteuid() == 0 {
		t.Skip("SKIPPED: root reads a file of mode 000")
	}
	f := filepath.Join(t.TempDir(), "phone.pub")
	if err := os.WriteFile(f, []byte(lineKey(t)+" phone\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := gatePublicKey(f); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("an unreadable key file: %v, want the permission error", err)
	}
}
