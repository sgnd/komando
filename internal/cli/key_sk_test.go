package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// key add takes a security key (FIDO2) file: Go cannot read its key
// handle, so the public key comes from FILE.pub, and the warning says
// komando signs with it through ssh-agent.
func TestKeyAddSecurityKey(t *testing.T) {
	invHome(t)
	text, pub := skKeyText(t)
	p := filepath.Join(t.TempDir(), "id_ed25519_sk")
	os.WriteFile(p, []byte(text), 0o600)
	os.WriteFile(p+".pub", ssh.MarshalAuthorizedKey(pub), 0o644)
	d := mustRun(t, "credential", "key", "add", "yubi", p)
	w, _ := d["warnings"].([]any)
	if d["type"] != "sk-ssh-ed25519@openssh.com" || d["fingerprint"] != ssh.FingerprintSHA256(pub) || len(w) != 1 || !strings.Contains(w[0].(string), "ssh-add") {
		t.Errorf("key add: %v", d)
	}
	os.Remove(p + ".pub")
	wantCode(t, "KEY_INVALID", "credential", "key", "add", "yubi2", p) // without .pub it cannot be told apart
}
