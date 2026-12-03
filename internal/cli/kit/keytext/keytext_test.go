package keytext

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestNormal(t *testing.T) {
	for in, want := range map[string]string{
		"":                 "",
		" \r\n\n":          "",
		"a\r\nb":           "a\nb\n",
		"a\rb\r":           "a\nb\n",
		"\n  a\nb\n\n":     "a\nb\n",
		"a\n\tb with tab ": "a\n\tb with tab\n",
	} {
		if got := Normal(in); got != want {
			t.Errorf("Normal(%q) = %q, want %q", in, got, want)
		}
	}
}

// The public key in the head of an OpenSSH key is read without opening the
// key; other text has none.
func TestOpensshPublic(t *testing.T) {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(sk, "", []byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ssh.NewPublicKey(sk.Public())
	got := opensshPublic(string(pem.EncodeToMemory(blk)))
	if got == nil || ssh.FingerprintSHA256(got) != ssh.FingerprintSHA256(pub) {
		t.Errorf("got %v", got)
	}
	for _, s := range []string{"", "no key", string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: []byte("short")}))} {
		if opensshPublic(s) != nil {
			t.Errorf("%q has a public key", s)
		}
	}
}
