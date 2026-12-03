// Package keytext reads an SSH private key given as its text (pasted or
// piped in): it evens out the text and says what it is, without ever
// repeating it in an error.
package keytext

import (
	"encoding/pem"
	"errors"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/out"
)

// Normal is a key's text with \n line ends and one at its end, without
// the blank lines and spaces a copy takes along around it; "" for none.
func Normal(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n"))
	if s == "" {
		return ""
	}
	return s + "\n"
}

// endLine is the last line of a PEM private key.
var endLine = regexp.MustCompile(`^-----END [A-Z0-9 ]*PRIVATE KEY-----$`)

// One is the first private key of text (Normal), and whether text went on
// after its END line: that rest is not part of the key and is not kept. A
// second key, or a certificate (which goes with --cert), is refused,
// without repeating either.
func One(text string) (key string, rest bool, err error) {
	if !strings.HasPrefix(text, "-----BEGIN") {
		return text, false, nil // Parse says what it is
	}
	lines := strings.SplitAfter(text, "\n")
	for i, l := range lines {
		if !endLine.MatchString(strings.TrimSpace(l)) {
			continue
		}
		after := strings.Join(lines[i+1:], "")
		if strings.Contains(after, "-----BEGIN CERTIFICATE") || strings.Contains(after, "-cert-v01@openssh.com") {
			return "", false, out.Errf(out.ExitUsage, "KEY_INVALID", "give the key alone, and its certificate as a file with --cert, for example `komando credential key add NAME --cert NAME-cert.pub < NAME`",
				"nothing was stored: the text holds the key and a certificate")
		}
		if strings.Contains(after, "-----BEGIN") {
			return "", false, out.Errf(out.ExitUsage, "KEY_INVALID", "give one key at a time, for example `komando credential key add NAME < KEY`",
				"nothing was stored: the text holds more than one key")
		}
		return strings.Join(lines[:i+1], ""), strings.TrimSpace(after) != "", nil
	}
	return text, false, nil
}

// Parsed is what komando reads from a private key's text.
type Parsed struct {
	Pub       ssh.PublicKey // nil: an old encrypted PEM key, its public part encrypted too
	Encrypted bool
}

// Parse reads a private key's text (Normal). A refusal is KEY_INVALID, says
// what the text is, and never repeats it.
func Parse(text string) (Parsed, error) {
	invalid := func(why, hint string) error {
		return out.Errf(out.ExitUsage, "KEY_INVALID", hint, "nothing was stored: %s", why)
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text)); err == nil {
		return Parsed{}, invalid("this is a public key (.pub) or a certificate, not the private key",
			"paste the private key: the text that starts with -----BEGIN")
	}
	switch {
	case strings.HasPrefix(text, "PuTTY-User-Key-File-"):
		return Parsed{}, invalid("this is a PuTTY key (.ppk)",
			"save it in OpenSSH form first: `puttygen KEY.ppk -O private-openssh -o KEY`, then `komando credential key add NAME < KEY`")
	case !strings.HasPrefix(text, "-----BEGIN"):
		return Parsed{}, invalid("this is no private key: it does not start with -----BEGIN",
			"give the private key file's whole text, for example what `cat ~/.ssh/id_ed25519` shows")
	}
	signer, err := ssh.ParsePrivateKey([]byte(text))
	var pme *ssh.PassphraseMissingError
	switch {
	case err == nil:
		return Parsed{Pub: signer.PublicKey()}, nil
	case errors.As(err, &pme):
		return Parsed{Pub: pme.PublicKey, Encrypted: true}, nil
	case securityKey(opensshPublic(text)):
		return Parsed{}, invalid("this is a security key (FIDO2): only ssh-agent signs with it",
			"add its file instead: `komando credential key add NAME ~/.ssh/id_ed25519_sk`, then load it with `ssh-add`")
	}
	return Parsed{}, invalid("komando cannot read it as an OpenSSH or PEM private key",
		"copy the whole key again, from -----BEGIN to its END line, or make a new one with `komando credential key create NAME`")
}

// securityKey: pub is a FIDO2 key (sk-ssh-ed25519, sk-ecdsa-sha2-nistp256),
// as sshx.IsSecurityKey says.
func securityKey(pub ssh.PublicKey) bool { return pub != nil && strings.HasPrefix(pub.Type(), "sk-") }

// opensshPublic is the public key in the head of an OpenSSH private key,
// which is never encrypted; nil when text is none.
func opensshPublic(text string) ssh.PublicKey {
	blk, _ := pem.Decode([]byte(text))
	if blk == nil || blk.Type != "OPENSSH PRIVATE KEY" {
		return nil
	}
	rest, ok := strings.CutPrefix(string(blk.Bytes), "openssh-key-v1\x00")
	if !ok {
		return nil
	}
	var head struct {
		CipherName, KdfName, KdfOpts string
		NumKeys                      uint32
		PubKey                       []byte
		Rest                         []byte `ssh:"rest"`
	}
	if ssh.Unmarshal([]byte(rest), &head) != nil {
		return nil
	}
	pub, _ := ssh.ParsePublicKey(head.PubKey)
	return pub
}
