package cli

import (
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	kitterm "github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

const keyAddLong = `Adds a private key you already have to komando's key list, in one of two ways:

  - FILE: komando keeps its path; the file stays where it is.
  - no FILE: the key itself, pasted at a hidden question or piped in
    (stdin). komando keeps it in its sealed store, as a key it made: no
    file is left anywhere, and --reveal on ` + "`credential key show`" + ` gives it back.

For a key with a passphrase, save the passphrase as a password credential
and pass --passphrase-credential NAME. A key pasted at the question without
one: komando asks its passphrase too, and saves it as NAME-passphrase.

An OpenSSH user certificate next to the key file (FILE-cert.pub) is used at
login, as ssh does; --cert names one kept somewhere else. An AI agent never
gives a private key's text, also not in a pipe: it asks the user to run
the command in their own terminal.`

// keyTextQuestion is the hidden question for a pasted key.
const keyTextQuestion = "Paste the private key (it starts with -----BEGIN). Nothing is shown; it ends by itself after its END line. Esc stops: "

// keyIn is the text of a private key, and how it came.
type keyIn struct {
	text     string
	asked    bool   // pasted at the hidden question (else piped in)
	pass     string // its passphrase, typed at the question
	passName string // the credential the passphrase is saved as
}

// keyAddText is `credential key add NAME` with no FILE: the key's own text,
// piped in or pasted at a hidden question, kept in komando's sealed store
// as a key it made. The text never shows in output, an error or the audit.
func keyAddText(cl *call, name, passRef, cert string) error {
	if cl.isAgent() {
		return keyTextNeedsPerson(cl, name)
	}
	st, err := loadState()
	if err != nil {
		return err
	}
	if _, ok := st.Keys[name]; ok {
		return keyExists(name) // before anyone pastes a key for nothing
	}
	in, err := keyTextInput(cl, name, passRef)
	if err != nil {
		return err
	}
	p, err := parseKeyText(in.text)
	if err != nil {
		return err
	}
	res := keyResult{Action: addVerb(cl, false)}
	if err := keyPassphrase(cl, name, &in, &p, passRef, &res.Warnings); err != nil {
		return err
	}
	k := &store.Key{Name: name, Path: store.SealedKeyPrefix, Type: p.pub.Type(), Fingerprint: ssh.FingerprintSHA256(p.pub),
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p.pub))), PassphraseRef: passRef, Managed: true, CreatedAt: time.Now().UTC()}
	if in.passName != "" {
		k.PassphraseRef = "credential:" + in.passName
	}
	res.Key = k
	if err := keyCert(k, cert, "", &res.Warnings); err != nil {
		return err
	}
	if b := rsaBits(k.PublicKey); k.Type == ssh.KeyAlgoRSA && b > 0 && b < 2048 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("this RSA key has only %d bits; servers may refuse it: make a new one with `komando credential key create`", b))
	}
	if !cl.dryRun() {
		if err := keepKeyText(cl, k, in, &res); err != nil {
			return err
		}
		extra := map[string]any{"key": name, "type": k.Type, "fingerprint": k.Fingerprint, "kept": "sealed"}
		if in.passName != "" {
			extra["passphrase_credential"] = in.passName
		}
		audit(cl, nil, "key.add", nil, "", true, extra)
	} else if st, err := loadState(); err == nil {
		res.Warnings = append(res.Warnings, sameKeyWarnings(st, k)...)
	}
	cl.out.Print("key.add", res, nil)
	return nil
}

// keyTextNeedsPerson: an AI agent never gives a private key's text, also
// not in a pipe. An agent pipes a key from its own context (then the key is
// in the transcript already) or from a file (then FILE adds it without the
// text passing through the agent). Its input is not read.
func keyTextNeedsPerson(cl *call, name string) error {
	e := out.Errf(out.ExitPolicy, "NEEDS_PERSON",
		"ask the user to run `komando credential key add "+name+"` in their own terminal and paste the key there; never ask for a private key in the chat. For a key file on this computer: `komando credential key add "+name+" FILE`",
		"no key for %s: a private key's text never passes through an AI agent", name)
	if err := cl.policyStop(e); err != nil {
		return err
	}
	k := &store.Key{Name: name, Path: store.SealedKeyPrefix, Managed: true}
	cl.out.Print("key.add", keyResult{Key: k, Action: "would_add"}, nil)
	return nil
}

// keyTextInput is the key's text: from a pipe, else pasted at the hidden
// question by a person at a terminal.
func keyTextInput(cl *call, name, passRef string) (keyIn, error) {
	b, err := readStdinIfPiped(cl, kitterm.MaxKeyText, "the key")
	if err != nil {
		return keyIn{}, err
	}
	in := keyIn{text: normalKeyText(string(b))}
	switch {
	case b != nil && in.text == "":
		return keyIn{}, out.Usage("nothing was stored: the key piped in (stdin) is empty")
	case b != nil:
		return in, nil
	case !cl.interactive():
		return keyIn{}, out.Errf(out.ExitUsage, "USAGE", "give its file: `komando credential key add "+name+" ~/.ssh/id_ed25519`, or pipe it in: `komando credential key add "+name+" < "+name+".key`",
			"no key: give FILE, or pipe the key in (stdin)")
	}
	if passRef == "" { // a passphrase asked later is saved under this name: never over another
		if _, err := vault.Get(name + "-passphrase"); err == nil {
			return keyIn{}, passphraseNameTaken(name)
		}
	}
	s, err := readKeyText(cl, keyTextQuestion)
	if err != nil {
		return keyIn{}, err
	}
	if in.text = normalKeyText(s); in.text == "" {
		return keyIn{}, out.Usage("nothing was stored: nothing was pasted")
	}
	in.asked = true
	return in, nil
}

// passphraseNameTaken: the passphrase of a pasted key is saved as
// NAME-passphrase, and that name holds a credential already.
func passphraseNameTaken(name string) error {
	return out.Errf(out.ExitConflict, "SECRET_EXISTS",
		"if it holds this key's passphrase, add `--passphrase-credential "+name+"-passphrase`; else rename it first: `komando credential password rename "+name+"-passphrase OTHER`",
		"secret %q already exists: komando would save this key's passphrase under that name", name+"-passphrase")
}

// normalKeyText is a key's text with \n line ends and one at its end,
// without the blank lines and spaces a copy takes along around it.
func normalKeyText(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n"))
	if s == "" {
		return ""
	}
	return s + "\n"
}

// keyParsed is what komando reads from a private key's text.
type keyParsed struct {
	pub       ssh.PublicKey // nil: an old encrypted PEM key, its public part encrypted too
	encrypted bool
}

// parseKeyText reads a private key's text. A refusal says what the text is
// and never repeats it.
func parseKeyText(text string) (keyParsed, error) {
	invalid := func(why, hint string) error {
		return out.Errf(out.ExitUsage, "KEY_INVALID", hint, "nothing was stored: %s", why)
	}
	switch {
	case isPublicKey([]byte(text)):
		return keyParsed{}, invalid("this is a public key (.pub) or a certificate, not the private key",
			"paste the private key: the text that starts with -----BEGIN")
	case strings.HasPrefix(text, "PuTTY-User-Key-File-"):
		return keyParsed{}, invalid("this is a PuTTY key (.ppk)",
			"save it in OpenSSH form first: `puttygen KEY.ppk -O private-openssh -o KEY`, then `komando credential key add NAME < KEY`")
	case !strings.HasPrefix(text, "-----BEGIN"):
		return keyParsed{}, invalid("this is no private key: it does not start with -----BEGIN",
			"give the private key file's whole text, for example what `cat ~/.ssh/id_ed25519` shows")
	}
	signer, err := ssh.ParsePrivateKey([]byte(text))
	var pme *ssh.PassphraseMissingError
	switch {
	case err == nil:
		return keyParsed{pub: signer.PublicKey()}, nil
	case errors.As(err, &pme):
		return keyParsed{pub: pme.PublicKey, encrypted: true}, nil
	case sshx.IsSecurityKey(opensshPublic(text)):
		return keyParsed{}, invalid("this is a security key (FIDO2): only ssh-agent signs with it",
			"add its file instead: `komando credential key add NAME ~/.ssh/id_ed25519_sk`, then load it with `ssh-add`")
	}
	return keyParsed{}, invalid("komando cannot read it as an OpenSSH or PEM private key",
		"copy the whole key again, from -----BEGIN to its END line, or make a new one with `komando credential key create NAME`")
}

// opensshPublic is the public key in the head of an OpenSSH private key,
// which is not encrypted; nil when text is none.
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

// sameKeyWarnings says which keys of s are the same key as k.
func sameKeyWarnings(s *store.State, k *store.Key) []string {
	var w []string
	for _, o := range s.Keys {
		if k.Fingerprint != "" && o.Fingerprint == k.Fingerprint && o.Name != k.Name {
			w = append(w, "this is the same key as "+o.Name+": servers can use that one (`komando host ssh edit TARGET --key "+o.Name+"`); `komando credential key remove "+k.Name+"` removes this second name")
		}
	}
	return w
}
