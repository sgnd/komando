package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// `credential key add NAME` with no FILE takes the key itself: from a
// pipe, or pasted at a hidden question (the pty tests). komando keeps it in
// its sealed store, as a key it made. Every test key is made here, in
// memory; none is read from this computer.

// edKeyText is a new ed25519 private key in OpenSSH form, and its public key.
func edKeyText(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(sk, "test-key")
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ssh.NewPublicKey(sk.Public())
	return string(pem.EncodeToMemory(blk)), pub
}

// encKeyText is edKeyText with a passphrase.
func encKeyText(t *testing.T, pass string) (string, ssh.PublicKey) {
	t.Helper()
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(sk, "", []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ssh.NewPublicKey(sk.Public())
	return string(pem.EncodeToMemory(blk)), pub
}

// keyBody is a line of the key's secret part: what must never show.
func keyBody(text string) string { return strings.Split(text, "\n")[2] }

// echoes says whether msg holds a line of in, other than its armor
// lines: a refusal that repeats the text.
func echoes(msg, in string) bool {
	for _, l := range strings.Fields(in) {
		if len(l) >= 8 && !strings.HasPrefix(l, "-----") && strings.Contains(msg, l) {
			return true
		}
	}
	return false
}

// skKeyText is a security key (FIDO2) in OpenSSH form, and its public key:
// Go cannot read its key handle.
func skKeyText(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	pubKey, _, _ := ed25519.GenerateKey(rand.Reader)
	pubBlob := ssh.Marshal(struct{ Type, Key, App string }{"sk-ssh-ed25519@openssh.com", string(pubKey), "ssh:"})
	pub, err := ssh.ParsePublicKey(pubBlob)
	if err != nil {
		t.Fatal(err)
	}
	priv := ssh.Marshal(struct {
		Check1, Check2 uint32
		Keytype        string
		Rest           []byte `ssh:"rest"`
	}{3, 3, "sk-ssh-ed25519@openssh.com", []byte("handle")})
	for i := byte(1); len(priv)%8 != 0; i++ {
		priv = append(priv, i)
	}
	body := append([]byte("openssh-key-v1\x00"), ssh.Marshal(struct {
		CipherName, KdfName, KdfOpts string
		NumKeys                      uint32
		PubKey, PrivKeyBlock         []byte
	}{"none", "none", "", 1, pubBlob, priv})...)
	return string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: body})), pub
}

// addKeyText runs komando with text piped in, and the arguments after
// `credential key add`.
func addKeyText(t *testing.T, text string, args ...string) (d map[string]any, e *out.Error) {
	t.Helper()
	withStdin(t, text, func() { d, e = invRun(t, append([]string{"credential", "key", "add"}, args...)...) })
	return d, e
}

// noKey fails the test when komando keeps a key called name.
func noKey(t *testing.T, name string) {
	t.Helper()
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.Keys[name] != nil {
		t.Errorf("key %s was kept: %+v", name, st.Keys[name])
	}
}

func TestKeyAddTextPiped(t *testing.T) {
	invHome(t)
	text, pub := edKeyText(t)
	d, e := addKeyText(t, text, "deploy")
	if e != nil {
		t.Fatalf("%s: %s", e.Code, e.Message)
	}
	if d["action"] != "added" || d["type"] != "ssh-ed25519" || d["fingerprint"] != ssh.FingerprintSHA256(pub) || d["managed"] != true ||
		!strings.HasPrefix(d["path"].(string), store.SealedKeyPrefix) || d["public_key"] != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) {
		t.Errorf("key add: %v", d)
	}
	st, _ := store.Load()
	priv, err := store.ReadPrivateKey(st.Keys["deploy"])
	if err != nil || string(priv) != text {
		t.Errorf("kept %q, %v", priv, err)
	}
	b, _ := json.Marshal(d)
	if log := auditText(t); strings.Contains(string(b), keyBody(text)) || strings.Contains(log, keyBody(text)) || !strings.Contains(log, `"kept":"sealed"`) {
		t.Errorf("the key text showed, or the audit does not say where it is kept:\n%s\n%s", b, log)
	}
}

// RSA (PKCS#1), ECDSA (PKCS#8), Windows line ends and a missing last line
// break are all taken; the key is kept with \n line ends.
func TestKeyAddTextForms(t *testing.T) {
	invHome(t)
	rk, _ := rsa.GenerateKey(rand.Reader, 3072)
	rsaText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}))
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(ek)
	ecText := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	ed, _ := edKeyText(t)
	for name, c := range map[string]struct{ in, kept, typ string }{
		"rsa":    {rsaText, rsaText, ssh.KeyAlgoRSA},
		"ecdsa":  {ecText, ecText, ssh.KeyAlgoECDSA256},
		"crlf":   {strings.ReplaceAll(ed, "\n", "\r\n"), ed, ssh.KeyAlgoED25519},
		"nobrk":  {strings.TrimSuffix(ed, "\n"), ed, ssh.KeyAlgoED25519},
		"spaces": {"\n  " + ed + "\n\n", ed, ssh.KeyAlgoED25519},
	} {
		d, e := addKeyText(t, c.in, "x-"+name)
		if e != nil || d["type"] != c.typ {
			t.Errorf("%s: %v %+v", name, d, e)
			continue
		}
		st, _ := store.Load()
		if priv, _ := store.ReadPrivateKey(st.Keys["x-"+name]); string(priv) != c.kept {
			t.Errorf("%s: kept %q", name, priv)
		}
	}
}

// What is no private key is refused, nothing is kept, and the refusal
// never repeats the text.
func TestKeyAddTextRefused(t *testing.T) {
	invHome(t)
	const marker = "MARKER7f3a"
	_, pub := edKeyText(t)
	_, caKey, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caKey)
	cert := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, ValidPrincipals: []string{"u"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	sk, _ := skKeyText(t)
	for name, in := range map[string]string{
		"public key":  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + marker + "\n",
		"certificate": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))) + " " + marker + "\n",
		"putty":       "PuTTY-User-Key-File-3: ssh-ed25519\nPrivate-Lines: 1\n" + marker + "\n",
		"garbage":     marker + " is no key\n",
		"broken pem":  "-----BEGIN OPENSSH PRIVATE KEY-----\n" + marker + "\n-----END OPENSSH PRIVATE KEY-----\n",
		"fido2":       sk,
	} {
		_, e := addKeyText(t, in, "k1")
		if e == nil || e.Code != "KEY_INVALID" {
			t.Errorf("%s: want KEY_INVALID, got %+v", name, e)
			continue
		}
		if echoes(e.Message+e.Hint, in) {
			t.Errorf("%s: the refusal repeats the text: %s / %s", name, e.Message, e.Hint)
		}
		noKey(t, "k1")
	}
	for name, in := range map[string]string{"empty": "", "blank": "\n \n", "too long": strings.Repeat("A", 32<<10+1)} {
		if _, e := addKeyText(t, in, "k1"); e == nil || e.Code != "USAGE" {
			t.Errorf("%s: want USAGE, got %+v", name, e)
		}
		noKey(t, "k1")
	}
	if strings.Contains(auditText(t), marker) {
		t.Error("the audit log holds the text")
	}
}

// A key with a passphrase: --passphrase-credential opens it, and the key
// is kept as it was given, still encrypted. Piped with no credential it is
// kept with the warning key add FILE gives; an old encrypted PEM key, whose
// public part komando cannot read then, is refused.
func TestKeyAddTextPassphrase(t *testing.T) {
	invHome(t)
	text, pub := encKeyText(t, "correct horse")
	setSecret(t, "kp", "correct horse")
	setSecret(t, "wrong", "battery staple")
	if _, e := addKeyText(t, text, "k1", "--passphrase-credential", "wrong"); e == nil || e.Code != "KEY_INVALID" {
		t.Errorf("wrong passphrase: %+v", e)
	}
	noKey(t, "k1")
	d, e := addKeyText(t, text, "k1", "--passphrase-credential", "kp")
	if e != nil || d["fingerprint"] != ssh.FingerprintSHA256(pub) || d["passphrase_ref"] != "credential:kp" {
		t.Fatalf("%v %+v", d, e)
	}
	st, _ := store.Load()
	if priv, _ := store.ReadPrivateKey(st.Keys["k1"]); string(priv) != text {
		t.Error("the key was not kept as given")
	}
	d, e = addKeyText(t, text, "k2")
	w, _ := d["warnings"].([]any)
	if e != nil || d["fingerprint"] != ssh.FingerprintSHA256(pub) || len(w) == 0 || !strings.Contains(w[0].(string), "passphrase") {
		t.Errorf("no credential: %v %+v", d, e)
	}
	legacy := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("0123456789abcdef"),
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899AABBCCDDEEFF"}}))
	if _, e := addKeyText(t, legacy, "k3"); e == nil || e.Code != "KEY_INVALID" || !strings.Contains(e.Hint, "--passphrase-credential") {
		t.Errorf("old encrypted PEM: %+v", e)
	}
	noKey(t, "k3")
}

// An AI agent never gives a private key's text: with a pipe or without,
// it gets NEEDS_PERSON, and komando does not read its input.
func TestKeyAddTextAgent(t *testing.T) {
	invHome(t)
	setCallerEnv(t, "KOMANDO_AGENT", "1")
	text, _ := edKeyText(t)
	withStdin(t, text, func() {
		_, e := invRun(t, "credential", "key", "add", "k1")
		if e == nil || e.Code != "NEEDS_PERSON" || !strings.Contains(e.Hint, "credential key add k1") || !strings.Contains(e.Hint, "chat") {
			t.Errorf("%+v", e)
		}
		if rest, _ := io.ReadAll(tcl.stdin); string(rest) != text {
			t.Errorf("komando read the agent's input: %d bytes left of %d", len(rest), len(text))
		}
	})
	noKey(t, "k1")
	if strings.Contains(auditText(t), keyBody(text)) {
		t.Error("the audit log holds the key")
	}
}

// No FILE, no pipe and no terminal: komando says how to give the key. A
// name that is taken stops before anything is read.
func TestKeyAddTextNoInput(t *testing.T) {
	invHome(t)
	saved, term := tcl.stdin, tcl.terminal
	tcl.stdin, tcl.terminal = eofReader{}, false
	_, e := invRun(t, "credential", "key", "add", "k1")
	tcl.stdin, tcl.terminal = saved, term
	if e == nil || e.Code != "USAGE" || !strings.Contains(e.Hint, "< ") {
		t.Errorf("%+v", e)
	}
	text, _ := edKeyText(t)
	addKeyText(t, text, "k1")
	withStdin(t, text, func() {
		if _, e := invRun(t, "credential", "key", "add", "k1"); e == nil || e.Code != "KEY_EXISTS" {
			t.Errorf("%+v", e)
		}
		if rest, _ := io.ReadAll(tcl.stdin); string(rest) != text {
			t.Error("komando read the key before it said the name is taken")
		}
	})
}

// A dry run reads and checks the key, says what it would add, and keeps
// nothing. The same key under a second name gets the same-key warning.
func TestKeyAddTextDryRunAndSameKey(t *testing.T) {
	invHome(t)
	text, pub := edKeyText(t)
	d, e := addKeyText(t, text, "k1", "--dry-run")
	if e != nil || d["action"] != "would_add" || d["fingerprint"] != ssh.FingerprintSHA256(pub) {
		t.Errorf("%v %+v", d, e)
	}
	noKey(t, "k1")
	addKeyText(t, text, "k1")
	d, _ = addKeyText(t, text, "k2")
	if w, _ := d["warnings"].([]any); len(w) != 1 || !strings.Contains(w[0].(string), "same key as k1") {
		t.Errorf("%v", d)
	}
}

// A key given as FILE, its text on the command line, is refused before
// anything else: the refusal and the audit log never repeat it.
func TestKeyAddTextAsArgument(t *testing.T) {
	invHome(t)
	text, _ := edKeyText(t)
	for name, args := range map[string][]string{
		"one word":    {"k1", text},
		"split words": append([]string{"k1"}, strings.Fields(text)...),
		"after FILE":  {"k1", "/no/such/file", "-----BEGIN", "OPENSSH", "PRIVATE", "KEY-----"},
		"no BEGIN":    {"k1", "/no/such/file", "the RSA PRIVATE KEY part"},
		"config set":  {"config", "set", "parallel", text},
		"db query":    {"database", "sqlite", "query", "lite", text},
	} {
		cmd := append([]string{"credential", "key", "add"}, args...)
		if args[0] == "config" || args[0] == "database" { // commands with flag errors of their own
			cmd = args
		}
		_, e := invRun(t, cmd...)
		if e == nil || e.Code != "SECRET_IN_ARGS" {
			t.Errorf("%s: want SECRET_IN_ARGS, got %+v", name, e)
			continue
		}
		if echoes(e.Message+e.Hint, text) || strings.Contains(e.Message+e.Hint, "BEGIN") {
			t.Errorf("%s: the refusal repeats the key: %s / %s", name, e.Message, e.Hint)
		}
	}
	noKey(t, "k1")
	if strings.Contains(auditText(t), keyBody(text)) {
		t.Error("the audit log holds the key")
	}
}

// A pasted key logs in: the server takes only that key. No file under the
// home holds the key's text; the sealed store keeps it encrypted.
func TestKeyAddTextLogsIn(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("SSH_AUTH_SOCK", "")
	setHome(t, filepath.Join(tmp, ".komando"))
	invEnv(t)
	text, pub := edKeyText(t)
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostKey)
	var used atomic.Bool
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(k.Marshal(), pub.Marshal()) {
			return nil, errors.New("not this key")
		}
		used.Store(true)
		return nil, nil
	}}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &fakeServer{port: ln.Addr().(*net.TCPAddr).Port}
	s.answer = func(cmd string) (string, int) {
		if out, status, ok := sessionAnswer(cmd, "up\n", true, 0); ok {
			return out, status
		}
		return "up\n", 0
	}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(nc, cfg)
		}
	}()
	if _, e := addKeyText(t, text, "k1"); e != nil {
		t.Fatalf("%s: %s", e.Code, e.Message)
	}
	mustRun(t, "host", "ssh", "add", "web", "deploy@127.0.0.1", "--port", strconv.Itoa(s.port), "--key", "k1")
	mustRun(t, "--host-key-policy", "accept-new", "host", "ssh", "exec", "web", "--", "uptime")
	if !used.Load() {
		t.Error("the server never saw the pasted key")
	}
	_ = filepath.WalkDir(tmp, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(keyBody(text))) {
				t.Errorf("%s holds the key's text", p)
			}
		}
		return nil
	})
}

// Piped text holds one key: a second key is refused, and text after the
// key's END line is not kept with it.
func TestKeyAddTextOneKey(t *testing.T) {
	invHome(t)
	a, _ := edKeyText(t)
	b, _ := edKeyText(t)
	_, e := addKeyText(t, a+b, "k1")
	if e == nil || e.Code != "KEY_INVALID" || echoes(e.Message+e.Hint, a+b) {
		t.Errorf("two keys: %+v", e)
	}
	noKey(t, "k1")
	// a key and its certificate: the certificate goes with --cert
	_, pub := edKeyText(t)
	_, caKey, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caKey)
	cert := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, ValidPrincipals: []string{"u"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	pemCert := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	for name, in := range map[string]string{"OpenSSH certificate": a + string(ssh.MarshalAuthorizedKey(cert)), "PEM certificate": a + pemCert} {
		_, e := addKeyText(t, in, "k1")
		if e == nil || e.Code != "KEY_INVALID" || !strings.Contains(e.Hint, "--cert") || !strings.Contains(e.Message, "certificate") {
			t.Errorf("%s: %+v", name, e)
		}
		noKey(t, "k1")
	}
	if _, e := addKeyText(t, a+"\nrm -rf ~\nmore notes\n", "k1"); e != nil {
		t.Fatalf("%s: %s", e.Code, e.Message)
	}
	st, _ := store.Load()
	if priv, _ := store.ReadPrivateKey(st.Keys["k1"]); string(priv) != a {
		t.Errorf("kept %q", priv)
	}
}

// The key and its passphrase are saved in one step: when the save fails
// after the passphrase is written, neither is kept; when NAME-passphrase is
// taken inside the save, the credential that has it is left as it is.
func TestKeyAddTextSaveOneStep(t *testing.T) {
	invHome(t)
	text, pub := encKeyText(t, "correct horse")
	k := func() *store.Key {
		return &store.Key{Name: "k1", Path: store.SealedKeyPrefix, Type: pub.Type(), Fingerprint: ssh.FingerprintSHA256(pub),
			PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), Managed: true}
	}
	in := keyIn{text: text, asked: true, pass: "correct horse", passName: "k1-passphrase"}
	saved := keepKeyWrite
	keepKeyWrite = func(string, []byte, []byte) (string, error) { return "", errors.New("disk full") }
	err := keepKeyText(tcl, k(), in, &keyResult{})
	keepKeyWrite = saved
	if err == nil {
		t.Fatal("the failed save says nothing")
	}
	noKey(t, "k1")
	if _, err := vault.Get("k1-passphrase"); err == nil {
		t.Error("the passphrase stayed after the failed save")
	}
	setSecret(t, "k1-passphrase", "someone else's")
	if err := keepKeyText(tcl, k(), in, &keyResult{}); toErr(err).Code != "SECRET_EXISTS" {
		t.Errorf("taken inside the save: %v", err)
	}
	noKey(t, "k1")
	if v, _ := vault.Get("k1-passphrase"); v != "someone else's" {
		t.Errorf("the other credential was changed: %q", v)
	}
}

// An AI agent's dry run says what the real run needs and reads nothing.
func TestKeyAddTextAgentDryRun(t *testing.T) {
	invHome(t)
	setCallerEnv(t, "KOMANDO_AGENT", "1")
	text, _ := edKeyText(t)
	withStdin(t, text, func() {
		d, e := invRun(t, "credential", "key", "add", "k1", "--dry-run")
		meta, _ := d["_meta"].(map[string]any)
		wb, _ := meta["would_be_blocked"].(map[string]any)
		if e != nil || d["action"] != "would_add" || wb["code"] != "NEEDS_PERSON" {
			t.Errorf("%v %+v", d, e)
		}
		if rest, _ := io.ReadAll(tcl.stdin); string(rest) != text {
			t.Error("the dry run read the agent's input")
		}
	})
	noKey(t, "k1")
}

// A key pasted into a form's key file field is refused there, without
// repeating it, and points at the paste row.
func TestFormKeyFileFieldRefusesKeyText(t *testing.T) {
	invHome(t)
	st, _ := loadState()
	text, _ := edKeyText(t)
	for name, sp := range map[string]formSpec{"server": serverSSHForm(tcl), "key add": keyAddSpec("file")} {
		for _, q := range sp.qs {
			if q.key != "identity" && q.key != "file" {
				continue
			}
			for _, v := range []string{text, strings.Fields(text)[0]} {
				p := q.check(st, formAnswers{}, v)
				if !strings.Contains(p, "A key I paste") || echoes(p, text) || strings.Contains(p, "BEGIN") {
					t.Errorf("%s: %q", name, p)
				}
			}
		}
	}
}

// Every command refuses a private key typed on its command line without
// repeating it: the key, quoted or split into words, lands among the flags,
// so the flag error answers. Commands that take no flags of their own
// (the words after -- of credential run) are left out: nothing parses them.
func TestFlagErrorsRefuseKeyText(t *testing.T) {
	invHome(t)
	text, _ := edKeyText(t)
	var leaves []*cobra.Command
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, s := range c.Commands() {
			if s.Runnable() && !s.HasSubCommands() && !s.DisableFlagParsing && !s.Hidden {
				leaves = append(leaves, s)
			}
			walk(s)
		}
	}
	walk(newRoot(tcl))
	if len(leaves) < 100 {
		t.Fatalf("only %d commands", len(leaves))
	}
	for _, c := range leaves {
		path := strings.Fields(c.CommandPath())[1:]
		for _, keyArgs := range [][]string{{text}, strings.Fields(text)} {
			_, e := invRun(t, append(slices.Clone(path), keyArgs...)...)
			if e == nil {
				t.Errorf("%s: ran with a key on its command line", c.CommandPath())
				continue
			}
			if echoes(e.Message+e.Hint, text) || strings.Contains(e.Message+e.Hint, "-----BEGIN") {
				t.Errorf("%s: %s repeats the key: %s", c.CommandPath(), e.Code, e.Message)
			}
		}
	}
}

// A key's text given where a file's path goes is refused without repeating
// it (SECRET_IN_ARGS), by every path option that reads a file here.
func TestPathOptionsRefuseKeyText(t *testing.T) {
	invHome(t)
	text, _ := edKeyText(t)
	mustRun(t, "credential", "key", "create", "k1")
	mustRun(t, "host", "ssh", "add", "web", "u@127.0.0.1", "--port", "1")
	for name, args := range map[string][]string{
		"--cert":       {"credential", "key", "edit", "k1", "--cert", text},
		"--identity":   {"host", "ssh", "add", "web2", "u@127.0.0.1", "--identity", text},
		"--stdin-file": {"host", "ssh", "exec", "web", "--stdin-file", text, "--", "cat"},
		"import csv":   {"import", "csv", text, "--dry-run"},
		"CA --key":     {"credential", "certificate", "add", "corp", "--key", text, "--hosts", "*.corp.example", "--dry-run"},
	} {
		_, e := invRun(t, args...)
		if e == nil || e.Code != "SECRET_IN_ARGS" || echoes(e.Message+e.Hint, text) || strings.Contains(e.Message+e.Hint, "-----BEGIN") {
			t.Errorf("%s: %+v", name, e)
		}
	}
	if echoes(auditText(t), text) {
		t.Error("the audit log holds the key")
	}
}

// A line that holds a key's text, as komando stores it, sends it to a
// syslog server or shows it to an AI agent (main's Stored and MaskWords),
// holds none of it: also when the shell split the key into words.
func TestStoredLinesHideKeyText(t *testing.T) {
	text, _ := edKeyText(t)
	line := "komando host ssh exec web -- echo " + text
	if got := tcl.out.Stored(line); echoes(got, text) {
		t.Errorf("Stored: %q", got)
	}
	words := append([]string{"host", "ssh", "exec", "web", "--", "echo"}, strings.Fields(text)...)
	if got := strings.Join(out.StoreRun(words, out.RunArgv).Words(), " "); echoes(got, text) {
		t.Errorf("MaskWords: %q", got)
	}
}

// The menu's file fields refuse a key's text without repeating it.
func TestFormFileFieldsRefuseKeyText(t *testing.T) {
	text, _ := edKeyText(t)
	for _, v := range []string{text, strings.Fields(text)[0]} {
		if p := formFileProblem(v); p == "" || echoes(p, text) || strings.Contains(p, "-----BEGIN") {
			t.Errorf("%q", p)
		}
	}
}
