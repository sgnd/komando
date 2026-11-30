package cli

import (
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sealfile"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// A wrong passphrase, a changed or cut file, a newer version and a file
// for the phone are each refused, with nothing imported.
func TestImportSealedRefused(t *testing.T) {
	sealLab(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "move.kmdseal")
	sealPerson(t, sealPass, sealPass)
	mustRun(t, "export", "--sealed", "--to", file)
	raw, _ := os.ReadFile(file)
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	body := slices.Clone(raw)
	body[len(body)-40] ^= 1
	header := []byte(strings.Replace(string(raw), `"compression":"deflate"`, `"compression":"deflatE"`, 1))
	when := []byte(strings.Replace(string(raw), `"created_at":"2`, `"created_at":"3`, 1))
	newer := []byte(strings.Replace(string(raw), `{"v":1,`, `{"v":2,`, 1))
	k, _ := hpke.MLKEM768X25519().GenerateKey()
	phone, err := sealfile.SealRecipient([]byte(`{}`), k.PublicKey().Bytes(), sealfile.Made{})
	if err != nil {
		t.Fatal(err)
	}
	oldPhone := []byte(strings.Replace(string(phone), `{"v":2,`, `{"v":1,`, 1)) // the X25519 phone file of komando 0.14.0
	invHome(t)
	for _, c := range []struct {
		code, file, pass string
	}{
		{"WRONG_PASSPHRASE", file, "not the passphrase at all"},
		{"WRONG_PASSPHRASE", write("body", body), sealPass},
		{"WRONG_PASSPHRASE", write("when", when), sealPass},
		{"SEALED_FILE_UNSUPPORTED", write("header", header), sealPass},
		{"SEALED_FILE_INVALID", write("cut", raw[:30]), sealPass},
		{"SEALED_FILE_UNSUPPORTED", write("newer", newer), sealPass},
		{"SEALED_FILE_UNSUPPORTED", write("phone", phone), sealPass},
		{"SEALED_FILE_UNSUPPORTED", write("old-phone", oldPhone), sealPass},
	} {
		sealPerson(t, c.pass)
		e := wantCode(t, c.code, "import", "komando", c.file)
		if strings.Contains(e.Message, sealPass) {
			t.Errorf("%s: the passphrase in the message", c.file)
		}
	}
	if st, _ := store.Load(); len(st.Hosts) != 0 {
		t.Errorf("imported: %v", st.Hosts)
	}
	if _, err := vault.Get("web1-pass"); err != vault.ErrNotFound {
		t.Errorf("a secret came in: %v", err)
	}
}

// Only a person at a terminal opens a sealed file. An AI agent and a script
// get NEEDS_PERSON, which no flag lifts, and no passphrase is asked; a dry
// run says it would stop there. A file whose header cannot be read is
// refused as damaged before that, for anyone.
func TestImportSealedNeedsPerson(t *testing.T) {
	sealLab(t)
	sealed := sealedExport(t, `{"format":"komando-export/1","hosts":[{"name":"in-file","address":"10.0.0.9"}]}`)
	raw, _ := os.ReadFile(sealed)
	cut := writeTemp(t, "cut.kmdseal", string(raw[:30]))
	for _, agent := range []bool{false, true} {
		if agent {
			setCallerEnv(t, "KOMANDO_AGENT", "1")
		}
		sealPerson(t) // a terminal, but nothing may be typed
		tcl.terminal = agent
		if e := wantCode(t, "NEEDS_PERSON", "import", "komando", sealed); e.Exit != out.ExitPolicy || strings.Contains(e.Hint, "add the flag") {
			t.Errorf("agent %v: %+v", agent, e)
		}
		wantCode(t, "SEALED_FILE_INVALID", "import", "komando", cut)
		setGate(tcl, true, gateDryRun)
		d := mustRun(t, "import", "komando", sealed, "--dry-run")
		if wb, _ := d["_meta"].(map[string]any)["would_be_blocked"].(map[string]any); wb["code"] != "NEEDS_PERSON" || !strings.Contains(asJSON(d["not_imported"]), "sealed") {
			t.Errorf("agent %v import dry run: %v", agent, d)
		}
		if st := storedState(t); st.Hosts["in-file"] != nil {
			t.Fatalf("agent %v: imported %+v", agent, st.Hosts["in-file"])
		}
	}
}

// A passphrase komando could not read stops the import with that error.
func TestImportSealedPassphraseUnread(t *testing.T) {
	invHome(t)
	file := sealedExport(t, `{"format":"komando-export/1"}`)
	sealPerson(t)
	readPassword = func(*call, string) (string, error) { return "", errors.New("no passphrase was typed") }
	_, e := invRun(t, "import", "komando", file)
	if e == nil || !strings.Contains(e.Message, "no passphrase was typed") {
		t.Fatalf("%+v", e)
	}
}

// sealedKeyText is a new private key in OpenSSH form.
func sealedKeyText(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(blk))
}

// What a sealed file brings is checked as anything typed here: a secret
// with a name or value komando does not take is left out, a key with a
// bad name too, a key's passphrase reference to a secret here that the
// file does not carry is dropped, and the secrets the file names but does
// not hold are listed. The rest comes in: its secrets, its keys and the
// servers that use them.
func TestImportSealedContents(t *testing.T) {
	invHome(t)
	setSecret(t, "here-s", "mine")
	key := sealedKeyText(t)
	content, _ := json.Marshal(map[string]any{
		"format":         "komando-export/1",
		"hosts":          []map[string]any{{"name": "web1", "address": "10.0.0.5", "key": "deploy"}},
		"secrets_needed": []string{"good-s", "missing-s"},
		"secrets": map[string]string{"good-s": "v1", "bad name": "x", approvalSecret: "seed", "empty-s": "",
			"masked-s": "[hidden]", "here-s": "mine"},
		"keys":                map[string]string{"deploy": key, "bad name": key},
		"key_passphrase_refs": map[string]string{"deploy": "credential:other-s"},
	})
	setSecret(t, "other-s", "not in the file")
	file := sealedExport(t, string(content))
	sealPerson(t, sealPass)
	personAnswers(t, "") // nothing differs, so nothing is asked
	d := mustRun(t, "import", "komando", file)
	if asJSON(d["secrets"]) != `["good-s"]` || asJSON(d["keys"]) != `["deploy"]` || asJSON(d["hosts"]) != `["web1"]` {
		t.Fatalf("%v", d)
	}
	notes := asJSON(d["not_imported"])
	for _, w := range []string{
		"secret bad name: left out", "secret " + approvalSecret + ": left out", "secret empty-s: left out", "secret masked-s: left out",
		"key bad name: left out", `key deploy: dropped passphrase_ref \"credential:other-s\"`,
		"secrets the file does not hold (set them with `komando credential password add NAME`): missing-s\"",
	} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %q: %s", w, notes)
		}
	}
	for _, w := range []string{`""`, "differ", "kept the values here", "here-s"} {
		if strings.Contains(notes, w) {
			t.Errorf("notes have %q: %s", w, notes)
		}
	}
	if v, err := vault.Get("good-s"); err != nil || v != "v1" {
		t.Errorf("good-s %q %v", v, err)
	}
	st := storedState(t)
	if k := st.Keys["deploy"]; k == nil || k.PassphraseRef != "" {
		t.Errorf("key %+v", k)
	}
	if h := st.Hosts["web1"]; h == nil || h.Key != "deploy" {
		t.Errorf("web1 %+v", h)
	}
	if _, ok := st.Keys["bad name"]; ok {
		t.Error("a key with a bad name came in")
	}
	// a file that holds every secret it names lists none as missing
	sealPerson(t, sealPass)
	d = mustRun(t, "import", "komando", sealedExport(t, `{"format":"komando-export/1","secrets_needed":["next-s"],"secrets":{"next-s":"v2"}}`))
	if asJSON(d["secrets"]) != `["next-s"]` || strings.Contains(asJSON(d), "does not hold") {
		t.Errorf("%v", d)
	}
}

// An export file that is not sealed stores no secret and adds no key, and
// the passwords a plain import stores keep the order of the file.
func TestImportSecretsInFileOrder(t *testing.T) {
	invHome(t)
	d := mustRun(t, "import", "env", writeTemp(t, ".env", "ZETA_URL=postgres://a:pw1@db1.example.com/z\nALPHA_URL=postgres://a:pw2@db2.example.com/a\n"))
	if asJSON(d["secrets"]) != `["zeta-pass","alpha-pass"]` || d["keys"] != nil {
		t.Errorf("%v", d)
	}
}

// A sealed file is untrusted text even though a person opens it: a secret
// whose name ends in a newline, holds a control character, a slash, a dot
// path or an over-long run is left out, and so is a key named that way.
func TestImportSealedLeavesOutUnsafeNames(t *testing.T) {
	invHome(t)
	bad := []string{"good\n", "a\x00b", "a/b", "..", "-lead", strings.Repeat("x", 64)}
	secrets := map[string]string{"fine-s": "v1"}
	keys := map[string]string{"fine-k": sealedKeyText(t)}
	for _, n := range bad {
		secrets[n] = "v"
		keys[n] = sealedKeyText(t)
	}
	content, _ := json.Marshal(map[string]any{"format": "komando-export/1", "secrets": secrets, "keys": keys})
	file := sealedExport(t, string(content))
	sealPerson(t, sealPass)
	personAnswers(t, "")
	d := mustRun(t, "import", "komando", file)
	if asJSON(d["secrets"]) != `["fine-s"]` || asJSON(d["keys"]) != `["fine-k"]` {
		t.Fatalf("%v", d)
	}
	st := storedState(t)
	if len(st.Keys) != 1 {
		t.Errorf("keys stored: %v", st.Keys)
	}
	for _, n := range bad {
		if _, err := vault.Get(n); !errors.Is(err, vault.ErrNotFound) {
			t.Errorf("secret %q: %v", n, err)
		}
	}
}
