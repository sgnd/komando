package cli

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

const ptyNewPass = "a fresh and much longer passphrase"

// Neither a script nor an AI agent can change the vault's key: a
// passphrase it chose, or a key back in store.key, would let it open the
// vault on its own. No flag allows it.
func TestSecretPassphraseNeedsPerson(t *testing.T) {
	invHome(t)
	setSecret(t, "db-pass", "s3cret")
	raw, _ := os.ReadFile(store.Path(store.StoreFile))
	for _, agent := range []bool{false, true} {
		if agent {
			setCallerEnv(t, "KOMANDO_AGENT", "1")
		}
		for _, args := range [][]string{{"config", "vault", "passphrase"}, {"config", "vault", "passphrase", "--off", "--yes"}} {
			e := wantCode(t, "NEEDS_PERSON", args...)
			if e.Exit != out.ExitPolicy || strings.Contains(e.Hint, "add the flag") {
				t.Errorf("agent %v %v: %+v", agent, args, e)
			}
		}
		// a dry run is never blocked: it previews and names what the real run needs
		d := mustRun(t, "config", "vault", "passphrase", "--dry-run")
		if d["dry_run"] != true || d["to"] != "passphrase" || d["secrets"] != float64(1) {
			t.Errorf("agent %v dry run: %v", agent, d)
		}
		if wb, _ := d["_meta"].(map[string]any)["would_be_blocked"].(map[string]any); wb["code"] != "NEEDS_PERSON" {
			t.Errorf("agent %v dry run would_be_blocked: %v", agent, d["_meta"])
		}
	}
	if now, _ := os.ReadFile(store.Path(store.StoreFile)); !bytes.Equal(raw, now) {
		t.Error("the store changed")
	}
}

func TestNewPassphraseProblem(t *testing.T) {
	for p, want := range map[string]string{
		"":                               "empty",
		"fourteen chars":                 "has 14 characters",
		" fifteen or more characters":    "space",
		"fifteen or more characters\t":   "space",
		"fifteen or more\x1b[200~ chars": "control characters",
		"correct horse battery staple":   "",
		"ünïcödé ünïcödé":                "", // 15 characters, more bytes
	} {
		got := newPassphraseProblem(p)
		if want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("%q: %q, want %q", p, got, want)
		}
		if p != "" && strings.Contains(got, p) {
			t.Errorf("%q: the problem shows the passphrase", p)
		}
	}
}

// ptyVault is a vault with one secret under the passphrase invHome sets,
// with KOMANDO_VAULT_PASS set to pass for the komando the test starts.
func ptyVault(t *testing.T, pass string) []byte {
	t.Helper()
	invHome(t)
	setSecret(t, "db-pass", "s3cret value")
	t.Setenv("KOMANDO_VAULT_PASS", pass)         // komando took it out of its environment
	vault.ReadPassStdin(strings.NewReader(pass)) // and startPTY hands the child this one
	t.Cleanup(func() { vault.ReadPassStdin(strings.NewReader("test-passphrase-long-enough")) })
	raw, err := os.ReadFile(store.Path(store.StoreFile))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// opensWith: the store, as komando reads it from disk, opens with pass
// (its key file, when it has no passphrase). The child komando changed the
// key, so this process's open store and key are not asked.
func opensWith(t *testing.T, pass string) error {
	t.Helper()
	return vault.Opens(pass)
}

func TestPTYSecretPassphrase(t *testing.T) {
	ptyVault(t, "test-passphrase-long-enough")
	p := startPTY(t, "config", "vault", "passphrase")
	p.answer("New vault passphrase (hidden): ", ptyNewPass+"\r")
	p.answer("Type it again (hidden): ", ptyNewPass+"\r")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d; the screen:\n%s", code, p.shown())
	}
	p.waitFor("Re-encrypted 1 secret, and")
	screen := p.shown()
	if strings.Contains(screen, ptyNewPass) || !strings.Contains(screen, "put the new passphrase in KOMANDO_VAULT_PASS") {
		t.Errorf("the screen:\n%s", screen)
	}
	if strings.Contains(screen, "Current vault passphrase") {
		t.Errorf("asked for the current passphrase although KOMANDO_VAULT_PASS opens the vault:\n%s", screen)
	}
	if err := opensWith(t, ptyNewPass); err != nil {
		t.Fatal(err)
	}
	if err := opensWith(t, "test-passphrase-long-enough"); err == nil {
		t.Error("the old passphrase still opens the vault")
	}
	// the audit log, read by a komando that opens the store with the new key
	t.Setenv("KOMANDO_VAULT_PASS", ptyNewPass)
	vault.ReadPassStdin(strings.NewReader(ptyNewPass))
	a := startPTY(t, "audit", "list", "-n", "0", "--command", "config.vault.", "-o", "json")
	if code := a.exit(); code != 0 {
		t.Fatalf("audit: exit %d\n%s", code, a.shown())
	}
	if b := a.shown(); !strings.Contains(b, `config.vault.passphrase`) || strings.Contains(b, ptyNewPass) {
		t.Errorf("audit: %s", b)
	}
}

// KOMANDO_VAULT_PASS holds the new passphrase already: komando asks for the
// one the vault has now.
func TestPTYSecretPassphraseAsksCurrent(t *testing.T) {
	ptyVault(t, ptyNewPass)
	p := startPTY(t, "config", "vault", "passphrase")
	p.answer("Current vault passphrase (hidden): ", "test-passphrase-long-enough\r")
	p.answer("New vault passphrase (hidden): ", ptyNewPass+"\r")
	p.answer("Type it again (hidden): ", ptyNewPass+"\r")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d; the screen:\n%s", code, p.shown())
	}
	if err := opensWith(t, ptyNewPass); err != nil {
		t.Fatal(err)
	}
}

// A wrong current passphrase, a short one or two that differ: nothing
// changes.
func TestPTYSecretPassphraseChangesNothing(t *testing.T) {
	for _, c := range []struct {
		name, code string
		typed      []string // question, answer
	}{
		{"wrong current", "WRONG_PASSPHRASE", []string{"Current vault passphrase (hidden): ", "not the passphrase\r"}},
		{"too short", "WEAK_PASSPHRASE", []string{"New vault passphrase (hidden): ", "short\r"}},
		{"mismatch", "PASSPHRASE_MISMATCH", []string{"New vault passphrase (hidden): ", ptyNewPass + "\r", "Type it again (hidden): ", ptyNewPass + "!\r"}},
	} {
		env := "test-passphrase-long-enough"
		if c.code == "WRONG_PASSPHRASE" {
			env = "something else entirely"
		}
		raw := ptyVault(t, env)
		p := startPTY(t, "config", "vault", "passphrase")
		for i := 0; i < len(c.typed); i += 2 {
			p.answer(c.typed[i], c.typed[i+1])
		}
		if code := p.exit(); code != out.ExitUsage {
			t.Errorf("%s: exit %d; the screen:\n%s", c.name, code, p.shown())
		}
		p.waitFor("nothing was changed")
		if !strings.Contains(p.shown(), c.code) {
			t.Errorf("%s: want %s; the screen:\n%s", c.name, c.code, p.shown())
		}
		if now, _ := os.ReadFile(store.Path(store.StoreFile)); !bytes.Equal(raw, now) {
			t.Errorf("%s: the store changed", c.name)
		}
	}
}

// --off takes the passphrase away: a new random key in store.key, after a
// person's yes.
func TestPTYSecretPassphraseOff(t *testing.T) {
	ptyVault(t, "test-passphrase-long-enough")
	p := startPTY(t, "config", "vault", "passphrase", "--off")
	p.answer("[y/N] ", "y\r")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d; the screen:\n%s", code, p.shown())
	}
	p.waitFor("remove KOMANDO_VAULT_PASS")
	if fi, err := os.Stat(store.Path("store.key")); err != nil || fi.Size() != 32 {
		t.Fatalf("store.key: %v %v", fi, err)
	}
	if err := opensWith(t, "anything at all, it is not used now"); err != nil {
		t.Fatal(err)
	}
	if s, err := vault.Check(); err != nil || s.Mode != "keyfile" {
		t.Errorf("%+v %v", s, err)
	}
}

// doctor fails when KOMANDO_VAULT_PASS does not open the vault (changed
// without `secret passphrase`).
func TestDoctorVaultKey(t *testing.T) {
	ptyVault(t, "test-passphrase-long-enough")
	checks := func() map[string]securityCheck {
		vault.Passphrase()
		st, err := loadState()
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]securityCheck{}
		for _, c := range securityChecks(tcl, st) {
			m[c.Name] = c
		}
		return m
	}
	if c, ok := checks()["security:vault_key"]; ok {
		t.Errorf("the right passphrase: %+v", c)
	}
	t.Setenv("KOMANDO_VAULT_PASS", "a changed passphrase, not re-encrypted")
	c := checks()["security:vault_key"]
	if c.OK || c.Warning || !strings.Contains(c.Detail, "komando config vault passphrase") {
		t.Errorf("a changed passphrase: %+v", c)
	}
}

// An AI agent reads the plain text of these previews whole: no word of
// komando's own sentences is taken for a value and shown as [hidden].
func TestSecretPreviewTextNotMaskedForAgent(t *testing.T) {
	invHome(t)
	setSecret(t, "db-pass", "s3cret-value")
	t.Setenv("KOMANDO_KEYCHAIN", "off")
	asAgent(t, true, true)
	for _, args := range [][]string{{"config", "vault", "passphrase", "--dry-run"}, {"config", "vault", "keychain", "--dry-run"}} {
		_, text := runMain(t, append(args, "-o", "text")...)
		if strings.Contains(text, "[hidden") {
			t.Errorf("%v: %s", args, text)
		}
	}
}

// The hint for a locked vault never tells anyone to export the passphrase
// in a shell: it names the terminal no AI agent uses, and an AI agent asks
// the user. It offers no other mode as a cure, since a key in the keychain
// or a key file can be read by the same programs (docs/features/settings.md,
// Limits). The catalog gives the same words (internal/sshx tests its own).
func TestVaultLockedHintKeepsThePassphraseFromAnAgent(t *testing.T) {
	hint := toErr(vault.ErrLocked).Hint
	for _, e := range errorCodes {
		if e.Code == "VAULT_LOCKED" && e.Hint != hint {
			t.Errorf("the catalog hint %q, the error hint %q", e.Hint, hint)
		}
	}
	for _, never := range []string{"export", "the shell that runs komando", "keychain", "`komando", "never gets"} {
		if strings.Contains(hint, never) {
			t.Errorf("hint has %q: %q", never, hint)
		}
	}
	for _, want := range []string{"a terminal no AI agent uses", "KOMANDO_VAULT_PASS set only there", "not in a shell profile", "an AI agent asks the user", "never asks for the passphrase"} {
		if !strings.Contains(hint, want) {
			t.Errorf("hint lacks %q: %q", want, hint)
		}
	}
}

// A program that runs as the same user can read the vault's key
// (docs/features/settings.md, Limits), so no help text or hint promises
// that an AI agent never gets a secret: the words say what komando gives.
func TestNoTextPromisesAnAgentNeverGetsASecret(t *testing.T) {
	promise := regexp.MustCompile(`(?i)\bAI\s+agents?\s+never\s+gets?\b`)
	for _, c := range allCommands(newRoot(tcl)) {
		if m := promise.FindString(c.Short + "\n" + c.Long + "\n" + c.Annotations[helpNotes]); m != "" {
			t.Errorf("%s: its help says %q", c.CommandPath(), m)
		}
	}
	for _, e := range errorCodes {
		if m := promise.FindString(e.Hint); m != "" {
			t.Errorf("%s: its hint says %q", e.Code, m)
		}
	}
	if m := promise.FindString(needsHuman("credential.key.show", "k", false).Hint); m != "" {
		t.Errorf("REVEAL_NEEDS_TERMINAL for a key says %q", m)
	}
}
