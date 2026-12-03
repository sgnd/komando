//go:build !windows

package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// A person pastes a private key at the hidden question of `credential key
// add NAME`, on a pseudo-terminal: the read ends by itself at the END line,
// nothing of the key shows, what was pasted after it never reaches the
// shell, and the terminal is left as it was. The key is made by the test.

// pastedKey is the private key the child kept as name, or "".
func pastedKey(t *testing.T, name string) string {
	t.Helper()
	st, err := store.Load()
	if err != nil || st.Keys[name] == nil {
		return ""
	}
	b, _ := store.ReadPrivateKey(st.Keys[name])
	return string(b)
}

// waitCount waits until s shows n times on the screen.
func (p *ptyRun) waitCount(s string, n int) {
	p.t.Helper()
	for end := time.Now().Add(ptyWait); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if strings.Count(p.shown(), s) >= n {
			return
		}
	}
	p.t.Fatalf("%q never showed %d times; the screen:\n%s", s, n, p.shown())
}

// checkLeft fails the test when the terminal is left without echo, or with
// input waiting for the shell to run.
func checkLeft(t *testing.T, p *ptyRun, what string) {
	t.Helper()
	if echo, left := p.leftTerminal(); !echo || left != 0 {
		t.Errorf("%s: echo on %v; %d bytes are left for the shell to run", what, echo, left)
	}
}

func TestPTYKeyPaste(t *testing.T) {
	text, _ := edKeyText(t)
	const later = "\x00later:" // what follows it arrives a moment after the rest
	for name, typed := range map[string]string{
		"plain, no last line break": strings.TrimSuffix(text, "\n"),
		"bracketed, then more":      "\x1b[200~" + text + "echo pwned\n\x1b[201~",
		"the rest a moment later":   "\x1b[200~" + text + later + "echo pwned\n\x1b[201~",
		"Windows line ends":         strings.ReplaceAll(text, "\n", "\r\n"),
	} {
		invHome(t)
		p := startPTY(t, "credential", "key", "add", "k1")
		first, rest, _ := strings.Cut(typed, later)
		p.answer("Esc stops: ", first)
		if rest != "" { // a long paste over a slow link: the read has ended already
			time.Sleep(10 * time.Millisecond)
			p.master.WriteString(rest)
		}
		if code := p.exit(); code != 0 {
			t.Errorf("%s: exit %d; the screen:\n%s", name, code, p.shown())
			continue
		}
		if strings.Contains(p.shown(), keyBody(text)) || strings.Contains(p.shown(), "pwned") {
			t.Errorf("%s: the paste showed:\n%s", name, p.shown())
		}
		if got := pastedKey(t, "k1"); got != text {
			t.Errorf("%s: kept %q", name, got)
		}
		checkLeft(t, p, name)
	}
}

// Esc, Ctrl-C and Ctrl-D on nothing stop the question; nothing is kept.
func TestPTYKeyPasteStops(t *testing.T) {
	text, _ := edKeyText(t)
	half := text[:len(text)/2]
	for name, c := range map[string]struct {
		typed, said string
	}{
		"Esc":               {half + "\x1b", "Cancelled (Esc). Nothing was stored."},
		"Ctrl-C":            {half + "\x03", "Stopped (Ctrl-C) at the question"},
		"Ctrl-D on nothing": {"\x04", "Cancelled. Nothing was stored."},
	} {
		invHome(t)
		p := startPTY(t, "credential", "key", "add", "k1")
		p.answer("Esc stops: ", c.typed)
		if code := p.exit(); code != out.ExitError {
			t.Errorf("%s: exit %d; the screen:\n%s", name, code, p.shown())
		}
		p.waitFor(c.said)
		if pastedKey(t, "k1") != "" {
			t.Errorf("%s: a key was kept", name)
		}
		checkLeft(t, p, name)
	}
}

// A pasted key with a passphrase: komando asks it, hidden, until it opens
// the key (at most three times), and keeps the key and NAME-passphrase in
// one step. Esc at that question keeps neither.
func TestPTYKeyPastePassphrase(t *testing.T) {
	text, _ := encKeyText(t, "correct horse")
	const ask = "saves it as k1-passphrase): "

	invHome(t)
	p := startPTY(t, "credential", "key", "add", "k1")
	p.answer("Esc stops: ", text)
	p.answer(ask, "battery staple\r")
	p.answer("Try again.", "correct horse\r")
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d; the screen:\n%s", code, p.shown())
	}
	if v, err := vault.Get("k1-passphrase"); err != nil || v != "correct horse" || pastedKey(t, "k1") != text {
		t.Errorf("passphrase %q %v; key kept as given %v", v, err, pastedKey(t, "k1") == text)
	}
	if st, _ := store.Load(); st.Keys["k1"].PassphraseRef != "credential:k1-passphrase" {
		t.Errorf("the key does not name its passphrase: %+v", st.Keys["k1"])
	}
	if strings.Contains(p.shown(), "correct horse") || strings.Contains(p.shown(), "battery") {
		t.Errorf("the passphrase showed:\n%s", p.shown())
	}
	checkLeft(t, p, "passphrase")

	for name, answers := range map[string][]string{
		"Esc":         {"\x1b\r"},
		"three wrong": {"a\r", "b\r", "c\r"},
		"Ctrl-C":      {"\x03"},
	} {
		invHome(t)
		p := startPTY(t, "credential", "key", "add", "k1")
		p.answer("Esc stops: ", text)
		for i, a := range answers {
			p.waitCount(ask, i+1) // the question asked again after each wrong one
			p.answer(ask, a)
		}
		if code := p.exit(); code == 0 {
			t.Errorf("%s: exit 0; the screen:\n%s", name, p.shown())
		}
		if _, err := vault.Get("k1-passphrase"); err == nil || pastedKey(t, "k1") != "" {
			t.Errorf("%s: something was kept", name)
		}
		checkLeft(t, p, name)
	}
}

// NAME-passphrase is taken: komando stops before any question and
// overwrites nothing.
func TestPTYKeyPastePassphraseNameTaken(t *testing.T) {
	invHome(t)
	setSecret(t, "k1-passphrase", "other")
	p := startPTY(t, "credential", "key", "add", "k1")
	if code := p.exit(); code != out.ExitConflict {
		t.Errorf("exit %d; the screen:\n%s", code, p.shown())
	}
	if s := p.shown(); strings.Contains(s, "Paste the private key") || !strings.Contains(s, "SECRET_EXISTS") {
		t.Errorf("the screen:\n%s", s)
	}
	if v, _ := vault.Get("k1-passphrase"); v != "other" {
		t.Error("the credential was overwritten")
	}
}

// An AI agent at a terminal is never asked for a key.
func TestPTYKeyPasteAgent(t *testing.T) {
	invHome(t)
	p := startPTYEnv(t, []string{"KOMANDO_PTY_AS=agent"}, "credential", "key", "add", "k1")
	if code := p.exit(); code != out.ExitPolicy {
		t.Errorf("exit %d; the screen:\n%s", code, p.shown())
	}
	if s := p.shown(); strings.Contains(s, "Paste the private key") || !strings.Contains(s, "NEEDS_PERSON") {
		t.Errorf("the screen:\n%s", s)
	}
	checkLeft(t, p, "agent")
}
