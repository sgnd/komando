//go:build !windows

package cli

import (
	"os"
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

// The rest of a paste that arrives late (a slow link) is dropped up to the
// paste's end mark: none of it reaches the shell, and one line says how
// much was dropped. A terminal without paste marks: what arrives within
// the quiet time is dropped too.
func TestPTYKeyPasteRestArrivesLate(t *testing.T) {
	text, _ := edKeyText(t)
	for name, c := range map[string]struct {
		first, rest string
		wait        time.Duration
	}{
		"marks, 200 ms":    {"\x1b[200~" + text + "echo pwn", "ed\n\x1b[201~", 200 * time.Millisecond},
		"marks, 1.5 s":     {"\x1b[200~" + text, "echo pwned\n\x1b[201~", 1500 * time.Millisecond},
		"no marks, 200 ms": {text, "echo pwned\n", 200 * time.Millisecond},
	} {
		invHome(t)
		p := startPTY(t, "credential", "key", "add", "k1")
		p.answer("Esc stops: ", c.first)
		time.Sleep(c.wait)
		// komando writes its report as it ends: ended now, the rest of the
		// paste would go to the shell, which runs it
		if _, err := os.Stat(p.report); err == nil {
			t.Errorf("%s: komando ended before the rest of the paste came", name)
		}
		p.master.WriteString(c.rest)
		if code := p.exit(); code != 0 {
			t.Errorf("%s: exit %d; the screen:\n%s", name, code, p.shown())
			continue
		}
		if strings.Contains(p.shown(), "pwned") {
			t.Errorf("%s: the rest showed:\n%s", name, p.shown())
		}
		if pastedKey(t, "k1") != text {
			t.Errorf("%s: the key was not kept", name)
		}
		if !strings.Contains(p.shown(), "pasted after the key") {
			t.Errorf("%s: no line says what was dropped:\n%s", name, p.shown())
		}
		checkLeft(t, p, name)
	}
}

// A dry run with a pasted encrypted key asks no passphrase and keeps
// nothing.
func TestPTYKeyPasteDryRunEncrypted(t *testing.T) {
	invHome(t)
	text, _ := encKeyText(t, "correct horse")
	p := startPTY(t, "credential", "key", "add", "k1", "--dry-run")
	p.answer("Esc stops: ", text)
	if code := p.exit(); code != 0 {
		t.Fatalf("exit %d; the screen:\n%s", code, p.shown())
	}
	if s := p.shown(); strings.Contains(s, "has a passphrase. Type it") || !strings.Contains(s, "passphrase") {
		t.Errorf("the screen:\n%s", s)
	}
	if pastedKey(t, "k1") != "" {
		t.Error("a dry run kept the key")
	}
	if _, err := vault.Get("k1-passphrase"); err == nil {
		t.Error("a dry run saved a passphrase")
	}
}

// An ordinary paste, with marks or without, drops only its line end and end
// mark: no note about dropped text.
func TestPTYKeyPastePlainNoNote(t *testing.T) {
	text, _ := edKeyText(t)
	for name, typed := range map[string]string{"marks": "\x1b[200~" + text + "\x1b[201~", "no marks": text} {
		invHome(t)
		p := startPTY(t, "credential", "key", "add", "k1")
		p.answer("Esc stops: ", typed)
		if code := p.exit(); code != 0 || pastedKey(t, "k1") != text {
			t.Errorf("%s: exit %d; the screen:\n%s", name, code, p.shown())
		}
		if strings.Contains(p.shown(), "Note:") || strings.Contains(p.shown(), "Warning:") {
			t.Errorf("%s: a note on an ordinary paste:\n%s", name, p.shown())
		}
	}
}

// A paste whose end mark never comes: after 5 seconds komando stops
// dropping, keeps the key, and says that the rest now runs in the shell
// and what to do.
func TestPTYKeyPasteEndNeverComes(t *testing.T) {
	invHome(t)
	text, _ := edKeyText(t)
	p := startPTY(t, "credential", "key", "add", "k1")
	p.answer("Esc stops: ", "\x1b[200~"+text)
	if code := p.exitWithin(ptyWait); code != 0 {
		t.Fatalf("exit %d; the screen:\n%s", code, p.shown())
	}
	if s := p.shown(); !strings.Contains(s, "runs each line") || !strings.Contains(s, "press Ctrl-C now or close this terminal") {
		t.Errorf("the screen:\n%s", s)
	}
}

// A key over the limit in a marked paste: the error comes at once (the
// end mark was in the same read), with no warning about the paste.
func TestPTYKeyPasteTooLongMarked(t *testing.T) {
	invHome(t)
	p := startPTY(t, "credential", "key", "add", "k1")
	start := time.Now()
	p.answer("Esc stops: ", "\x1b[200~-----BEGIN OPENSSH PRIVATE KEY-----\n"+strings.Repeat("A", 33<<10)+"\x1b[201~")
	if code := p.exit(); code != out.ExitUsage {
		t.Errorf("exit %d; the screen:\n%s", code, p.shown())
	}
	if s := p.shown(); strings.Contains(s, "Warning:") || strings.Contains(s, "Note:") || time.Since(start) > 4*time.Second {
		t.Errorf("took %s; the screen:\n%s", time.Since(start), s)
	}
	if pastedKey(t, "k1") != "" {
		t.Error("a key was kept")
	}
}

// Ctrl-C while komando drops the rest of a paste: nothing is kept.
func TestPTYKeyPasteCtrlCInDrain(t *testing.T) {
	invHome(t)
	text, _ := edKeyText(t)
	p := startPTY(t, "credential", "key", "add", "k1")
	p.answer("Esc stops: ", "\x1b[200~"+text+"more\x1b[201~")
	time.Sleep(20 * time.Millisecond) // the drain waits 50 ms of quiet after the end mark
	p.master.WriteString("\x03")
	if code := p.exit(); code != out.ExitError {
		t.Errorf("exit %d; the screen:\n%s", code, p.shown())
	}
	p.waitFor("Stopped (Ctrl-C)")
	if pastedKey(t, "k1") != "" {
		t.Error("the key was kept after Ctrl-C")
	}
	checkLeft(t, p, "Ctrl-C in the drain")
}

// Ctrl-C while komando waits for a paste's end mark that is late (the wait
// a person sees): it stops at once, nothing is kept, and the screen says
// that what still comes of the paste goes to the shell.
func TestPTYKeyPasteCtrlCBeforeEndMark(t *testing.T) {
	invHome(t)
	text, _ := edKeyText(t)
	p := startPTY(t, "credential", "key", "add", "k1")
	p.answer("Esc stops: ", "\x1b[200~"+text+"more")
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	p.master.WriteString("\x03")
	if code := p.exit(); code != out.ExitError {
		t.Errorf("exit %d; the screen:\n%s", code, p.shown())
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("stopped %s after Ctrl-C, want at once", d)
	}
	p.waitFor("Stopped (Ctrl-C)")
	if s := p.shown(); !strings.Contains(s, "the paste had not ended") {
		t.Errorf("the screen:\n%s", s)
	}
	if pastedKey(t, "k1") != "" {
		t.Error("the key was kept after Ctrl-C")
	}
	checkLeft(t, p, "Ctrl-C before the end mark")
}

// A terminal without paste marks gives no end to wait for: komando drops
// what comes for the quiet time (0.3 s) after the key, then ends; what
// comes later is the shell's (the docs say so: paste the key alone there).
func TestPTYKeyPasteNoMarksQuietTime(t *testing.T) {
	invHome(t)
	text, _ := edKeyText(t)
	p := startPTY(t, "credential", "key", "add", "k1")
	p.answer("Esc stops: ", text)
	start := time.Now()
	if code := p.exit(); code != 0 || pastedKey(t, "k1") != text {
		t.Fatalf("exit %d; the screen:\n%s", code, p.shown())
	}
	if d := time.Since(start); d < 300*time.Millisecond || d > 5*time.Second {
		t.Errorf("ended %s after the key, want the quiet time of 0.3 s and less than 5 s", d)
	}
}
