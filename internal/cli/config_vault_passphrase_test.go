package cli

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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
	if strings.Contains(screen, ptyNewPass) || !strings.Contains(screen, "set KOMANDO_VAULT_PASS to the new passphrase") {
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
// (docs/features/settings.md, Limits), so no text promises what an AI agent
// cannot get: the words say what komando shows or gives it. The rule finds
// a sentence with a promise (promiseVerb), an agent (in the skill, "you",
// which speaks to the agent) and a secret.
var (
	promiseVerb   = regexp.MustCompile(`(?i)\b(never\s+(gets?|sees?|reads?)|cannot\s+(read|get|see)|can'?t\s+(read|get|see))\b`)
	promiseAgent  = regexp.MustCompile(`(?i)\bagents?\b`)
	promiseYou    = regexp.MustCompile(`(?i)\byou\b`)
	promiseSecret = regexp.MustCompile(`(?i)\b(vault|keys?|passphrases?|secrets?|values?|passwords?|reveal)\b`)
	promiseEnd    = regexp.MustCompile("([.!?:])\\s+([A-Z`*(\\[\"])|\\s\\|\\s|\\n\\s*\\n")
)

// keptPromises are sentences the rule finds that promise nothing about
// what an agent can get, each with the reason. An entry no longer found in
// its file fails too, so the list shrinks with the text.
var keptPromises = []struct{ file, text, why string }{
	{"docs/features/secrets.md", "a value an agent must never see belongs off the servers and tables it can read", "advice to the person: keep such a value off what the agent reads"},
	{"internal/cli/guide.md", "never read ~/.aws yourself", "an instruction to the agent"},
	{"internal/cli/skill.md", "a value it cannot read first", "the guard and a value in a shell line, not a secret"},
	{"skills/komando/SKILL.md", "a value it cannot read first", "the same, in the skill's copy"},
	{"internal/cli/cluster_hidden.go", "what output masking cannot see once an object is printed whole", "what output masking sees, not what an agent can get"},
	{"internal/cli/guard.go", "komando cannot see what an agent does outside it", "what komando cannot see"},
	{"internal/cli/login_ask.go", "cannot get a person's password sent there", "komando's own rule: no password goes to a new host key"},
	{"internal/vault/vault.go", "an AI agent cannot point one at secrets it must not have", "komando's own rule for the references it resolves"},
	{"docs/features/install.md", "the guard refuses the shapes the CHANGELOG lists, which it cannot read with certainty", "what the guard refuses in an agent's shell line: a value is a word of the line, not a secret"},
	{"docs/features/safety.md", "Used as the program, a value it cannot read before the line runs", "the guard and a value in a shell line, not a secret: a refusal"},
	{"internal/cli/guard_self.go", "a line it cannot read with certainty and asks for the plain form", "the guard's refusal of a shell line it cannot read, not a secret"},
}

// promiseText is one text the rule reads, by the file it comes from.
type promiseText struct {
	name, body string
	you        bool // "you" is the agent (the skill)
}

// promises are the sentences of x that make the promise.
func promises(x promiseText) []string {
	var found []string
	for _, s := range strings.Split(promiseEnd.ReplaceAllString(x.body, "$1\x00$2"), "\x00") {
		s = strings.Join(strings.Fields(s), " ")
		agent := promiseAgent.MatchString(s) || x.you && promiseYou.MatchString(s)
		if agent && promiseVerb.MatchString(s) && promiseSecret.MatchString(s) {
			found = append(found, s)
		}
	}
	return found
}

// promiseTexts are the docs, the agent texts, every comment and string of
// the program's Go files, its help as printed and its hints.
func promiseTexts(t *testing.T) []promiseText {
	t.Helper()
	var texts []promiseText
	add := func(rel string, you bool) {
		b, err := os.ReadFile(filepath.Join("../..", rel))
		if err != nil {
			t.Fatal(err)
		}
		texts = append(texts, promiseText{rel, string(b), you})
	}
	for _, rel := range []string{"README.md", "SECURITY.md", "AGENTS.md", "CONTRIBUTING.md", "internal/cli/guide.md"} {
		add(rel, false)
	}
	add("internal/cli/skill.md", true)
	add("skills/komando/SKILL.md", true)
	for _, dir := range []string{"docs", "internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join("../..", dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, _ := filepath.Rel("../..", p)
			rel = filepath.ToSlash(rel)
			switch {
			case strings.HasSuffix(p, ".md") && dir == "docs":
				add(rel, false)
			case strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go"):
				texts = append(texts, goTexts(t, p, rel)...)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range allCommands(newRoot(tcl)) {
		texts = append(texts, promiseText{name: "help of " + c.CommandPath(), body: c.Short + "\n\n" + c.Long + "\n\n" + c.Annotations[helpNotes]})
	}
	for _, e := range errorCodes {
		texts = append(texts, promiseText{name: "hint of " + e.Code, body: e.Hint})
	}
	return append(texts, promiseText{name: "REVEAL_NEEDS_TERMINAL for a key", body: needsHuman("credential.key.show", "k", false).Hint})
}

// goTexts are the comments and the string literals of one Go file.
func goTexts(t *testing.T, path, rel string) []promiseText {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	var texts []promiseText
	for _, cg := range f.Comments {
		texts = append(texts, promiseText{name: rel, body: cg.Text()})
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if b, ok := n.(*ast.BasicLit); ok && b.Kind == token.STRING {
			if s, err := strconv.Unquote(b.Value); err == nil {
				texts = append(texts, promiseText{name: rel, body: s})
			}
		}
		return true
	})
	return texts
}

func TestNoTextPromisesAnAgentNeverGetsASecret(t *testing.T) {
	kept := map[int]bool{}
	for _, x := range promiseTexts(t) {
		for _, s := range promises(x) {
			i := slices.IndexFunc(keptPromises, func(k struct{ file, text, why string }) bool {
				return k.file == x.name && strings.Contains(s, k.text)
			})
			if i < 0 {
				t.Errorf("%s: %q promises what an AI agent cannot get: say what komando shows or gives it (docs/features/settings.md, Limits), or keep it in keptPromises with the reason", x.name, s)
				continue
			}
			kept[i] = true
		}
	}
	for i, k := range keptPromises {
		if !kept[i] {
			t.Errorf("keptPromises: %q is no longer in %s: take it off the list", k.text, k.file)
		}
	}
}

// The rule finds a promise wrapped over lines, in a table cell or in the
// skill's "you", and not a sentence without an agent or a secret.
func TestPromiseRule(t *testing.T) {
	for body, want := range map[string]int{
		"The vault, which the agent\nnever sees. Next.":                1,
		"| x | an AI agent cannot read the key | y |":                  1,
		"komando asks the human, and you never see the password.":      0,
		"komando never shows an AI agent a value.":                     0,
		"A script never gets a question. The agent uses credential:X.": 0,
	} {
		if got := len(promises(promiseText{name: "t", body: body})); got != want {
			t.Errorf("%q: %d promises, want %d", body, got, want)
		}
	}
	if got := len(promises(promiseText{name: "skill", body: "komando asks the human, and you never see the password.", you: true})); got != 1 {
		t.Errorf("the skill's you: %d promises, want 1", got)
	}
}

// The steps after a new passphrase say what the docs and the VAULT_LOCKED
// hint say: only in a terminal no AI agent uses, never in a shell profile.
func TestPassphraseNextStepsKeepItFromAnAgent(t *testing.T) {
	for what, text := range map[string]string{
		"next steps": passphraseNextSteps("passphrase")[0],
		"help":       strings.Join(strings.Fields(vaultPassphraseLong), " "),
	} {
		for _, want := range []string{"only in a terminal no AI agent uses", "never in a shell profile"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q in %q", what, want, text)
			}
		}
	}
}
