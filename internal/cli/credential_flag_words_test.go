package cli

import (
	"regexp"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// The saved-secret flags of the tree are --credential and its three
// siblings. The commands behind them still run on bodies with *-ref flags,
// and a refusal that builds its text from the body's flag name sends the
// person to a flag that does not exist. TestNoRefFlagInProgramText sees
// only the literal spelling; this one runs the refusals and reads what the
// person gets.
func TestRefusalsNameTheTableFlags(t *testing.T) {
	secretHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.1")
	mustRun(t, "database", "postgres", "add", "shop", "postgres://app@10.0.0.5/app")
	oldWord := regexp.MustCompile(`(password|sudo|psk|passphrase)-ref`)
	for _, c := range []struct {
		args []string
		want string // what the refusal says instead
	}{
		{[]string{"host", "ssh", "edit", "web1", "--credential", "db-pass", "--unset", "credential"}, "--credential and --unset credential"},
		{[]string{"host", "ssh", "edit", "web1", "--sudo-credential", "db-pass", "--unset", "sudo-credential"}, "--sudo-credential and --unset sudo-credential"},
		{[]string{"host", "ssh", "edit", "web1", "--ask-password", "--credential", "db-pass"}, "use --ask-password or --credential, not both"},
		{[]string{"database", "postgres", "edit", "shop", "--credential", "db-pass", "--unset", "credential"}, "--credential and --unset credential"},
		{[]string{"database", "postgres", "edit", "shop", "--ask-password", "--credential", "db-pass"}, "use --ask-password or --credential, not both"},
	} {
		_, e := invRun(t, c.args...)
		if e == nil {
			t.Errorf("%v: no refusal", c.args)
			continue
		}
		text := e.Message + " | " + e.Hint
		if oldWord.MatchString(text) {
			t.Errorf("%v: the refusal names a flag that is not in the tree: %q", c.args, text)
		}
		if !strings.Contains(e.Message, c.want) {
			t.Errorf("%v: message %q, want it to say %q", c.args, e.Message, c.want)
		}
	}
}

// A body flag of the old spelling reads as its table flag, for every
// credential option the table has.
func TestTableFlagWord(t *testing.T) {
	for body, table := range map[string]string{
		"password-ref": "credential", "sudo-ref": "sudo-credential",
		"psk-ref": "psk-credential", "passphrase-ref": "passphrase-credential",
		"via": "via", "notes": "notes",
	} {
		if got := tableFlagWord(body); got != table {
			t.Errorf("tableFlagWord(%q) = %q, want %q", body, got, table)
		}
	}
}

// The hints of --ask-password and --ask-psk that send a person to the flag
// that takes the saved secret name that flag as the table spells it, with
// the name alone (the flag refuses credential:NAME).
func TestAskSecretHintFlags(t *testing.T) {
	for _, c := range []struct {
		a    askSecret
		want string
	}{
		{askPasswordSecret, "--credential web1-pass"},
		{askPSKSecret, "--psk-credential web1-psk"},
	} {
		if got := c.a.pass("web1-" + c.a.suffix); got != c.want {
			t.Errorf("%s: pass = %q, want %q", c.a.flag, got, c.want)
		}
	}
}

// The hints of NEEDS_PERSON and SECRET_EXISTS (the refusals of
// --ask-password and --ask-psk that tell a person what to run instead) are
// read as the person gets them: each names the table's flag, the saved name
// alone, and no flag of a body.
func TestAskSecretRefusalHintsNameTheTableFlags(t *testing.T) {
	invHome(t)
	oldWord := regexp.MustCompile(`(password|sudo|psk|passphrase)-ref|credential:`)
	check := func(label string, e *out.Error, want ...string) {
		t.Helper()
		if oldWord.MatchString(e.Hint) {
			t.Errorf("%s: the hint names a flag or a form that is not in the tree: %q", label, e.Hint)
		}
		for _, w := range want {
			if !strings.Contains(e.Hint, w) {
				t.Errorf("%s: hint %q, want it to say %q", label, e.Hint, w)
			}
		}
	}

	// a script, no terminal
	check("password, no terminal", wantCode(t, "NEEDS_PERSON", "host", "ssh", "add", "vps1", "root@10.0.0.20", "--ask-password"),
		"then pass --credential vps1-pass")
	check("psk, no terminal", wantCode(t, "NEEDS_PERSON", "vpn", "l2tp", "add", "office", "--server", "vpn.example.com", "--user", "budi", "--ask-psk"),
		"then pass --psk-credential office-psk")

	saved, savedInteractive := readPassword, tcl.terminal
	t.Cleanup(func() { readPassword, tcl.terminal = saved, savedInteractive })
	tcl.terminal = true

	// the name is already used by another server
	saveSecrets(t, "vps8-pass")
	mustRun(t, "host", "ssh", "add", "other", "root@10.0.0.80", "--credential", "vps8-pass")
	check("password, name used", wantCode(t, "SECRET_EXISTS", "host", "ssh", "add", "vps8", "root@10.0.0.81", "--ask-password"),
		"use it with --credential vps8-pass,", "then --credential NAME")

	// the name was taken while the person typed
	readPassword = func(*call, string) (string, error) {
		setSecret(t, "vps9-pass", "made-meanwhile")
		return "Typed-Pass-9", nil
	}
	check("password, taken while typing", wantCode(t, "SECRET_EXISTS", "host", "ssh", "add", "vps9", "root@10.0.0.90", "--ask-password"),
		"use it with --credential vps9-pass,", "then --credential NAME")
}
