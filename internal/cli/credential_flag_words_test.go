package cli

import (
	"regexp"
	"strings"
	"testing"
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
