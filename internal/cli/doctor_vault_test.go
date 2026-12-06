package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sealdb"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// vaultReadsOf is how many times one command reads the vault, its store
// opened fresh as a new process would, with what the command answered.
func vaultReadsOf(t *testing.T, args ...string) (int64, map[string]any, *out.Error) {
	t.Helper()
	store.Close()
	before := vault.Loads()
	d, e := invRun(t, args...)
	return vault.Loads() - before, d, e
}

// ranWhole says whether a command answered: ok, or doctor's own soft
// DOCTOR_FAILED, which still carries every check. A command that stopped
// early would pass a read count without reaching the code it counts.
func ranWhole(d map[string]any, e *out.Error) bool {
	return d != nil && (e == nil || e.Code == "DOCTOR_FAILED")
}

// hasCommonSecrets says whether doctor's answer names name in its
// common-word finding.
func hasCommonSecrets(d map[string]any, name string) bool {
	sec, _ := d["security"].([]any)
	for _, c := range sec {
		m, _ := c.(map[string]any)
		if m["name"] == "security:common_secrets" {
			detail, _ := m["detail"].(string)
			return strings.Contains(detail, name)
		}
	}
	return false
}

func fillCredentials(t *testing.T, n int) {
	t.Helper()
	for i := range n {
		if err := vault.Set(store.Save(), fmt.Sprintf("cred-%03d", i), fmt.Sprintf("made-up-value-%03d", i)); err != nil {
			t.Fatal(err)
		}
	}
}

// doctor reads the vault the same number of times whatever the number of
// credentials: once for its own checks and once for the output's hide
// list, not once per credential (C1220).
func TestDoctorReadsTheVaultOnce(t *testing.T) {
	invHome(t)
	// one common value, so the count is of a run that reached the check
	if err := vault.Set(store.Save(), "weak-one", "password"); err != nil {
		t.Fatal(err)
	}
	fillCredentials(t, 5)
	few, d, e := vaultReadsOf(t, "doctor")
	if !ranWhole(d, e) || !hasCommonSecrets(d, "weak-one") {
		t.Fatalf("doctor did not reach the common-word check: %v, %v", e, d)
	}
	fillCredentials(t, 40)
	many, d, e := vaultReadsOf(t, "doctor")
	if !ranWhole(d, e) || !hasCommonSecrets(d, "weak-one") {
		t.Fatalf("doctor did not reach the common-word check with 40: %v", e)
	}
	if many != few || many > 3 {
		t.Errorf("doctor read the vault %d times with 5 credentials and %d times with 40; want the same, at most 3", few, many)
	}
}

// commonSecretsOneByOne is commonSecretsCheck as v0.25.0 made it: the
// vault's names, then each value by a read of its own. It is the oracle
// the one-read check is held to.
func commonSecretsOneByOne(add func(name string, ok, warn bool, detail string, fix ...string)) {
	l, err := vault.List()
	if err != nil {
		return
	}
	var names []string
	for _, i := range l {
		if v, err := vault.Get(i.Name); err == nil && commonWord(v) {
			names = append(names, i.Name)
		}
	}
	if len(names) > 0 {
		add("common_secrets", false, true, "secrets "+strings.Join(names, ", ")+": these values are common words: komando hides those words everywhere in its output, and they are easy to guess; use longer values or add digits or symbols (`komando credential password add NAME`)")
	}
}

// findingsOf is what a check adds, one line each.
func findingsOf(check func(add func(name string, ok, warn bool, detail string, fix ...string))) []string {
	var out []string
	check(func(name string, ok, warn bool, detail string, fix ...string) {
		out = append(out, fmt.Sprintf("%s ok=%v warn=%v %s %v", name, ok, warn, detail, fix))
	})
	return out
}

// The one-read check finds the same values, named in the same order and
// words, as the one-by-one check did: common words, short words of
// letters, a common value used twice, long or mixed values that are not
// common, and a value whose sealed bytes changed (left out by both).
func TestCommonSecretsCheckSameFindings(t *testing.T) {
	invHome(t)
	values := map[string]string{
		"a-common":      "password",
		"b-short":       "abcdef",
		"c-reused-1":    "letmein",
		"c-reused-2":    "letmein",
		"d-long-letter": "abcdefghijkl",
		"e-mixed":       "Tr0ub4dor&3x",
		"f-digits":      "12345678",
		"g-upper":       "SUNSHINE",
		"h-unicode":     "pässwörd",
		"i-broken":      "qwerty",
		"j-strong":      "made-up-value-77-x",
	}
	for n, v := range values {
		if err := vault.Set(store.Save(), n, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := breakVaultValue(t, "i-broken"); err != nil {
		t.Fatal(err)
	}
	store.Close()
	want := findingsOf(commonSecretsOneByOne)
	store.Close()
	got := findingsOf(commonSecretsCheck)
	if !slices.Equal(got, want) {
		t.Errorf("findings differ\none read:   %q\none by one: %q", got, want)
	}
	if len(want) != 1 || strings.Contains(want[0], "i-broken") || !strings.Contains(want[0], "a-common, b-short, c-reused-1, c-reused-2") {
		t.Errorf("the oracle does not test what it should: %q", want)
	}
	// none: no finding from either
	invHome(t)
	if err := vault.Set(store.Save(), "strong", "made-up-value-strong-1"); err != nil {
		t.Fatal(err)
	}
	store.Close()
	if got, want := findingsOf(commonSecretsCheck), findingsOf(commonSecretsOneByOne); len(got) != 0 || len(want) != 0 {
		t.Errorf("no common value: one read %q, one by one %q", got, want)
	}
}

// breakVaultValue changes one byte of name's sealed value, so it no longer
// opens.
func breakVaultValue(t *testing.T, name string) error {
	t.Helper()
	d, err := store.DB(false)
	if err != nil {
		return err
	}
	return d.Update(t.Context(), func(tx *sealdb.Tx) error {
		rows, err := tx.List(store.KindCredential)
		if err != nil {
			return err
		}
		for _, r := range rows {
			var c store.Credential
			if err := json.Unmarshal(r.Data, &c); err != nil {
				return err
			}
			if c.Name != name || c.Value == nil || len(c.Value.Data) == 0 {
				continue
			}
			c.Value.Data[0] ^= 0xff // the sealed value no longer opens
			b, err := json.Marshal(c)
			if err != nil {
				return err
			}
			_, err = tx.Put(store.KindCredential, r.ID, b)
			return err
		}
		return errors.New("no sealed value for " + name)
	})
}

// The reads the apps make each read the vault at most a few times, the
// same with few or many credentials: none reads it once per credential.
func TestAppReadsDoNotReadTheVaultPerCredential(t *testing.T) {
	reads := [][]string{
		{"version"}, {"list"}, {"status"}, {"status", "--changed"}, {"doctor"}, {"audit", "list", "--limit", "8"},
		{"snippet", "list"}, {"export", "kind:host"}, {"credential", "list"}, {"schema"}, {"vpn", "socks", "status"},
		{"host", "ssh", "list"}, {"group", "list"}, {"policy", "list"}, {"credential", "key", "list"},
	}
	invHome(t)
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Hosts["web"] = &store.Host{Name: "web", Address: "192.0.2.10", User: "deploy"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fillCredentials(t, 3)
	few := map[string]int64{}
	for _, r := range reads {
		n, d, e := vaultReadsOf(t, r...)
		if !ranWhole(d, e) {
			t.Errorf("komando %s did not answer, so its read count says nothing: %v", strings.Join(r, " "), e)
		}
		few[strings.Join(r, " ")] = n
	}
	fillCredentials(t, 40)
	for _, r := range reads {
		k := strings.Join(r, " ")
		many, d, e := vaultReadsOf(t, r...)
		if !ranWhole(d, e) {
			t.Errorf("komando %s did not answer with 40 credentials: %v", k, e)
		}
		if many > 3 || many != few[k] {
			t.Errorf("komando %s read the vault %d times with 3 credentials and %d with 40; want the same, at most 3", k, few[k], many)
		}
	}
}
