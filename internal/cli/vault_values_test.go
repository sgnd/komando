package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sealdb"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// The hide list of a command's output reads the vault once, whatever the
// number of credentials: v0.24.0 read it once for the names and once more
// for each value, so a command's output cost N+1 reads of N values (U329).
func TestHideListReadsTheVaultOnce(t *testing.T) {
	invHome(t)
	const n = 30
	for i := range n {
		if err := vault.Set(store.Save(), fmt.Sprintf("cred-%02d", i), fmt.Sprintf("made-up-value-%02d", i)); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()
	before := vault.Loads()
	vals := vaultValues()
	if reads := vault.Loads() - before; reads != 1 {
		t.Errorf("the hide list read the vault %d times for %d values; want one read", reads, len(vals))
	}
	if len(vals) != n {
		t.Errorf("the hide list holds %d values, want %d", len(vals), n)
	}
	// one command's output: a list that reads no credential itself reads
	// the vault once, for its hide list
	store.Close()
	before = vault.Loads()
	if _, e := invRun(t, "host", "ssh", "list"); e != nil {
		t.Fatal(e)
	}
	if reads := vault.Loads() - before; reads > 1 {
		t.Errorf("host ssh list read the vault %d times with %d values stored; want at most one read", reads, n)
	}
}

// vaultValuesOneByOne is the hide list as v0.24.0 made it: the vault's
// names, then each value by a read of its own. It is the oracle that
// TestHideListIsTheSameSet holds the one-read list to.
func vaultValuesOneByOne() map[string]string {
	list, err := vault.List()
	if err != nil {
		return nil
	}
	m := make(map[string]string, len(list))
	for _, i := range list {
		if v, err := vault.Get(i.Name); err == nil {
			m[i.Name] = v
		}
	}
	return m
}

// fillEveryKind stores a credential of every kind, with made-up values:
// passwords (with quotes, typographic quotes, characters URL encoding
// changes, and a line break inside), a token, a key komando made, key
// files added with and without a passphrase (its passphrase a password
// credential), a WireGuard
// configuration's private key and the approval seed; a server, a database
// and a VPN use some of them (a database address holds no password: komando
// refuses one, URL_HAS_PASSWORD).
func fillEveryKind(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		if _, e := invRun(t, args...); e != nil {
			t.Fatalf("%v: %s %s", args, e.Code, e.Message)
		}
	}
	envValue := func(v string) {
		t.Helper()
		t.Setenv("MADE_UP_VALUE", v)
	}
	envValue("it's a ‘made’ up=pass&word+/x y")
	run("credential", "password", "add", "pw-quotes", "--from-env", "MADE_UP_VALUE")
	envValue("made-up first line\nmade-up second line")
	run("credential", "password", "add", "pw-lines", "--from-env", "MADE_UP_VALUE")
	envValue("made-up-key-passphrase-1")
	run("credential", "password", "add", "id-pass", "--from-env", "MADE_UP_VALUE")
	envValue("mt_madeUpToken0123456789abcdef")
	run("credential", "token", "add", "tok-1", "--from-env", "MADE_UP_VALUE")
	run("credential", "key", "create", "key-made")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, pass := range map[string]string{"key-file": "", "key-locked": "made-up-key-passphrase-1"} {
		var block *pem.Block
		if pass == "" {
			block, err = ssh.MarshalPrivateKey(priv, "made-up")
		} else {
			block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "made-up", []byte(pass))
		}
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"credential", "key", "add", name, p}
		if pass != "" {
			args = append(args, "--passphrase-credential", "id-pass")
		}
		run(args...)
	}
	run("host", "ssh", "add", "srv-1", "deploy@10.0.0.11", "--credential", "pw-quotes")
	run("database", "postgres", "add", "db-1", "postgres://app@10.0.0.5:5432/shop", "--credential", "pw-lines")
	wgKey := func() string {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		return base64.StdEncoding.EncodeToString(b)
	}
	wg := filepath.Join(dir, "office.conf")
	conf := "[Interface]\nPrivateKey = " + wgKey() + "\nAddress = 10.9.0.2/32\n\n[Peer]\nPublicKey = " + wgKey() + "\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 10.9.0.0/24\n"
	if err := os.WriteFile(wg, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	run("vpn", "wireguard", "add", "office", "--config", wg)
	run("vpn", "globalprotect", "add", "gp-1", "--portal", "vpn.example.com", "--user", "alice", "--credential", "tok-1")
	if err := vault.Set(store.Save(), approvalSecret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"); err != nil {
		t.Fatal(err)
	}
}

// The one-read hide list holds the same values under the same names as
// the one-by-one list of v0.24.0, on a vault with every kind of
// credential, and hides every form of them the same way.
func TestHideListIsTheSameSet(t *testing.T) {
	invHome(t)
	fillEveryKind(t)
	store.Close()
	old := vaultValuesOneByOne()
	store.Close()
	now := vaultValues()
	// the keys komando holds are not vault values (their texts live in the
	// key records), so the list holds the passphrase that opens one, not
	// the key: as before
	want := slices.Sorted(slices.Values([]string{approvalSecret, "id-pass", "office-key", "pw-lines", "pw-quotes", "tok-1"}))
	if got := slices.Sorted(maps.Keys(old)); !slices.Equal(got, want) {
		t.Fatalf("the vault holds %v, want %v", got, want)
	}
	for name, v := range old {
		if w, ok := now[name]; !ok {
			t.Errorf("%s: in the one-by-one list, not in the one-read list", name)
		} else if w != v {
			t.Errorf("%s: the one-read list holds another value", name)
		}
	}
	for name := range now {
		if _, ok := old[name]; !ok {
			t.Errorf("%s: in the one-read list, not in the one-by-one list", name)
		}
	}
	// every value as it is and as it often travels (hide.go's forms)
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(old)) {
		v := old[name]
		for _, f := range []string{v, base64.StdEncoding.EncodeToString([]byte(v)), url.QueryEscape(v),
			strings.ReplaceAll(v, "'", `'"'"'`), strings.ReplaceAll(v, "'", `'\''`)} {
			b.WriteString("[" + f + "]\n")
		}
	}
	text := b.String()
	js, _ := json.Marshal(map[string]string{"text": text})
	var po, pn out.Printer
	po.SetSecrets(func() map[string]string { return old })
	pn.SetSecrets(func() map[string]string { return now })
	if po.RedactExact(text) != pn.RedactExact(text) {
		t.Error("the one-read list hides the text differently from the one-by-one list")
	}
	if string(po.RedactJSON(js)) != string(pn.RedactJSON(js)) {
		t.Error("the one-read list hides the JSON differently from the one-by-one list")
	}
	for name, v := range old {
		if len(v) >= 6 && strings.Contains(pn.RedactExact(text), v) {
			t.Errorf("%s: its value is left in the text", name)
		}
	}
}

// A vault that cannot be read hides nothing, today as before: vaultValues
// gives no values (its doc comment), and the command's output is printed
// unredacted by the vault (an AI agent's output is still masked, Mask).
func TestHideListOfAVaultThatCannotBeRead(t *testing.T) {
	invHome(t)
	if err := vault.Set(store.Save(), "cred-x", "made-up-value-x"); err != nil {
		t.Fatal(err)
	}
	store.Close()
	t.Setenv("KOMANDO_VAULT_PASS", "another-made-up-passphrase")
	if m := vaultValuesOneByOne(); len(m) != 0 {
		t.Fatalf("the one-by-one list read a vault under the wrong passphrase: %d values", len(m))
	}
	store.Close()
	if m := vaultValues(); len(m) != 0 {
		t.Errorf("the hide list holds %d values of a vault it cannot read; want none, as before", len(m))
	}
}

// A value that does not open (its sealed bytes changed on disk) is left
// out of the hide list, and every other value is still in it and still
// hidden: as before, when vault.Get's error left that one out.
func TestHideListLeavesOutAValueThatDoesNotOpen(t *testing.T) {
	invHome(t)
	for _, n := range []string{"cred-a", "cred-b", "cred-c"} {
		if err := vault.Set(store.Save(), n, "made-up-value-"+n); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()
	d, err := store.DB(false)
	if err != nil {
		t.Fatal(err)
	}
	err = d.Update(context.Background(), func(tx *sealdb.Tx) error {
		rows, err := tx.List(store.KindCredential)
		if err != nil {
			return err
		}
		for _, r := range rows {
			var c store.Credential
			if err := json.Unmarshal(r.Data, &c); err != nil {
				return err
			}
			if c.Name != "cred-b" || c.Value == nil || len(c.Value.Data) == 0 {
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
		return errors.New("no sealed value for cred-b")
	})
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	old := vaultValuesOneByOne()
	store.Close()
	now := vaultValues()
	want := []string{"cred-a", "cred-c"}
	if got := slices.Sorted(maps.Keys(now)); !slices.Equal(got, want) {
		t.Fatalf("the hide list holds %v, want %v", got, want)
	}
	if !maps.Equal(old, now) {
		t.Errorf("the one-read list differs from the one-by-one list: %v against %v", slices.Sorted(maps.Keys(now)), slices.Sorted(maps.Keys(old)))
	}
	var p out.Printer
	p.SetSecrets(func() map[string]string { return now })
	if got := p.RedactExact("a: made-up-value-cred-a, c: made-up-value-cred-c"); strings.Contains(got, "made-up-value") {
		t.Errorf("a value that opens is left in the output: %q", got)
	}
}
