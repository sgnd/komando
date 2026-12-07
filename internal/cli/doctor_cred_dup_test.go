package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/sealdb"
	"github.com/sgnd/komando/internal/store"
)

// dupHome is a store as komando before v0.26.1 left it after a key was
// made over a password's name: the password, a server that uses it, and a
// key record with the same name, written past State as that release did.
func dupHome(t *testing.T) (older, newer string) {
	t.Helper()
	invHome(t)
	t.Setenv("ZZ_PW", "made-up-pass-1")
	for _, args := range [][]string{
		{"credential", "password", "add", "made-up-name", "--from-env", "ZZ_PW"},
		{"host", "ssh", "add", "web", "deploy@10.0.0.11", "--credential", "made-up-name"},
	} {
		if _, e := invRun(t, args...); e != nil {
			t.Fatal(args, e)
		}
	}
	d, err := store.DB(true)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(&store.Credential{Name: "made-up-name", Kind: store.CredKey, UpdatedAt: time.Now().UTC(),
		Key: &store.CredentialKey{Path: "/made/up/key", Type: "ssh-ed25519", PublicKey: "ssh-ed25519 AAAAmadeup komando-made-up-name"}})
	if err := d.Update(context.Background(), func(tx *sealdb.Tx) error {
		r, err := tx.Put(store.KindCredential, "", b)
		newer = r.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	store.Close()
	dups, err := store.CredentialDuplicates()
	if err != nil || len(dups) != 1 || len(dups[0].Rows) != 2 {
		t.Fatalf("the made pair: %+v, %v", dups, err)
	}
	return dups[0].Rows[0].ID, newer
}

// asTerminalPerson makes the test's commands a person's at a terminal who
// answers yes.
func asTerminalPerson(t *testing.T) {
	t.Helper()
	noAgent(t)
	saved, savedIn := tcl.terminal, tcl.stdin
	t.Cleanup(func() { tcl.terminal, tcl.stdin = saved, savedIn })
	tcl.terminal, tcl.stdin = true, strings.NewReader("y\ny\ny\n")
}

func copiesIn(home string) []string {
	m, _ := filepath.Glob(filepath.Join(home, store.StoreFile+".before-*"))
	return m
}

// A store with two credentials of one name opens again after a person
// renames the newer one: the list shows the pair and its references, a dry
// run writes nothing, a taken or bad name and the older record are
// refused, the run makes a verified copy first, keeps every reference on
// the older record, and audits it.
func TestDoctorCredentialDuplicatesRepairs(t *testing.T) {
	older, newer := dupHome(t)
	_, e := invRun(t, "host", "ssh", "list")
	if e == nil || e.Code != "STATE_CORRUPT" || strings.Contains(e.Message+e.Hint, "made-up-name") || !strings.Contains(e.Hint, "doctor --credential-duplicates") {
		t.Fatalf("before the repair: %v", e)
	}
	asTerminalPerson(t)
	d, e := invRun(t, "doctor", "--credential-duplicates")
	if e != nil {
		t.Fatal(e)
	}
	if s := fmt.Sprint(d); !strings.Contains(s, "made-up-name") || !strings.Contains(s, newer) || !strings.Contains(s, "refs:1") {
		t.Errorf("the list: %v", d)
	}
	for _, c := range []struct{ rename, code string }{
		{older + "=made-up-name-old", "USAGE"},
		{newer + "=bad name!", "USAGE"},
		{newer + "=made-up-name", "CREDENTIAL_EXISTS"},
		{newer, "USAGE"},
	} {
		if _, e := invRun(t, "doctor", "--credential-duplicates", "--rename", c.rename); e == nil || e.Code != c.code {
			t.Errorf("--rename %s: %v, want %s", c.rename, e, c.code)
		}
	}
	d, e = invRun(t, "doctor", "--credential-duplicates", "--rename", newer+"=made-up-name-key", "--dry-run")
	if e != nil || !strings.Contains(fmt.Sprint(d), "made-up-name-key") || strings.Contains(fmt.Sprint(d), "written:true") {
		t.Fatalf("dry run: %v, %v", d, e)
	}
	if len(copiesIn(store.Home())) != 0 {
		t.Error("the dry run made a copy")
	}
	if _, e := invRun(t, "host", "ssh", "list"); e == nil {
		t.Error("the dry run changed the store")
	}
	d, e = invRun(t, "doctor", "--credential-duplicates", "--rename", newer+"=made-up-name-key")
	if e != nil || !strings.Contains(fmt.Sprint(d), "written:true") {
		t.Fatalf("the repair: %v, %v", d, e)
	}
	cs := copiesIn(store.Home())
	if len(cs) != 1 {
		t.Fatalf("copies %v", cs)
	}
	if fi, err := os.Stat(cs[0]); err != nil || fi.Size() == 0 {
		t.Errorf("the copy: %v", err)
	}
	if _, e := invRun(t, "host", "ssh", "list"); e != nil {
		t.Fatalf("after the repair: %v", e)
	}
	if d, e := invRun(t, "host", "ssh", "show", "web"); e != nil || !strings.Contains(fmt.Sprint(d), "made-up-name") || strings.Contains(fmt.Sprint(d), "made-up-name-key") {
		t.Errorf("the server's credential: %v, %v", d, e)
	}
	if d, e := invRun(t, "credential", "key", "list"); e != nil || !strings.Contains(fmt.Sprint(d), "made-up-name-key") {
		t.Errorf("the key: %v, %v", d, e)
	}
	if rec := fmt.Sprint(lastAudit(t)); !strings.Contains(rec, "doctor.credential-rename") || !strings.Contains(rec, newer) || !strings.Contains(rec, "made-up-name-key") {
		t.Errorf("the audit entry: %s", rec)
	}
	if dups, err := store.CredentialDuplicates(); err != nil || len(dups) != 0 {
		t.Errorf("after: %+v, %v", dups, err)
	}
}

// The repair is for a person at a terminal only: an AI agent, CI, a
// command with no terminal and root are refused, and nothing is written.
func TestDoctorCredentialDuplicatesIsForAPerson(t *testing.T) {
	_, newer := dupHome(t)
	rename := []string{"doctor", "--credential-duplicates", "--rename", newer + "=made-up-name-key"}
	cases := []struct {
		name string
		set  func(t *testing.T)
	}{
		{"agent", func(t *testing.T) { asTerminalPerson(t); asAgent(t, true, true) }},
		{"CI", func(t *testing.T) { asTerminalPerson(t); t.Setenv("CI", "true") }},
		{"no terminal", func(t *testing.T) { noAgent(t) }},
		{"root", func(t *testing.T) {
			asTerminalPerson(t)
			saved := asRoot
			asRoot = func() bool { return true }
			t.Cleanup(func() { asRoot = saved })
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.set(t)
			if _, e := invRun(t, rename...); e == nil || e.Code != "NEEDS_PERSON" {
				t.Errorf("%s: %v", c.name, e)
			}
		})
	}
	if len(copiesIn(store.Home())) != 0 {
		t.Error("a refused run made a copy")
	}
	if dups, err := store.CredentialDuplicates(); err != nil || len(dups) != 1 {
		t.Errorf("a refused run changed the store: %+v, %v", dups, err)
	}
}
