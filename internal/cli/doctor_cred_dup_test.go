package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sealdb"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
	"golang.org/x/crypto/ssh"
)

// dupHome is a store as komando before v0.26.1 left it after a key was
// made over a password's name: the password, a server that uses it, and a
// key record with the same name, written past State as that release did.
func dupHome(t *testing.T) (older, newer string) {
	t.Helper()
	olders, newers := dupStore(t, "made-up-name")
	return olders[0], newers[0]
}

// dupStore is dupHome with one such pair for each name; the server "web"
// uses the first.
func dupStore(t *testing.T, names ...string) (olders, newers []string) {
	t.Helper()
	invHome(t)
	t.Setenv("ZZ_PW", "made-up-pass-1")
	for _, n := range names {
		if _, e := invRun(t, "credential", "password", "add", n, "--from-env", "ZZ_PW"); e != nil {
			t.Fatal(n, e)
		}
	}
	if _, e := invRun(t, "host", "ssh", "add", "web", "deploy@10.0.0.11", "--credential", names[0]); e != nil {
		t.Fatal(e)
	}
	for _, n := range names {
		newers = append(newers, oldKeyCreate(t, n))
	}
	dups, err := store.CredentialDuplicates()
	if err != nil || len(dups) != len(names) {
		t.Fatalf("the made pairs: %+v, %v", dups, err)
	}
	for _, n := range names {
		for _, d := range dups {
			if d.Name == n {
				olders = append(olders, d.Rows[0].ID)
			}
		}
	}
	return olders, newers
}

// oldKeyCreate is `credential key create NAME` as komando v0.18.0 to
// v0.26.0 wrote it, with no look at the other credentials' names: the
// private key as its own record (store.WriteManagedKey), then the key's
// credential record as that release's key writer made it. It returns the
// credential record's ID.
func oldKeyCreate(t *testing.T, name string) string {
	t.Helper()
	text, pub := edKeyText(t)
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " komando-" + name
	kept, err := store.WriteManagedKey(name, []byte(text), []byte(pubLine+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	return rawCredRow(t, "", func(c *store.Credential) {
		*c = store.Credential{Name: name, Kind: store.CredKey, UpdatedAt: time.Now().UTC(),
			Key: &store.CredentialKey{Path: kept, Type: pub.Type(), PublicKey: pubLine, Fingerprint: ssh.FingerprintSHA256(pub), Managed: true}}
	})
}

// rawCredRow writes credential record id (a new one for "") past State,
// as edit leaves it, and returns its ID: what an older komando wrote. An
// existing record is written again, so it becomes the newer one.
func rawCredRow(t *testing.T, id string, edit func(c *store.Credential)) string {
	t.Helper()
	return rawRow(t, store.KindCredential, id, func(b []byte) []byte {
		var c store.Credential
		if len(b) > 0 {
			if err := json.Unmarshal(b, &c); err != nil {
				t.Fatal(err)
			}
		}
		edit(&c)
		out, err := json.Marshal(&c)
		if err != nil {
			t.Fatal(err)
		}
		return out
	})
}

// rawRow rewrites record id of kind typ (a new one for "") past State.
func rawRow(t *testing.T, typ, id string, edit func([]byte) []byte) string {
	t.Helper()
	d, err := store.DB(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Update(context.Background(), func(tx *sealdb.Tx) error {
		var b []byte
		if id != "" {
			r, err := tx.Get(id)
			if err != nil {
				return err
			}
			b = r.Data
		}
		r, err := tx.Put(typ, id, edit(b))
		id = r.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	store.Close()
	return id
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
	if s := fmt.Sprint(d); !strings.Contains(s, "made-up-name") || !strings.Contains(s, newer) || !strings.Contains(s, "reaches:[host web]") {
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

// A record that holds a value keeps it under its new name. The value is
// sealed with the name, so the rename seals it again in the same step: it
// opens under the new name, and the vault still takes new values (its key
// check opens the renamed one). The pair here is a password and a token
// written later with the same sealed value, as only a write past komando
// could leave: the newer of two records of one kind is the later one.
func TestDoctorRenameKeepsTheValue(t *testing.T) {
	older, _ := dupHome(t)
	d, err := store.DB(false)
	if err != nil {
		t.Fatal(err)
	}
	var pw store.Credential
	if err := d.View(context.Background(), func(tx *sealdb.Tx) error {
		r, err := tx.Get(older)
		if err == nil {
			err = json.Unmarshal(r.Data, &pw)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	store.Close()
	token := rawCredRow(t, "", func(c *store.Credential) { *c = pw; c.Kind = store.CredToken })
	dups, err := store.CredentialDuplicates()
	if err != nil || len(dups) != 1 || len(dups[0].Rows) != 3 {
		t.Fatalf("the rows: %+v, %v", dups, err)
	}
	asTerminalPerson(t)
	key := ""
	for _, r := range dups[0].Rows {
		if r.Kind == store.CredKey {
			key = r.ID
		}
	}
	if _, e := invRun(t, "doctor", "--credential-duplicates", "--rename", key+"=made-up-name-key"); e != nil {
		t.Fatal(e)
	}
	asTerminalPerson(t)
	if _, e := invRun(t, "doctor", "--credential-duplicates", "--rename", token+"=made-up-name-token"); e != nil {
		t.Fatal(e)
	}
	if v, err := vault.Get("made-up-name-token"); err != nil || v != "made-up-pass-1" {
		t.Fatalf("the value under its new name: %q, %v", v, err)
	}
	if _, e := invRun(t, "credential", "password", "add", "made-up-later", "--from-env", "ZZ_PW"); e != nil {
		t.Errorf("a new value after the rename: %v", e)
	}
}

// In a pair of a key and a password or a token, the key is the newer
// record whatever its change time: only a key could take another
// credential's name (komando v0.18.0 to v0.26.0), and a later write to
// the password (its value saved again, a key change) must not make the
// password the record to rename, which would move every reference by
// name to the key. The time decides only between records of one kind.
func TestDoctorKeyIsTheNewerOfAPair(t *testing.T) {
	older, newer := dupHome(t)
	rawCredRow(t, older, func(*store.Credential) {}) // the password is written last
	dups, err := store.CredentialDuplicates()
	if err != nil || len(dups) != 1 {
		t.Fatal(dups, err)
	}
	rows := dups[0].Rows
	if rows[0].ID != older || rows[len(rows)-1].ID != newer || !rows[len(rows)-1].Newest || rows[0].Newest {
		t.Fatalf("the order: %+v, want the password %s first and the key %s newer", rows, older, newer)
	}
	asTerminalPerson(t)
	if _, e := invRun(t, "doctor", "--credential-duplicates", "--rename", older+"=made-up-name-pass"); e == nil || e.Code != "USAGE" {
		t.Errorf("the password was renamed: %v", e)
	}
	if _, e := invRun(t, "doctor", "--credential-duplicates", "--rename", newer+"=made-up-name-key"); e != nil {
		t.Fatal(e)
	}
	if d, e := invRun(t, "host", "ssh", "show", "web"); e != nil || strings.Contains(fmt.Sprint(d), "made-up-name-key") {
		t.Errorf("the server moved to the key: %v, %v", d, e)
	}
}

// Every --rename of one call is one write step with its audit entry: the
// new names are checked against each other and against the names the store
// has before anything is written, so a refused call leaves no copy, no
// rename and no audit entry, and a good one writes one entry for all.
func TestDoctorRenamesAreOneStep(t *testing.T) {
	_, newers := dupStore(t, "made-up-name", "made-up-other")
	asTerminalPerson(t)
	entries := func() int { return strings.Count(auditText(t), `"doctor.credential-rename"`) }
	before := entries()
	for _, c := range []struct {
		renames []string
		code    string
	}{
		{[]string{newers[0] + "=made-up-same", newers[1] + "=made-up-same"}, "USAGE"},
		{[]string{newers[0] + "=made-up-x", newers[0] + "=made-up-y"}, "USAGE"},
		{[]string{newers[0] + "=made-up-x", newers[1] + "=made-up-name"}, "CREDENTIAL_EXISTS"},
	} {
		args := []string{"doctor", "--credential-duplicates"}
		for _, r := range c.renames {
			args = append(args, "--rename", r)
		}
		if _, e := invRun(t, args...); e == nil || e.Code != c.code {
			t.Errorf("%v: %v, want %s", c.renames, e, c.code)
		}
	}
	if dups, err := store.CredentialDuplicates(); err != nil || len(dups) != 2 {
		t.Fatalf("a refused call renamed: %+v, %v", dups, err)
	}
	if len(copiesIn(store.Home())) != 0 || entries() != before {
		t.Fatalf("a refused call left a copy or an audit entry")
	}
	if _, e := invRun(t, "doctor", "--credential-duplicates", "--rename", newers[0]+"=made-up-name-key", "--rename", newers[1]+"=made-up-other-key"); e != nil {
		t.Fatal(e)
	}
	if dups, err := store.CredentialDuplicates(); err != nil || len(dups) != 0 {
		t.Errorf("after: %+v, %v", dups, err)
	}
	if entries() != before+1 {
		t.Errorf("audit entries: %d, want %d", entries(), before+1)
	}
	rec := lastAudit(t)
	if r, _ := rec["renamed"].([]any); len(r) != 2 {
		t.Errorf("the entry: %v", rec)
	}
}

// A reserved name (the approval code's seed) is never a credential's.
func TestDoctorRenameRefusesAReservedName(t *testing.T) {
	_, newer := dupHome(t)
	asTerminalPerson(t)
	if _, e := invRun(t, "doctor", "--credential-duplicates", "--rename", newer+"="+store.ApprovalSeedName); e == nil || e.Code != "RESERVED_SECRET" {
		t.Errorf("the seed's name: %v", e)
	}
	if dups, err := store.CredentialDuplicates(); err != nil || len(dups) != 1 {
		t.Errorf("a refused name renamed: %+v, %v", dups, err)
	}
}

// A server reaches its credential by the record's ID first: the list says
// which record each entry really reaches, and after the rename the server
// still reaches that record, now under its new name.
func TestDoctorDuplicatesSayWhichRecordEachEntryReaches(t *testing.T) {
	_, newer := dupHome(t)
	d, err := store.DB(false)
	if err != nil {
		t.Fatal(err)
	}
	var webID string
	if err := d.View(context.Background(), func(tx *sealdb.Tx) error {
		rows, err := tx.List(store.KindHost)
		for _, r := range rows {
			if strings.Contains(string(r.Data), `"name":"web"`) {
				webID = r.ID
			}
		}
		return err
	}); err != nil || webID == "" {
		t.Fatal(webID, err)
	}
	store.Close()
	rawRow(t, store.KindHost, webID, func(b []byte) []byte { // written with the key, as v0.26.0 could
		var h map[string]any
		if err := json.Unmarshal(b, &h); err != nil {
			t.Fatal(err)
		}
		h["credential_id"] = newer
		out, _ := json.Marshal(h)
		return out
	})
	dups, err := store.CredentialDuplicates()
	if err != nil || len(dups) != 1 {
		t.Fatal(dups, err)
	}
	for _, r := range dups[0].Rows {
		want := []string(nil)
		if r.ID == newer {
			want = []string{"host web"}
		}
		if !slices.Equal(r.Reaches, want) {
			t.Errorf("record %s (%s) is reached by %v, want %v", r.ID, r.Kind, r.Reaches, want)
		}
	}
	asTerminalPerson(t)
	if _, e := invRun(t, "doctor", "--credential-duplicates", "--rename", newer+"=made-up-name-key"); e != nil {
		t.Fatal(e)
	}
	if d, e := invRun(t, "host", "ssh", "show", "web"); e != nil || !strings.Contains(fmt.Sprint(d), "made-up-name-key") {
		t.Errorf("the server after the rename: %v, %v", d, e)
	}
}

// A write of the vault alone (it does not load the inventory) on a store
// that holds two credentials of one name stops with the store's repair,
// by record IDs, and writes nothing: the pair it found was there before.
func TestVaultWriteOverAStoredDuplicateNamesTheRepair(t *testing.T) {
	dupHome(t)
	err := vault.Set(store.Save(), "made-up-later", "made-up-value")
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != "STATE_CORRUPT" || !strings.Contains(oe.Hint, "doctor --credential-duplicates") ||
		strings.Contains(oe.Message+oe.Hint, "made-up") {
		t.Fatalf("a vault write: %v", err)
	}
	if _, err := vault.Get("made-up-later"); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("the refused write left a value: %v", err)
	}
}

// credential key create over a password's name writes no private key row:
// the name is checked before the key is kept.
func TestKeyCreateOverATakenNameKeepsNoKey(t *testing.T) {
	invHome(t)
	t.Setenv("ZZ_PW", "made-up-pass-1")
	if _, e := invRun(t, "credential", "password", "add", "n1", "--from-env", "ZZ_PW"); e != nil {
		t.Fatal(e)
	}
	keyRows := func() int {
		t.Helper()
		d, err := store.DB(false)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		if err := d.View(context.Background(), func(tx *sealdb.Tx) error {
			rows, err := tx.List("keydata")
			n = len(rows)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := keyRows()
	for _, dry := range []bool{true, false} {
		args := []string{"credential", "key", "create", "n1"}
		if dry {
			args = append(args, "--dry-run")
		}
		if _, e := invRun(t, args...); e == nil || e.Code != "CREDENTIAL_EXISTS" || strings.Contains(e.Message, "n1") {
			t.Errorf("%v: %v", args, e)
		}
	}
	if n := keyRows(); n != before {
		t.Errorf("key rows %d, want %d", n, before)
	}
}

// A real run shows the plan before it asks: the question "as shown?" has
// the renames above it.
func TestDoctorRenameShowsThePlanBeforeTheQuestion(t *testing.T) {
	_, newer := dupHome(t)
	asTerminalPerson(t)
	var errBuf strings.Builder
	saved := tcl.out.Err
	tcl.out.Err = &errBuf
	t.Cleanup(func() { tcl.out.Err = saved })
	if _, e := invRun(t, "doctor", "--credential-duplicates", "--rename", newer+"=made-up-name-key"); e != nil {
		t.Fatal(e)
	}
	s := errBuf.String()
	plan, question := strings.Index(s, "would rename key record "+newer), strings.Index(s, "as shown?")
	if plan < 0 || question < 0 || plan > question {
		t.Errorf("the plan is not above the question:\n%s", s)
	}
}
