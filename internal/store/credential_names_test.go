package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sealdb"
)

// putCred writes a credential row as it is, past State: what an older
// komando left, or what a test needs before a State write.
func putCred(t *testing.T, name, kind string) string {
	t.Helper()
	d, err := DB(true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(&Credential{Name: name, Kind: kind, UpdatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	var id string
	if err := d.Update(context.Background(), func(tx *sealdb.Tx) error {
		r, err := tx.Put(KindCredential, "", b)
		id = r.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func credHome(t *testing.T) {
	t.Helper()
	sealedHome(t)
	fakeKeys(t)
	if err := Update(Save(), func(*State) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// A new key never takes a name a password or a token credential has:
// keys, passwords and tokens share one list of names. The write step
// refuses it, and the store still opens.
func TestNewKeyNeverTakesACredentialName(t *testing.T) {
	for _, kind := range []string{CredPassword, CredToken} {
		t.Run(kind, func(t *testing.T) {
			credHome(t)
			putCred(t, "made-up-name", kind)
			err := Update(Save(), func(s *State) error {
				s.Keys["made-up-name"] = &Key{Name: "made-up-name", Path: "/made/up/key", CreatedAt: time.Now().UTC()}
				return nil
			})
			var oe *out.Error
			if !errors.As(err, &oe) || oe.Code != "CREDENTIAL_EXISTS" || !strings.Contains(oe.Message, kind) || strings.Contains(oe.Message, "made-up-name") {
				t.Fatalf("a key over a %s's name: %v", kind, err)
			}
			Close()
			if _, err := Load(); err != nil {
				t.Errorf("the store does not open after the refusal: %v", err)
			}
		})
	}
}

// Whatever a write step changed, it never commits two live credential
// rows with one name: the step stops with CREDENTIAL_EXISTS and nothing of
// it is kept.
func TestWriteStepRefusesADuplicateCredentialName(t *testing.T) {
	credHome(t)
	putCred(t, "made-up-name", CredPassword)
	d, err := DB(true)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(&Credential{Name: "made-up-name", Kind: CredKey})
	err = d.Update(context.Background(), func(tx *sealdb.Tx) error {
		if _, err := tx.Put(KindCredential, "", b); err != nil {
			return err
		}
		return CheckCredentialNames(tx)
	})
	if code, _ := codeOf(err); code != "CREDENTIAL_EXISTS" {
		t.Fatalf("a second row with the name: %v", err)
	}
	Close()
	if _, err := Load(); err != nil {
		t.Errorf("the refused step left the store broken: %v", err)
	}
}

// A store an older komando left with two credentials of one name says so
// by record IDs and kinds, never the name, and its hint names the repair.
func TestDuplicateCredentialNameSaysHowToRepair(t *testing.T) {
	credHome(t)
	older := putCred(t, "made-up-client-name", CredPassword)
	newer := putCred(t, "made-up-client-name", CredKey)
	Close()
	_, err := Load()
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != "STATE_CORRUPT" {
		t.Fatalf("load: %v", err)
	}
	if strings.Contains(oe.Message, "made-up-client-name") || strings.Contains(oe.Hint, "made-up-client-name") {
		t.Errorf("the message names the credential: %s / %s", oe.Message, oe.Hint)
	}
	for _, want := range []string{older, newer, CredPassword, CredKey} {
		if !strings.Contains(oe.Message, want) {
			t.Errorf("the message does not say %q: %s", want, oe.Message)
		}
	}
	if !strings.Contains(oe.Hint, "komando doctor --credential-duplicates") || strings.Contains(oe.Hint, "backup") {
		t.Errorf("the hint: %s", oe.Hint)
	}
}

// The repair lists every name two records share, renames only the newer
// row of a name to a free name, writes nothing in a dry run, and leaves a
// store that opens with every row verified.
func TestRenameDuplicateCredential(t *testing.T) {
	credHome(t)
	older := putCred(t, "made-up-a", CredPassword)
	newer := putCred(t, "made-up-a", CredKey)
	olderB := putCred(t, "made-up-b", CredToken)
	newerB := putCred(t, "made-up-b", CredKey)
	putCred(t, "made-up-free", CredPassword)
	Close()

	dups, err := CredentialDuplicates()
	if err != nil || len(dups) != 2 {
		t.Fatalf("duplicates: %+v, %v", dups, err)
	}
	for _, d := range dups {
		if len(d.Rows) != 2 {
			t.Fatalf("%+v", d)
		}
		newest := d.Rows[len(d.Rows)-1]
		if !newest.Newest || d.Rows[0].Newest || (newest.ID != newer && newest.ID != newerB) {
			t.Errorf("which row is newer: %+v", d)
		}
	}

	rename := func(dry bool, audit func([]CredentialRename) ([]byte, error), asks ...CredentialRenameAsk) ([]CredentialRename, error) {
		return RenameCredentials(asks, dry, nil, audit)
	}
	refuse := func(why string, asks ...CredentialRenameAsk) {
		t.Helper()
		if _, err := rename(false, nil, asks...); err == nil {
			t.Errorf("%s: renamed", why)
		}
	}
	refuse("the older row (references keep pointing at it)", CredentialRenameAsk{older, "made-up-a-old"})
	refuse("a name another credential has", CredentialRenameAsk{newer, "made-up-free"})
	refuse("a name two rows have", CredentialRenameAsk{newer, "made-up-b"})
	refuse("an empty name", CredentialRenameAsk{newer, ""})
	refuse("the seed's name", CredentialRenameAsk{newer, ApprovalSeedName})
	refuse("a record that is no duplicate", CredentialRenameAsk{"0123456789abcdef0123456789abcdef", "made-up-x"})
	refuse("one name for two records", CredentialRenameAsk{newer, "made-up-x"}, CredentialRenameAsk{newerB, "made-up-x"})
	refuse("one record twice", CredentialRenameAsk{newer, "made-up-x"}, CredentialRenameAsk{newer, "made-up-y"})
	// the audit entry is part of the step: one that cannot be made keeps
	// every rename out
	if _, err := rename(false, func([]CredentialRename) ([]byte, error) { return nil, errors.New("made-up audit failure") },
		CredentialRenameAsk{newer, "made-up-a-key"}, CredentialRenameAsk{newerB, "made-up-b-key"}); err == nil {
		t.Error("renamed although its audit entry failed")
	}

	plans, err := rename(true, nil, CredentialRenameAsk{newer, "made-up-a-key"})
	if err != nil || len(plans) != 1 || plans[0].ID != newer || plans[0].Kind != CredKey || plans[0].To != "made-up-a-key" || plans[0].Written {
		t.Fatalf("dry run: %+v, %v", plans, err)
	}
	Close()
	if _, err := Load(); err == nil {
		t.Fatal("the dry run or a refused step wrote something: the store opens")
	}
	if dups, err := CredentialDuplicates(); err != nil || len(dups) != 2 {
		t.Fatalf("a refused step renamed: %+v, %v", dups, err)
	}
	var entry []byte
	plans, err = rename(false, func(done []CredentialRename) ([]byte, error) {
		entry, _ = json.Marshal(done)
		return entry, nil
	}, CredentialRenameAsk{newer, "made-up-a-key"}, CredentialRenameAsk{newerB, "made-up-b-key"})
	if err != nil || len(plans) != 2 || !plans[0].Written || !plans[1].Written {
		t.Fatalf("rename: %+v, %v", plans, err)
	}
	if !strings.Contains(string(entry), newer) || !strings.Contains(string(entry), newerB) {
		t.Errorf("the audit entry: %s", entry)
	}
	Close()
	st, err := Load()
	if err != nil {
		t.Fatalf("after the repair: %v", err)
	}
	_ = st
	if dups, err := CredentialDuplicates(); err != nil || len(dups) != 0 {
		t.Errorf("duplicates after the repair: %+v, %v", dups, err)
	}
	d, err := DB(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.View(context.Background(), func(tx *sealdb.Tx) error {
		if _, err := tx.List(KindCredential); err != nil {
			return err
		}
		for _, id := range []string{older, newer, olderB, newerB} {
			if _, err := tx.Get(id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Errorf("a row does not verify after the repair: %v", err)
	}
}

// The dated copy is made and read back before any write: it holds a store.
func TestBackupStoreIsVerified(t *testing.T) {
	credHome(t)
	putCred(t, "made-up-a", CredPassword)
	dst, err := BackupStore("test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dst, Home()) || !strings.Contains(dst, "store.db.before-test-") {
		t.Errorf("copy at %s", dst)
	}
	if _, err := BackupStore("test"); err != nil {
		t.Errorf("a second copy in the same second: %v", err)
	}
}

// A record that holds a value is renamed only with a way to seal the value
// under its new name: without one the step writes nothing.
func TestRenameWithAValueNeedsAReseal(t *testing.T) {
	credHome(t)
	putCred(t, "made-up-a", CredToken) // older, of no key: the change time decides
	d, err := DB(true)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(&Credential{Name: "made-up-a", Kind: CredPassword, Value: &SealedValue{Nonce: []byte("n"), Data: []byte("d")}})
	var newer string
	if err := d.Update(context.Background(), func(tx *sealdb.Tx) error {
		r, err := tx.Put(KindCredential, "", b)
		newer = r.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	Close()
	if _, err := RenameCredentials([]CredentialRenameAsk{{newer, "made-up-b"}}, false, nil, nil); err == nil {
		t.Fatal("renamed a value with no way to seal it again")
	}
	var from, to string
	plans, err := RenameCredentials([]CredentialRenameAsk{{newer, "made-up-b"}}, false, func(v SealedValue, f, tt string) (SealedValue, error) {
		from, to = f, tt
		return SealedValue{Nonce: []byte("n2"), Data: []byte("d2")}, nil
	}, nil)
	if err != nil || !plans[0].Resealed || from != "made-up-a" || to != "made-up-b" {
		t.Fatalf("%+v, %v (%s to %s)", plans, err, from, to)
	}
}

// A credential record with no name stops the load with a hint that does
// not send the person to a repair that has nothing to repair.
func TestNamelessCredentialHint(t *testing.T) {
	credHome(t)
	id := putCred(t, "", CredPassword)
	Close()
	_, err := Load()
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != "STATE_CORRUPT" || !strings.Contains(oe.Message, id) || strings.Contains(oe.Hint, "--credential-duplicates") {
		t.Fatalf("%v (hint %q)", err, oe.Hint)
	}
}
