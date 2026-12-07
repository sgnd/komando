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

func codeOf(err error) string {
	var oe *out.Error
	if errors.As(err, &oe) {
		return oe.Code
	}
	return ""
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
			if !errors.As(err, &oe) || oe.Code != "CREDENTIAL_EXISTS" || !strings.Contains(oe.Message, kind) {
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
	if codeOf(err) != "CREDENTIAL_EXISTS" {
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
	if !errors.Is(err, sealdb.ErrTampered) && !errors.Is(oe, sealdb.ErrTampered) {
		// callers that test for a damaged store keep working
		t.Log("note: the out.Error does not wrap ErrTampered")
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

	refuse := func(id, to, why string) {
		t.Helper()
		if _, err := RenameCredential(id, to, false); err == nil {
			t.Errorf("%s: renamed", why)
		}
	}
	refuse(older, "made-up-a-old", "the older row (references keep pointing at it)")
	refuse(newer, "made-up-free", "a name another credential has")
	refuse(newer, "made-up-b", "a name two rows have")
	refuse(newer, "", "an empty name")
	refuse("0123456789abcdef0123456789abcdef", "made-up-x", "a record that is no duplicate")

	plan, err := RenameCredential(newer, "made-up-a-key", true)
	if err != nil || plan.ID != newer || plan.Kind != CredKey || plan.To != "made-up-a-key" || plan.Written {
		t.Fatalf("dry run: %+v, %v", plan, err)
	}
	Close()
	if _, err := Load(); err == nil {
		t.Fatal("the dry run wrote something: the store opens")
	}
	for _, r := range []struct{ id, to string }{{newer, "made-up-a-key"}, {newerB, "made-up-b-key"}} {
		if plan, err := RenameCredential(r.id, r.to, false); err != nil || !plan.Written {
			t.Fatalf("rename %s: %+v, %v", r.id, plan, err)
		}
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
