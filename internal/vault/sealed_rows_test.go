package vault

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sealdb"
	"github.com/sgnd/komando/internal/sealkey"
	"github.com/sgnd/komando/internal/store"
)

// putRaw writes a record of type typ as it is, past the vault: a store
// someone changed by hand.
func putRaw(t *testing.T, typ string, data []byte) {
	t.Helper()
	d, err := store.DB(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Update(context.Background(), func(tx *sealdb.Tx) error {
		_, err := tx.Put(typ, "", data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// credRecord is the stored credential named name, as JSON.
func credRecord(t *testing.T, name string) store.Credential {
	t.Helper()
	d, err := store.DB(false)
	if err != nil {
		t.Fatal(err)
	}
	var c store.Credential
	err = d.View(context.Background(), func(tx *sealdb.Tx) error {
		r, ok, err := credByName(tx, name)
		if err == nil && !ok {
			t.Fatalf("no credential %s", name)
		}
		if ok {
			c = *r.cred
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A store with records the vault never writes (two values under one
// name, a value with no name, a record that is not JSON) is refused on
// every read and write: never read as an empty vault, never written to.
func TestVaultTamperedRows(t *testing.T) {
	n := PassphraseN
	PassphraseN = 1 << 10
	t.Cleanup(func() { PassphraseN = n })
	tamper := []struct {
		name     string
		tampered bool // the error is sealdb.ErrTampered (else a JSON error)
		add      func(t *testing.T)
	}{
		{"two values under one name", true, func(t *testing.T) {
			putRaw(t, store.KindCredential, mustJSON(t, credRecord(t, "db")))
		}},
		{"a value with no name", true, func(t *testing.T) {
			c := credRecord(t, "db")
			c.Name = ""
			putRaw(t, store.KindCredential, mustJSON(t, c))
		}},
		{"a credential that is not JSON", false, func(t *testing.T) {
			putRaw(t, store.KindCredential, []byte("not json"))
		}},
	}
	calls := []struct {
		name  string
		write bool
		call  func() error
	}{
		{"get", false, func() error {
			v, err := Get("db")
			if v != "" {
				return errors.New("a value came out: " + v)
			}
			return err
		}},
		{"list", false, func() error {
			l, err := List()
			if l != nil {
				return errors.New("a list came out")
			}
			return err
		}},
		{"set", true, func() error { return Set(store.Save(), "new", "v") }},
		{"delete", true, func() error { return Delete(store.Save(), "db") }},
		{"change key", true, func() error {
			_, err := ChangeKey(store.Save(), "", "a new passphrase, long enough")
			return err
		}},
	}
	for _, tc := range tamper {
		for _, c := range calls {
			t.Run(tc.name+"/"+c.name, func(t *testing.T) {
				freshHome(t)
				if err := Set(store.Save(), "db", "s3cret"); err != nil {
					t.Fatal(err)
				}
				tc.add(t)
				before := vaultBytes(t)
				err := c.call()
				// a write stops first on two credentials of one name, or one
				// with no name, with the store's own STATE_CORRUPT that names
				// the records and the repair
				var oe *out.Error
				stateCorrupt := c.write && errors.As(err, &oe) && oe.Code == "STATE_CORRUPT"
				if err == nil || tc.tampered && !errors.Is(err, sealdb.ErrTampered) && !stateCorrupt {
					t.Fatalf("got %v, want a refusal", err)
				}
				if c.write && !bytes.Equal(before, vaultBytes(t)) {
					t.Fatal("a tampered store was written to")
				}
			})
		}
	}
}

// TicketMAC is the HMAC-SHA256 under the ticket key of the store's master
// key, and an error (never a nil MAC) when there is no store.
func TestTicketMAC(t *testing.T) {
	freshHome(t)
	if mac, err := TicketMAC([]byte("ticket")); !errors.Is(err, store.ErrNoStore) || mac != nil {
		t.Fatalf("no store: %x %v", mac, err)
	}
	if err := Set(store.Save(), "db", "s3cret"); err != nil {
		t.Fatal(err)
	}
	master, err := store.MasterKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range []string{"ticket one", "ticket two"} {
		got, err := TicketMAC([]byte(msg))
		if err != nil {
			t.Fatal(err)
		}
		h := hmac.New(sha256.New, mustDerive(t, master, sealkey.Tickets))
		h.Write([]byte(msg))
		if len(got) != sha256.Size || !hmac.Equal(got, h.Sum(nil)) {
			t.Errorf("%s: %x", msg, got)
		}
	}
	a, _ := TicketMAC([]byte("ticket one"))
	b, _ := TicketMAC([]byte("ticket two"))
	if slices.Equal(a, b) {
		t.Error("two tickets, one MAC")
	}
}

// records lists the records of type typ.
func records(t *testing.T, typ string) []sealdb.Record {
	t.Helper()
	d, err := store.DB(false)
	if err != nil {
		t.Fatal(err)
	}
	var out []sealdb.Record
	err = d.View(context.Background(), func(tx *sealdb.Tx) error {
		var err error
		out, err = tx.List(typ)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The approval code's seed lives in a record of its own, never a
// credential: written once however often it is set, read back, dropped by
// a delete, and refused when it is damaged or shares its name with a
// credential.
func TestVaultApprovalSeedRow(t *testing.T) {
	seed := store.ApprovalSeedName
	t.Run("written, set again, read, dropped", func(t *testing.T) {
		freshHome(t)
		for _, v := range []string{"seed one", "seed two"} {
			if err := Set(store.Save(), seed, v); err != nil {
				t.Fatal(err)
			}
			if got, err := Get(seed); err != nil || got != v {
				t.Fatalf("get %q %v, want %q", got, err, v)
			}
			if n := len(records(t, store.KindApprovalSeed)); n != 1 {
				t.Fatalf("%d seed records", n)
			}
			if n := len(records(t, store.KindCredential)); n != 0 {
				t.Fatalf("%d credential records", n)
			}
		}
		if k := kindOf(t, seed); k != "" {
			t.Fatalf("the seed has a credential kind %q", k)
		}
		// a key change seals the seed again in its own record
		n := PassphraseN
		PassphraseN = 1 << 10
		t.Cleanup(func() { PassphraseN = n })
		if _, err := ChangeKey(store.Save(), "", "a new passphrase, long enough"); err != nil {
			t.Fatal(err)
		}
		if got, err := Get(seed); err != nil || got != "seed two" {
			t.Fatalf("after a key change: %q %v", got, err)
		}
		if n := len(records(t, store.KindApprovalSeed)); n != 1 {
			t.Fatalf("%d seed records after a key change", n)
		}
		if err := Delete(store.Save(), seed); err != nil {
			t.Fatal(err)
		}
		if n := len(records(t, store.KindApprovalSeed)); n != 0 {
			t.Fatalf("%d seed records after the delete", n)
		}
	})
	t.Run("a seed record that is not JSON", func(t *testing.T) {
		freshHome(t)
		if err := Set(store.Save(), "db", "s3cret"); err != nil {
			t.Fatal(err)
		}
		putRaw(t, store.KindApprovalSeed, []byte("not json"))
		if v, err := Get(seed); err == nil || v != "" {
			t.Fatalf("a damaged seed read as %q %v", v, err)
		}
	})
	t.Run("a credential with the seed's name", func(t *testing.T) {
		freshHome(t)
		if err := Set(store.Save(), seed, "the seed"); err != nil {
			t.Fatal(err)
		}
		if err := Set(store.Save(), "db", "s3cret"); err != nil {
			t.Fatal(err)
		}
		c := credRecord(t, "db")
		c.Name = seed
		putRaw(t, store.KindCredential, mustJSON(t, c))
		if v, err := Get(seed); !errors.Is(err, sealdb.ErrTampered) || v != "" {
			t.Fatalf("two values under the seed's name: %q %v", v, err)
		}
	})
}

// Dropping a value removes a credential that holds only its value; one
// that also names an outside item, a key or asks at use keeps all of that
// and loses only its value.
func TestVaultDropValueKeepsLinks(t *testing.T) {
	for _, tc := range []struct {
		name string
		cred store.Credential
		kept bool
	}{
		{"value only", store.Credential{Kind: store.CredPassword}, false},
		{"an outside item", store.Credential{Kind: store.CredPassword, Store: "env", Item: "KOMANDO_DB_PW"}, true},
		{"a key", store.Credential{Kind: store.CredKey, Key: &store.CredentialKey{Path: "/keys/id_ed25519"}}, true},
		{"asks at use", store.Credential{Kind: store.CredPassword, Ask: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			freshHome(t)
			c := tc.cred
			c.Name = "db"
			putRaw(t, store.KindCredential, mustJSON(t, c))
			if err := Set(store.Save(), "db", "s3cret"); err != nil {
				t.Fatal(err)
			}
			if err := Delete(store.Save(), "db"); err != nil {
				t.Fatal(err)
			}
			if _, err := Get("db"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("the value is still there: %v", err)
			}
			got := records(t, store.KindCredential)
			if !tc.kept {
				if len(got) != 0 {
					t.Fatalf("%d records left", len(got))
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("%d records left, want the credential", len(got))
			}
			left := credRecord(t, "db")
			c.Value, left.UpdatedAt, c.UpdatedAt = nil, time.Time{}, time.Time{}
			if !reflect.DeepEqual(left, c) {
				t.Fatalf("left %+v, want %+v", left, c)
			}
		})
	}
}
