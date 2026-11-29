package sealdb

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sgnd/komando/internal/sealrow"
)

// rawMeta changes the meta table behind komando's back, as someone with
// the file could.
func rawMeta(t *testing.T, path, sqlText string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(sqlText, args...); err != nil {
		t.Fatal(err)
	}
}

// A new store seals its meta table; a meta write keeps the copy; a change
// from outside stops the next open (C08).
func TestMetaSealed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	if have, err := d.MetaSealed(ctx); err != nil || !have {
		t.Fatalf("a new store: %v %v", have, err)
	}
	if err := d.Update(ctx, func(tx *Tx) error { return tx.SetMeta("scrypt_n", "131072") }); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d2, err := Open(ctx, path, key(t, 1))
	if err != nil {
		t.Fatalf("after a meta write: %v", err)
	}
	d2.Close()
	rawMeta(t, path, `UPDATE meta SET v='1024' WHERE k='scrypt_n'`)
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrMetaTampered) || !errors.Is(err, ErrTampered) {
		t.Fatalf("a faked scrypt_n opened: %v", err)
	}
	rawMeta(t, path, `UPDATE meta SET v='131072' WHERE k='scrypt_n'`)
	rawMeta(t, path, `INSERT INTO meta(k,v) VALUES('key_mode','keychain')`)
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrMetaTampered) {
		t.Fatalf("an added row opened: %v", err)
	}
}

// A store from before the sealed copy opens as before, keeps opening
// after meta writes, and is sealed only by SealMeta (a person's carry-over).
func TestMetaSealCarryOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	SealNewStores = false // as an older komando made it
	d := open(t, path)
	SealNewStores = true
	d.Close()
	d, err := Open(ctx, path, key(t, 1))
	if err != nil {
		t.Fatalf("an older store: %v", err)
	}
	defer d.Close()
	if err := d.Update(ctx, func(tx *Tx) error { return tx.SetMeta("key_mode", "keyfile") }); err != nil {
		t.Fatal(err)
	}
	if have, _ := d.MetaSealed(ctx); have {
		t.Fatal("a meta write sealed an older store")
	}
	if err := d.Update(ctx, func(tx *Tx) error { return tx.SealMeta() }); err != nil {
		t.Fatal(err)
	}
	if have, _ := d.MetaSealed(ctx); !have {
		t.Fatal("not sealed after SealMeta")
	}
}

// ResealMeta opens a store whose meta was changed, with the right key,
// checks every record and seals the meta again; the wrong key changes
// nothing.
func TestResealMeta(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	if err := d.Update(ctx, func(tx *Tx) error { _, err := tx.Put("server", "", []byte("a")); return err }); err != nil {
		t.Fatal(err)
	}
	d.Close()
	rawMeta(t, path, `INSERT INTO meta(k,v) VALUES('note','x')`)
	if _, err := ResealMeta(ctx, path, key(t, 2), nil); err == nil {
		t.Fatal("the wrong key resealed")
	}
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrMetaTampered) {
		t.Fatalf("the wrong key changed something: %v", err)
	}
	m, err := ResealMeta(ctx, path, key(t, 1), nil)
	if err != nil || m["note"] != "x" {
		t.Fatalf("reseal: %v %v", m, err)
	}
	d2, err := Open(ctx, path, key(t, 1))
	if err != nil {
		t.Fatalf("after reseal: %v", err)
	}
	d2.Close()
}

// A sealed store does not turn back into an unsealed one: with the sealed
// copy's row removed, or put back as it was before a meta write, a
// changed meta table does not open (C08).
func TestMetaSealRemovedOrOld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	if err := d.Update(ctx, func(tx *Tx) error { return tx.SetMeta("scrypt_n", "131072") }); err != nil {
		t.Fatal(err)
	}
	d.Close()
	old := filepath.Join(t.TempDir(), "old.db")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, b, 0o600); err != nil {
		t.Fatal(err)
	}
	d = open(t, path)
	if err := d.Update(ctx, func(tx *Tx) error { return tx.SetMeta("scrypt_n", "262144") }); err != nil {
		t.Fatal(err)
	}
	d.Close()
	// the meta table and its sealed copy as they were one write ago
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`ATTACH DATABASE '` + old + `' AS old`,
		`UPDATE meta SET v='131072' WHERE k='scrypt_n'`,
		`DELETE FROM records WHERE id='` + metaSealID + `'`,
		`INSERT INTO records SELECT * FROM old.records WHERE id='` + metaSealID + `'`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrTampered) {
		t.Fatalf("an older sealed copy opened: %v", err)
	}
	rawMeta(t, path, `DELETE FROM records WHERE id=?`, metaSealID)
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrTampered) {
		t.Fatalf("a store with its sealed copy removed opened: %v", err)
	}
}

// Two meta tables never give the same sealed text: a row folded into its
// neighbour's value is a change (C08).
func TestMetaSealTextIsExact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	err := d.Update(ctx, func(tx *Tx) error {
		if err := tx.SetMeta("a", "1"); err != nil {
			return err
		}
		return tx.SetMeta("b", "2")
	})
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	rawMeta(t, path, `DELETE FROM meta WHERE k='b'`)
	rawMeta(t, path, `UPDATE meta SET v='1'||char(10)||'b=2' WHERE k='a'`)
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrMetaTampered) {
		t.Fatalf("a folded row opened: %v", err)
	}
}

// A settings row changed outside komando while a handle is open is not
// sealed by that handle's next meta write: the write stops and the old
// seal stays (C08).
func TestSetMetaComparesBeforeSealing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	if err := d.Update(ctx, func(tx *Tx) error { return tx.SetMeta("scrypt_n", "131072") }); err != nil {
		t.Fatal(err)
	}
	rawMeta(t, path, `UPDATE meta SET v='1024' WHERE k='scrypt_n'`)
	err := d.Update(ctx, func(tx *Tx) error { return tx.SetMeta("key_mode", "keyfile") })
	if !errors.Is(err, ErrMetaTampered) {
		t.Fatalf("SetMeta sealed an edited row: %v", err)
	}
	d.Close()
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrMetaTampered) {
		t.Fatalf("the edited row got a new seal: %v", err)
	}
	rawMeta(t, path, `UPDATE meta SET v='131072' WHERE k='scrypt_n'`)
	d2, err := Open(ctx, path, key(t, 1))
	if err != nil {
		t.Fatalf("the old seal is gone: %v", err)
	}
	d2.Close()
}

// ResealMeta runs its check before it writes: a failing check stops it
// with nothing sealed, a passing one lets it go on.
func TestResealMetaCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	open(t, path).Close()
	rawMeta(t, path, `INSERT INTO meta(k,v) VALUES('note','x')`)
	ran := false
	if _, err := ResealMeta(ctx, path, key(t, 1), func(*DB) error { ran = true; return errBoom }); !errors.Is(err, errBoom) || !ran {
		t.Fatalf("a failing check: ran %v, %v", ran, err)
	}
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrMetaTampered) {
		t.Fatalf("a failing check resealed: %v", err)
	}
	m, err := ResealMeta(ctx, path, key(t, 1), func(*DB) error { return nil })
	if err != nil || m["note"] != "x" {
		t.Fatalf("a passing check: %v %v", m, err)
	}
	d, err := Open(ctx, path, key(t, 1))
	if err != nil {
		t.Fatalf("after the reseal: %v", err)
	}
	d.Close()
}

// ResealMeta refuses a store whose record or audit entry does not open,
// and seals nothing.
func TestResealMetaRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, path, id string)
		want   error
	}{
		{"a record sealed under another key", func(t *testing.T, path, id string) { foreignRecord(t, path, id) }, sealrow.ErrOpen},
		{"an audit entry sealed under another key", func(t *testing.T, path, _ string) { foreignAudit(t, path, 2) }, ErrTampered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, d, id := auditStore(t)
			d.Close()
			tc.damage(t, path, id)
			rawMeta(t, path, `INSERT INTO meta(k,v) VALUES('note','x')`)
			if _, err := ResealMeta(ctx, path, key(t, 1), nil); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrMetaTampered) {
				t.Fatalf("the refused reseal sealed the meta table: %v", err)
			}
		})
	}
}
