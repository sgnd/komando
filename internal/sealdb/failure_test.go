package sealdb

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// failOn makes the store file at path refuse one kind of write, as a full
// disk or a broken file would: each statement is SQL run on the file
// without komando (a trigger that raises an error).
func failOn(t *testing.T, path string, statements ...string) {
	t.Helper()
	for _, s := range statements {
		if _, err := rawDB(t, path).Exec(s); err != nil {
			t.Fatal(err)
		}
	}
}

// refuse is a trigger that stops one write with an error.
func refuse(name, when string) string {
	return `CREATE TRIGGER ` + name + ` ` + when + ` BEGIN SELECT RAISE(ABORT, 'injected failure'); END`
}

func injected(err error) bool { return err != nil && strings.Contains(err.Error(), "injected failure") }

// A write the file refuses in the middle of a step fails the step, and
// nothing of the step is kept: the old key still opens every row, the
// format and the settings are as they were.
func TestFailedWriteUndoes(t *testing.T) {
	oldKeyOpens := func(t *testing.T, path string) {
		t.Helper()
		o, err := Open(ctx, path, key(t, 1))
		if err != nil {
			t.Fatalf("the old key after a failed step: %v", err)
		}
		defer o.Close()
		if _, err := o.Generation(ctx); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("a record's new seal during a rekey", func(t *testing.T) {
		path, d, id := auditStore(t)
		failOn(t, path, refuse("f", `BEFORE UPDATE ON records WHEN OLD.id='`+id+`'`))
		if err := d.Rekey(ctx, key(t, 2), nil); !injected(err) {
			t.Fatalf("rekey: %v", err)
		}
		d.Close()
		oldKeyOpens(t, path)
	})
	t.Run("an audit entry's new seal during a rekey", func(t *testing.T) {
		path, d, _ := auditStore(t)
		failOn(t, path, refuse("f", `BEFORE UPDATE ON audit WHEN OLD.seq=2`))
		if err := d.Rekey(ctx, key(t, 2), nil); !injected(err) {
			t.Fatalf("rekey: %v", err)
		}
		d.Close()
		oldKeyOpens(t, path)
	})
	t.Run("the new format during an upgrade", func(t *testing.T) {
		path, d := formatOneStore(t)
		failOn(t, path, refuse("f", `BEFORE UPDATE ON meta WHEN OLD.k='format'`))
		if err := d.Upgrade(ctx, key(t, 2), testPolicy(t, 5)); !injected(err) {
			t.Fatalf("upgrade: %v", err)
		}
		if f := formatOf(t, path); f != "1" {
			t.Errorf("format %s", f)
		}
		d.Close()
		oldKeyOpens(t, path)
	})
	t.Run("a setting", func(t *testing.T) {
		path, d, _ := auditStore(t)
		failOn(t, path, refuse("f", `BEFORE INSERT ON meta`))
		if err := d.Update(ctx, func(tx *Tx) error { return tx.SetMeta("note", "x") }); !injected(err) {
			t.Fatalf("set meta: %v", err)
		}
		if v := rawMetaValue(t, path, "note"); v != "" {
			t.Errorf("the setting was kept: %q", v)
		}
	})
	t.Run("the generation index", func(t *testing.T) {
		path, d, _ := auditStore(t)
		failOn(t, path, refuse("f", `BEFORE UPDATE ON records WHEN OLD.id='`+generationID+`'`))
		var id string
		err := d.Update(ctx, func(tx *Tx) error { r, err := tx.Put("note", "", []byte("n")); id = r.ID; return err })
		if !injected(err) {
			t.Fatalf("put: %v", err)
		}
		failOn(t, path, `DROP TRIGGER f`)
		if err := d.View(ctx, func(tx *Tx) error { _, err := tx.Get(id); return err }); !errors.Is(err, ErrNotFound) {
			t.Errorf("the record of the failed step: %v", err)
		}
	})
	t.Run("the policy MAC when it is sealed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "store.db")
		d := open(t, path)
		failOn(t, path, refuse("f", `BEFORE INSERT ON records WHEN NEW.id='`+policyID+`'`))
		var sealErr error
		_ = d.Update(ctx, func(tx *Tx) error { sealErr = tx.SealPolicy(testPolicy(t, 5)); return sealErr })
		if !injected(sealErr) {
			t.Fatalf("seal policy: %v", sealErr)
		}
	})
	t.Run("the policy MAC when a safety row changes", func(t *testing.T) {
		path, d, p := policyStore(t)
		failOn(t, path, refuse("f", `BEFORE UPDATE ON records WHEN OLD.id='`+policyID+`'`))
		if err := d.Update(ctx, func(tx *Tx) error { _, err := tx.Put("server", "s2", []byte("web-2 protected")); return err }); !injected(err) {
			t.Fatalf("put: %v", err)
		}
		failOn(t, path, `DROP TRIGGER f`)
		d.Close()
		o := rowKeyHandle(t, path)
		if err := o.SetPolicy(ctx, p); err != nil {
			t.Fatalf("the MAC after the failed step: %v", err)
		}
	})
	t.Run("the meta seal during a reseal", func(t *testing.T) {
		path, d, _ := auditStore(t)
		d.Close()
		rawMeta(t, path, `INSERT INTO meta(k,v) VALUES('note','x')`)
		failOn(t, path,
			refuse("f1", `BEFORE INSERT ON records WHEN NEW.id='`+metaSealID+`'`),
			refuse("f2", `BEFORE UPDATE ON records WHEN OLD.id='`+metaSealID+`'`))
		if _, err := ResealMeta(ctx, path, key(t, 1), nil); !injected(err) {
			t.Fatalf("reseal: %v", err)
		}
		failOn(t, path, `DROP TRIGGER f1`, `DROP TRIGGER f2`)
		if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrMetaTampered) {
			t.Fatalf("the failed reseal sealed the meta table: %v", err)
		}
	})
	t.Run("the commit", func(t *testing.T) {
		path, d, _ := auditStore(t)
		// a deferred foreign key is checked at COMMIT: the commit fails
		failOn(t, path,
			`CREATE TABLE fk_parent(id TEXT PRIMARY KEY)`,
			`CREATE TABLE fk_child(p TEXT REFERENCES fk_parent(id) DEFERRABLE INITIALLY DEFERRED)`,
			`CREATE TRIGGER f AFTER INSERT ON audit BEGIN INSERT INTO fk_child VALUES('none'); END`)
		before := auditCount(t, path)
		if err := d.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte("lost")) }); err == nil {
			t.Fatal("a step whose commit failed reported success")
		}
		if n := auditCount(t, path); n != before {
			t.Errorf("%d audit entries, want %d", n, before)
		}
	})
}

func auditCount(t *testing.T, path string) int {
	t.Helper()
	var n int
	if err := rawDB(t, path).QueryRow(`SELECT count(*) FROM audit`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
