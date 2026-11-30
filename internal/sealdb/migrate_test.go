package sealdb

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/sealrow"
)

// migrateStore is policyStore with three audit entries.
func migrateStore(t *testing.T) (string, *DB, *Policy) {
	t.Helper()
	path, d, p := policyStore(t)
	err := d.Update(ctx, func(tx *Tx) error {
		for _, e := range []string{"a", "b", "c"} {
			if err := tx.AppendAudit([]byte(e)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return path, d, p
}

// formatOf reads the store's format without a key.
func formatOf(t *testing.T, path string) string {
	t.Helper()
	m, err := Peek(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	return m["format"]
}

func TestMigrate(t *testing.T) {
	path, d, p := migrateStore(t)
	var seen []string
	err := d.Migrate(ctx, Format, Format+1, key(t, 2), p,
		func(tx *Tx) error {
			_, err := tx.Put("credential", "", []byte("db-pass"))
			return err
		},
		func(tx *Tx) error {
			for _, typ := range []string{"server", "pin", "note", "credential"} {
				rs, err := tx.List(typ)
				if err != nil {
					return err
				}
				for _, r := range rs {
					seen = append(seen, string(r.Data))
				}
			}
			rows, err := tx.Audit(0, 10)
			if err == nil && len(rows) != 3 {
				return errors.New("audit entries lost")
			}
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 5 {
		t.Errorf("read back %d records under the new key: %q", len(seen), seen)
	}
	if f := formatOf(t, path); f != strconv.Itoa(Format+1) {
		t.Errorf("format %s after the migration", f)
	}
	if err := d.Update(ctx, func(*Tx) error { return nil }); err == nil {
		t.Error("the handle that migrated still writes in the old format")
	}
	// an older komando cannot open it; the new row key is in force
	if _, err := Open(ctx, path, key(t, 2)); !errors.Is(err, ErrNewerFormat) {
		t.Errorf("an older komando opens the migrated store: %v", err)
	}
}

// Every failure leaves the store as it was: format 2, the old row key, the
// same records.
func TestMigrateFailsClosed(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(t *testing.T, path string)
		change func(*Tx) error
		verify func(*Tx) error
		want   error
	}{
		{
			name: "a safety row changed by the migration",
			change: func(tx *Tx) error {
				rs, err := tx.List("server")
				if err != nil {
					return err
				}
				for _, r := range rs {
					if string(r.Data) == "web-1 protected" {
						_, err = tx.Put("server", r.ID, []byte("web-1"))
					}
				}
				return err
			},
			want: ErrSafetyChanged,
		},
		{
			name: "a broken audit chain",
			setup: func(t *testing.T, path string) {
				db := rawDB(t, path)
				if _, err := db.Exec(`DELETE FROM audit WHERE seq=2`); err != nil {
					t.Fatal(err)
				}
			},
			want: ErrTampered,
		},
		{
			name:   "the read-back fails",
			verify: func(*Tx) error { return errBoom },
			want:   errBoom,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, d, p := migrateStore(t)
			if tt.setup != nil {
				tt.setup(t, path)
			}
			change, verify := tt.change, tt.verify
			if change == nil {
				change = func(*Tx) error { return nil }
			}
			if verify == nil {
				verify = func(*Tx) error { return nil }
			}
			err := d.Migrate(ctx, Format, Format+1, key(t, 2), p, change, verify)
			if !errors.Is(err, tt.want) {
				t.Fatalf("want %v, got %v", tt.want, err)
			}
			if f := formatOf(t, path); f != strconv.Itoa(Format) {
				t.Errorf("format %s after a failed migration", f)
			}
			o := rowKeyHandle(t, path) // the old row key still opens it
			err = o.View(ctx, func(tx *Tx) error {
				rs, err := tx.List("server")
				if err == nil && len(rs) != 2 {
					err = errors.New("servers lost")
				}
				return err
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
}

var errBoom = errors.New("boom")

// A migration seals a new policy MAC only over rows the store's own MAC
// was checked against (Audit M4).
func TestMigrateNeedsCheckedPolicy(t *testing.T) {
	path, d, p := migrateStore(t)
	d.Close()
	o := rowKeyHandle(t, path) // opened without SetPolicy
	err := o.Migrate(ctx, Format, Format+1, key(t, 2), p, func(*Tx) error { return nil }, func(*Tx) error { return nil })
	if !errors.Is(err, ErrPolicyMissing) {
		t.Fatalf("want ErrPolicyMissing, got %v", err)
	}
	if f := formatOf(t, path); f != strconv.Itoa(Format) {
		t.Errorf("format %s", f)
	}
}

func TestMigrateWrongFrom(t *testing.T) {
	path, d, p := migrateStore(t)
	if err := d.Migrate(ctx, Format-1, Format+1, key(t, 2), p, func(*Tx) error { return nil }, func(*Tx) error { return nil }); err == nil {
		t.Fatal("a store migrated from a format it is not of")
	}
	if f := formatOf(t, path); f != strconv.Itoa(Format) {
		t.Errorf("format %s", f)
	}
}

// Migrate refuses before it changes anything, and a refusal keeps the
// store as it was: its format, the old row key, the damaged row's bytes.
func TestMigrateRefusals(t *testing.T) {
	nop := func(*Tx) error { return nil }
	failing, err := NewPolicy(bytes.Repeat([]byte{6}, 32), map[string]Part{
		"server": func([]byte) ([]byte, string, error) { return nil, "", errBoom },
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		setup  func(t *testing.T, path string)
		rowKey bool // false: no new row key
		policy func(p *Policy) *Policy
		change func(*Tx) error
		want   error  // nil: any error
		names  string // the error names this row
	}{
		{name: "no new row key", change: nop},
		{name: "no policy", rowKey: true, policy: func(*Policy) *Policy { return nil }, change: nop},
		{name: "a record the old key does not open", rowKey: true, change: nop, want: sealrow.ErrOpen, names: "record n1",
			setup: func(t *testing.T, path string) { foreignRecord(t, path, "n1") }},
		{name: "the change fails", rowKey: true, change: func(*Tx) error { return errBoom }, want: errBoom},
		{name: "the new policy cannot be sealed", rowKey: true, policy: func(*Policy) *Policy { return failing }, change: nop, want: errBoom},
		{name: "the change cuts the audit chain", rowKey: true, want: ErrTampered, change: func(tx *Tx) error {
			_, err := tx.c.ExecContext(tx.ctx, `DELETE FROM audit WHERE seq=2`)
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, d, p := migrateStore(t)
			if tt.setup != nil {
				tt.setup(t, path)
			}
			n1 := rawBytes(t, path, `SELECT data FROM records WHERE id='n1'`)
			var rk *sealrow.Key
			if tt.rowKey {
				rk = key(t, 2)
			}
			if tt.policy != nil {
				p = tt.policy(p)
			}
			err := d.Migrate(ctx, Format, Format+1, rk, p, tt.change, nop)
			if err == nil || tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("want %v, got %v", tt.want, err)
			}
			if !strings.Contains(err.Error(), tt.names) {
				t.Errorf("the error does not name %q: %v", tt.names, err)
			}
			if f := formatOf(t, path); f != strconv.Itoa(Format) {
				t.Errorf("format %s after a refused migration", f)
			}
			if !bytes.Equal(n1, rawBytes(t, path, `SELECT data FROM records WHERE id='n1'`)) {
				t.Error("a record was sealed again")
			}
			if err := rowKeyHandle(t, path).View(ctx, func(tx *Tx) error { _, err := tx.Get("s1"); return err }); err != nil {
				t.Errorf("the old row key after a refused migration: %v", err)
			}
		})
	}
	t.Run("the meta table changed after the handle opened", func(t *testing.T) {
		path, d, p := migrateStore(t)
		rawMeta(t, path, `INSERT INTO meta(k,v) VALUES('note','x')`)
		n1 := rawBytes(t, path, `SELECT data FROM records WHERE id='n1'`)
		if err := d.Migrate(ctx, Format, Format+1, key(t, 2), p, nop, nop); !errors.Is(err, ErrMetaTampered) {
			t.Fatalf("got %v, want ErrMetaTampered", err)
		}
		if f := formatOf(t, path); f != strconv.Itoa(Format) {
			t.Errorf("format %s", f)
		}
		if !bytes.Equal(n1, rawBytes(t, path, `SELECT data FROM records WHERE id='n1'`)) {
			t.Error("a record was sealed again")
		}
	})
	t.Run("a cut audit chain stops it before the change runs", func(t *testing.T) {
		path, d, p := migrateStore(t)
		if _, err := rawDB(t, path).Exec(`DELETE FROM audit WHERE seq=2`); err != nil {
			t.Fatal(err)
		}
		ran := false
		err := d.Migrate(ctx, Format, Format+1, key(t, 2), p, func(*Tx) error { ran = true; return nil }, nop)
		if !errors.Is(err, ErrTampered) || ran {
			t.Fatalf("err %v, change ran %v", err, ran)
		}
	})
	t.Run("once kept the handle reads under the new key and takes no writes", func(t *testing.T) {
		_, d, p := migrateStore(t)
		if err := d.Migrate(ctx, Format, Format+1, key(t, 2), p, nop, nop); err != nil {
			t.Fatal(err)
		}
		if err := d.WritesStopped(); !errors.Is(err, ErrNewerFormat) {
			t.Errorf("writes stopped with %v", err)
		}
		if err := d.View(ctx, func(tx *Tx) error { _, err := tx.Get("s1"); return err }); err != nil {
			t.Errorf("a read after the migration: %v", err)
		}
	})
}

// The chain check reads the whole audit log, page by page: a gap past the
// first page stops the migration too.
func TestMigrateLongAudit(t *testing.T) {
	path, d, p := migrateStore(t)
	if err := d.Update(ctx, func(tx *Tx) error {
		for range auditPage + 10 {
			if err := tx.AppendAudit(nil); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB(t, path).Exec(`DELETE FROM audit WHERE seq=?`, auditPage+5); err != nil {
		t.Fatal(err)
	}
	nop := func(*Tx) error { return nil }
	if err := d.Migrate(ctx, Format, Format+1, key(t, 2), p, nop, nop); !errors.Is(err, ErrTampered) {
		t.Fatalf("a gap in the second page: %v", err)
	}
	if f := formatOf(t, path); f != strconv.Itoa(Format) {
		t.Errorf("format %s", f)
	}
}
