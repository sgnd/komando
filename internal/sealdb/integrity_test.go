package sealdb

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/sealrow"
)

func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	return raw
}

func put(t *testing.T, d *DB, typ, id, data string) string {
	t.Helper()
	var out string
	if err := d.Update(ctx, func(tx *Tx) error {
		r, err := tx.Put(typ, id, []byte(data))
		out = r.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// H1: a handle opened before another one changed the key stops before it
// writes anything with the old key, and the store stays readable.
func TestKeyChangedByAnotherHandle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	a := open(t, path)
	b := open(t, path)
	put(t, a, "server", "", "web")
	if err := a.Rekey(ctx, key(t, 2), nil); err != nil {
		t.Fatal(err)
	}
	err := b.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte("old key")) })
	if !errors.Is(err, ErrKeyChanged) {
		t.Fatalf("write with the old key: %v", err)
	}
	if err := b.View(ctx, func(*Tx) error { return nil }); !errors.Is(err, ErrKeyChanged) {
		t.Fatalf("read with the old key: %v", err)
	}
	c, err := Open(ctx, path, key(t, 2))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte("new key")) }); err != nil {
		t.Fatal(err)
	}
	_ = c.View(ctx, func(tx *Tx) error {
		if a, err := tx.Audit(0, 100); err != nil || len(a) != 1 {
			t.Fatalf("audit: %v %v", a, err)
		}
		return nil
	})
	if err := c.Rekey(ctx, key(t, 3), nil); err != nil {
		t.Fatalf("a later rekey: %v", err)
	}
}

// H2: an old copy of one row written back is caught by Get and List.
func TestRowRolledBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	id := put(t, d, "server", "", "protected=false")
	raw := rawDB(t, path)
	var (
		ver  int64
		mt   int64
		data []byte
	)
	if err := raw.QueryRow(`SELECT version,mtime,data FROM records WHERE id=?`, id).Scan(&ver, &mt, &data); err != nil {
		t.Fatal(err)
	}
	put(t, d, "server", id, "protected=true")
	if _, err := raw.Exec(`UPDATE records SET version=?,mtime=?,data=? WHERE id=?`, ver, mt, data, id); err != nil {
		t.Fatal(err)
	}
	_ = d.View(ctx, func(tx *Tx) error {
		if _, err := tx.Get(id); !errors.Is(err, ErrTampered) {
			t.Fatalf("get: %v", err)
		}
		if _, err := tx.List("server"); !errors.Is(err, ErrTampered) {
			t.Fatalf("list: %v", err)
		}
		return nil
	})
	// nor can a write build on it
	_, err := func() (Record, error) {
		var r Record
		err := d.Update(ctx, func(tx *Tx) error { var err error; r, err = tx.Put("server", id, []byte("x")); return err })
		return r, err
	}()
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("put over it: %v", err)
	}
}

// H2: a row removed is caught by Get, List, Put and Delete.
func TestRowRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	put(t, d, "rule", "", "allow")
	id := put(t, d, "rule", "", "deny rm")
	if _, err := rawDB(t, path).Exec(`DELETE FROM records WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	_ = d.View(ctx, func(tx *Tx) error {
		if _, err := tx.Get(id); !errors.Is(err, ErrTampered) {
			t.Fatalf("get: %v", err)
		}
		if _, err := tx.List("rule"); !errors.Is(err, ErrTampered) {
			t.Fatalf("list: %v", err)
		}
		return nil
	})
	if err := d.Update(ctx, func(tx *Tx) error { return tx.Delete(id) }); !errors.Is(err, ErrTampered) {
		t.Fatalf("delete: %v", err)
	}
	if err := d.Update(ctx, func(tx *Tx) error { _, err := tx.Put("rule", id, nil); return err }); !errors.Is(err, ErrTampered) {
		t.Fatalf("put: %v", err)
	}
}

// M2: entries cut from the end are caught, even with sqlite_sequence set
// back; the chain and head survive a rekey.
func TestAuditTailCut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	for i := range 5 {
		if err := d.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte(strconv.Itoa(i))) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Rekey(ctx, key(t, 2), nil); err != nil {
		t.Fatal(err)
	}
	read := func(after int64, limit int) ([]AuditRow, error) {
		var a []AuditRow
		err := d.View(ctx, func(tx *Tx) error { var err error; a, err = tx.Audit(after, limit); return err })
		return a, err
	}
	if a, err := read(0, 100); err != nil || len(a) != 5 || string(a[4].Data) != "4" {
		t.Fatalf("after rekey: %v %v", a, err)
	}
	if a, err := read(2, 2); err != nil || len(a) != 2 {
		t.Fatalf("a page: %v %v", a, err)
	}
	if a, err := read(5, 10); err != nil || len(a) != 0 {
		t.Fatalf("past the end: %v %v", a, err)
	}
	if _, err := rawDB(t, path).Exec(`DELETE FROM audit WHERE seq>3; UPDATE sqlite_sequence SET seq=3 WHERE name='audit'`); err != nil {
		t.Fatal(err)
	}
	if a, err := read(0, 100); !errors.Is(err, ErrTampered) || len(a) != 3 {
		t.Fatalf("cut tail: %d %v", len(a), err)
	}
	if _, err := read(3, 100); !errors.Is(err, ErrTampered) {
		t.Fatalf("cut tail from its end: %v", err)
	}
}

// An entry undone with its savepoint leaves the head as it was.
func TestAuditSavepointUndone(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	err := d.Update(ctx, func(tx *Tx) error {
		_ = tx.AppendAudit([]byte("kept"))
		_ = d.Update(ctx, func(in *Tx) error { _ = in.AppendAudit([]byte("undone")); return errors.New("no") })
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = d.View(ctx, func(tx *Tx) error {
		if a, err := tx.Audit(0, 10); err != nil || len(a) != 1 {
			t.Fatalf("audit: %v %v", a, err)
		}
		return nil
	})
}

// A generation record without the index (digits only, the form no
// released komando ever wrote) is tampering: every read stops, and so does
// a write, which would otherwise make an index from the rows as they are.
func TestGenerationWithoutIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	id := put(t, d, "server", "", "web")
	_ = d.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte("a")) })
	if err := d.Update(ctx, func(tx *Tx) error {
		g, err := tx.generation()
		if err != nil {
			return err
		}
		_, err = tx.write1(generationID, generationType, g, false, []byte(strconv.FormatUint(g, 10)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.View(ctx, func(tx *Tx) error { _, err := tx.Get(id); return err }); !errors.Is(err, ErrTampered) {
		t.Fatalf("read: %v", err)
	}
	if err := d.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte("b")) }); !errors.Is(err, ErrTampered) {
		t.Fatalf("write: %v", err)
	}
}

// A new store starts with an index (Create writes the first generation
// from no rows), and its changes keep it.
func TestFreshStoreIndex(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	g, err := d.Generation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id := put(t, d, "server", "", "web")
	_ = d.View(ctx, func(tx *Tx) error {
		s, err := tx.index()
		if err != nil || s.gen != g+1 || s.m[id].ver != 1 {
			t.Fatalf("index: %+v %v", s, err)
		}
		return nil
	})
}

// An audit entry that does not hold the sum of the one before it (the
// form no released komando ever wrote) is tampering, like a broken chain.
func TestAuditEntryWithoutChain(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	_ = d.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte("a")) })
	if err := d.Update(ctx, func(tx *Tx) error {
		s, err := tx.index()
		if err != nil {
			return err
		}
		id, err := sealrow.NewID()
		if err != nil {
			return err
		}
		seq := s.head.seq + 1
		now := time.Now().UnixNano()
		// it even holds the right sum: only the missing mark gives it away
		plain := head(false, now, append(s.head.sum[:sumLen:sumLen], 'b'))
		sealed, err := tx.key.Seal(sealrow.Row{ID: id, Type: auditType, Version: uint64(seq)}, plain)
		if err != nil {
			return err
		}
		if _, err = tx.c.ExecContext(tx.ctx, `INSERT INTO audit(seq,id,time,data) VALUES(?,?,?,?)`, seq, id, now, sealed); err != nil {
			return err
		}
		s.head = auditHead{seq: seq, sum: auditSum(seq, plain)}
		tx.changed = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	err := d.View(ctx, func(tx *Tx) error {
		a, err := tx.Audit(0, 10)
		if len(a) != 1 {
			t.Errorf("entries before the bad one: %d, want 1", len(a))
		}
		return err
	})
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("audit: %v", err)
	}
	if err := d.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte("c")) }); err != nil {
		t.Fatalf("a write after it: %v", err)
	}
}

// foreignSeal seals a well-formed row under another key (fill 9) and
// writes it over the data of one row: the store's key does not open it.
// It returns the bytes written.
func foreignSeal(t *testing.T, path, table, idCol string, id any, row sealrow.Row) []byte {
	t.Helper()
	sealed, err := key(t, 9).Seal(row, head(false, 1, []byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB(t, path).Exec(`UPDATE `+table+` SET data=? WHERE `+idCol+`=?`, sealed, id); err != nil {
		t.Fatal(err)
	}
	return sealed
}

// foreignRecord seals record id under another key and returns the bytes.
func foreignRecord(t *testing.T, path, id string) []byte {
	t.Helper()
	var (
		typ string
		ver uint64
	)
	if err := rawDB(t, path).QueryRow(`SELECT type,version FROM records WHERE id=?`, id).Scan(&typ, &ver); err != nil {
		t.Fatal(err)
	}
	return foreignSeal(t, path, "records", "id", id, sealrow.Row{ID: id, Type: typ, Version: ver})
}

// foreignAudit seals audit entry seq under another key and returns the
// bytes.
func foreignAudit(t *testing.T, path string, seq int64) []byte {
	t.Helper()
	var id string
	if err := rawDB(t, path).QueryRow(`SELECT id FROM audit WHERE seq=?`, seq).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return foreignSeal(t, path, "audit", "seq", seq, sealrow.Row{ID: id, Type: auditType, Version: uint64(seq)})
}

// rawBytes reads one blob from the file without the key.
func rawBytes(t *testing.T, path, q string, args ...any) []byte {
	t.Helper()
	var b []byte
	if err := rawDB(t, path).QueryRow(q, args...).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

// auditStore is a store with one server record and audit entries 1 to 5.
func auditStore(t *testing.T) (path string, d *DB, id string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "store.db")
	d = open(t, path)
	id = put(t, d, "server", "", "a")
	if err := d.Update(ctx, func(tx *Tx) error {
		for i := range 5 {
			if err := tx.AppendAudit([]byte(strconv.Itoa(i))); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return path, d, id
}

// A row changed outside komando is refused wherever it is read, with the
// entries before it, and never read as an empty or complete one.
func TestSealdbTamperRefused(t *testing.T) {
	audit := func(d *DB, after int64) (int, error) {
		var n int
		err := d.View(ctx, func(tx *Tx) error { a, err := tx.Audit(after, 100); n = len(a); return err })
		return n, err
	}
	tests := []struct {
		name string
		run  func(t *testing.T, path string, d *DB, id string) error
		want []error // every one must match
	}{
		{"audit entry sealed under another key keeps the cause", func(t *testing.T, path string, d *DB, _ string) error {
			foreignAudit(t, path, 3)
			_, err := audit(d, 0)
			return err
		}, []error{ErrTampered, sealrow.ErrOpen}},
		{"audit entry missing, read from just before it", func(t *testing.T, path string, d *DB, _ string) error {
			if _, err := rawDB(t, path).Exec(`DELETE FROM audit WHERE seq=3`); err != nil {
				t.Fatal(err)
			}
			n, err := audit(d, 2)
			if n != 0 {
				t.Errorf("entries past the gap: %d", n)
			}
			return err
		}, []error{ErrTampered}},
		{"newest audit entry changed, read as the chain head", func(t *testing.T, path string, d *DB, _ string) error {
			if _, err := rawDB(t, path).Exec(`UPDATE audit SET time=time+1 WHERE seq=5`); err != nil {
				t.Fatal(err)
			}
			return d.View(ctx, func(tx *Tx) error { _, err := tx.lastAudit(); return err })
		}, []error{ErrTampered}},
		{"record sealed under another key in a list", func(t *testing.T, path string, d *DB, id string) error {
			foreignRecord(t, path, id)
			return d.View(ctx, func(tx *Tx) error { _, err := tx.List("server"); return err })
		}, []error{sealrow.ErrOpen}},
		{"delete of a row put back to an older version", func(t *testing.T, path string, d *DB, id string) error {
			raw := rawDB(t, path)
			var (
				ver, mt int64
				data    []byte
			)
			if err := raw.QueryRow(`SELECT version,mtime,data FROM records WHERE id=?`, id).Scan(&ver, &mt, &data); err != nil {
				t.Fatal(err)
			}
			put(t, d, "server", id, "b")
			if _, err := raw.Exec(`UPDATE records SET version=?,mtime=?,data=? WHERE id=?`, ver, mt, data, id); err != nil {
				t.Fatal(err)
			}
			return d.Update(ctx, func(tx *Tx) error { return tx.Delete(id) })
		}, []error{ErrTampered}},
		{"SetMeta over a meta seal sealed under another key", func(t *testing.T, path string, d *DB, _ string) error {
			foreignRecord(t, path, metaSealID)
			err := d.Update(ctx, func(tx *Tx) error { return tx.SetMeta("note", "x") })
			if v := rawMetaValue(t, path, "note"); v != "" {
				t.Errorf("the setting was written: %q", v)
			}
			return err
		}, []error{sealrow.ErrOpen}},
		{"key-check record changed while the handle is open", func(t *testing.T, path string, d *DB, _ string) error {
			if _, err := rawDB(t, path).Exec(`UPDATE records SET mtime=mtime+1 WHERE id=?`, keycheckID); err != nil {
				t.Fatal(err)
			}
			return d.View(ctx, func(*Tx) error { return nil })
		}, []error{ErrTampered}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, d, id := auditStore(t)
			err := tt.run(t, path, d, id)
			for _, w := range tt.want {
				if !errors.Is(err, w) {
					t.Errorf("want %v, got %v", w, err)
				}
			}
		})
	}
}

// rawMetaValue reads one setting from the file without the key.
func rawMetaValue(t *testing.T, path, k string) string {
	t.Helper()
	var v string
	if err := rawDB(t, path).QueryRow(`SELECT v FROM meta WHERE k=?`, k).Scan(&v); err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	return v
}

// damageIndex writes b as the generation record's content, at its version.
func damageIndex(t *testing.T, d *DB, b []byte) {
	t.Helper()
	if err := d.Update(ctx, func(tx *Tx) error {
		g, err := tx.generation()
		if err != nil {
			return err
		}
		_, err = tx.write1(generationID, generationType, g, false, b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// A damaged or missing generation index stops every read and write that
// asks it, with ErrTampered, and never reads as an empty index.
func TestIndexDamaged(t *testing.T) {
	headOK := append([]byte("5\n"), make([]byte, 40)...)
	str := func(s string) []byte { return append(binary.AppendUvarint(nil, uint64(len(s))), s...) }
	damages := []struct {
		name string
		b    []byte // nil: the generation record removed
	}{
		{"generation record removed", nil},
		{"shorter than the audit head", append([]byte("5\n"), make([]byte, 39)...)},
		{"an ID longer than the rest", append(slices.Clone(headOK), binary.AppendUvarint(nil, 100)...)},
		{"no version after the type", append(append(slices.Clone(headOK), str("a")...), str("b")...)},
		{"no deletion mark after the version", append(append(append(slices.Clone(headOK), str("a")...), str("b")...), 1)},
	}
	for _, dm := range damages {
		t.Run(dm.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store.db")
			d := open(t, path)
			id := put(t, d, "server", "", "a")
			if dm.b == nil {
				if _, err := rawDB(t, path).Exec(`DELETE FROM records WHERE id=?`, generationID); err != nil {
					t.Fatal(err)
				}
			} else {
				damageIndex(t, d, dm.b)
			}
			if err := d.View(ctx, func(tx *Tx) error { _, err := tx.Get(id); return err }); !errors.Is(err, ErrTampered) {
				t.Errorf("get: %v", err)
			}
		})
	}
	// every way into the index stops on it
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	put(t, d, "server", "", "a")
	damageIndex(t, d, []byte("7\n"))
	steps := []struct {
		name string
		run  func() error
	}{
		{"Generation", func() error { _, err := d.Generation(ctx); return err }},
		{"Audit", func() error { return d.View(ctx, func(tx *Tx) error { _, err := tx.Audit(0, 10); return err }) }},
		{"List of a type with no rows", func() error { return d.View(ctx, func(tx *Tx) error { _, err := tx.List("none"); return err }) }},
		{"Put of a new record", func() error {
			var putErr error // Put's own answer, not the step's
			_ = d.Update(ctx, func(tx *Tx) error { _, putErr = tx.Put("note", "", nil); return putErr })
			return putErr
		}},
	}
	for _, s := range steps {
		if err := s.run(); !errors.Is(err, ErrTampered) {
			t.Errorf("%s: %v", s.name, err)
		}
	}
}

// Verify reads every record: a whole store gives its count, and one row
// rolled back to an old copy stops it with ErrTampered, as a copy that
// does not read back must stop a repair.
func TestVerifyReadsEveryRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	id := put(t, d, "server", "", "protected=false")
	put(t, d, "credential", "", "made-up")
	n, err := d.Verify(ctx)
	if err != nil || n < 2 {
		t.Fatalf("a whole store: %d, %v", n, err)
	}
	raw := rawDB(t, path)
	var (
		ver  int64
		mt   int64
		data []byte
	)
	if err := raw.QueryRow(`SELECT version,mtime,data FROM records WHERE id=?`, id).Scan(&ver, &mt, &data); err != nil {
		t.Fatal(err)
	}
	put(t, d, "server", id, "protected=true")
	if _, err := raw.Exec(`UPDATE records SET version=?,mtime=?,data=? WHERE id=?`, ver, mt, data, id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Verify(ctx); !errors.Is(err, ErrTampered) {
		t.Errorf("a rolled-back row: %v", err)
	}
}
