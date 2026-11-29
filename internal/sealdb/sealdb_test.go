package sealdb

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"

	"github.com/sgnd/komando/internal/sealrow"
)

var ctx = context.Background()

func key(t testing.TB, fill byte) *sealrow.Key {
	t.Helper()
	k, err := sealrow.NewKey(bytes.Repeat([]byte{fill}, sealrow.KeyLen))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// open opens the store at path, made first when it is not there.
func open(t *testing.T, path string) *DB {
	t.Helper()
	openOrCreate := Open
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		openOrCreate = Create
	}
	d, err := openOrCreate(ctx, path, key(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestPutGetListDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	var id string
	err := d.Update(ctx, func(tx *Tx) error {
		r, err := tx.Put("server", "", []byte("web-1"))
		id = r.ID
		if r.Version != 1 {
			t.Fatalf("version %d", r.Version)
		}
		if _, err := tx.Put("server", "", []byte("web-2")); err != nil {
			return err
		}
		_, err2 := tx.Put("secret", "", []byte("pw"))
		return errors.Join(err, err2)
	})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Update(ctx, func(tx *Tx) error {
		r, err := tx.Put("server", id, []byte("web-1b"))
		if r.Version != 2 {
			t.Fatalf("version %d", r.Version)
		}
		if _, err := tx.Put("secret", id, nil); err == nil {
			t.Fatal("type change accepted")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = d.View(ctx, func(tx *Tx) error {
		r, err := tx.Get(id)
		if err != nil || string(r.Data) != "web-1b" {
			t.Fatalf("get %q %v", r.Data, err)
		}
		l, _ := tx.List("server")
		if len(l) != 2 {
			t.Fatalf("list %d", len(l))
		}
		if _, err := tx.Put("server", "", nil); !errors.Is(err, ErrReadOnly) {
			t.Fatalf("put in view: %v", err)
		}
		if _, err := tx.Get("nope"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing: %v", err)
		}
		return nil
	})
	if err := d.Update(ctx, func(tx *Tx) error { return tx.Delete(id) }); err != nil {
		t.Fatal(err)
	}
	_ = d.View(ctx, func(tx *Tx) error {
		r, err := tx.Get(id)
		if err != nil || !r.Deleted || r.Version != 3 || len(r.Data) != 0 {
			t.Fatalf("deleted %+v %v", r, err)
		}
		l, _ := tx.List("server")
		if len(l) != 1 {
			t.Fatalf("list after delete %d", len(l))
		}
		return nil
	})
	if err := d.Update(ctx, func(tx *Tx) error { return tx.Delete("nope") }); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing: %v", err)
	}
}

func TestFileHoldsNoPlainText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	_ = d.Update(ctx, func(tx *Tx) error {
		_, err := tx.Put("server", "", []byte("prod-db.example.com"))
		if err == nil {
			err = tx.AppendAudit([]byte("ran uptime on prod-db.example.com"))
		}
		return err
	})
	d.Close()
	b, _ := os.ReadFile(path)
	if bytes.Contains(b, []byte("prod-db")) {
		t.Fatal("plain name in the file")
	}
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if _, err := os.Stat(path + "-wal"); err == nil {
		t.Fatal("write-ahead log present; want one file")
	}
}

func TestErrorUndoes(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	boom := errors.New("boom")
	err := d.Update(ctx, func(tx *Tx) error {
		if _, err := tx.Put("server", "", []byte("x")); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	func() {
		defer func() { _ = recover() }()
		_ = d.Update(ctx, func(tx *Tx) error {
			_, _ = tx.Put("server", "", []byte("y"))
			panic("p")
		})
	}()
	_ = d.View(ctx, func(tx *Tx) error {
		if l, _ := tx.List("server"); len(l) != 0 {
			t.Fatalf("kept %d", len(l))
		}
		return nil
	})
}

func TestWrongKeyAndSwappedRow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	var a, b string
	_ = d.Update(ctx, func(tx *Tx) error {
		ra, _ := tx.Put("server", "", []byte("a"))
		rb, _ := tx.Put("server", "", []byte("b"))
		a, b = ra.ID, rb.ID
		return nil
	})
	d.Close()

	if _, err := Open(ctx, path, key(t, 2)); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("other key: %v", err)
	}

	// someone with the file swaps the sealed data of two rows
	raw, _ := sql.Open("sqlite", path)
	_, err := raw.Exec(`UPDATE records SET data=(SELECT data FROM records WHERE id=?) WHERE id=?`, b, a)
	raw.Close()
	if err != nil {
		t.Fatal(err)
	}
	d3 := open(t, path)
	err = d3.View(ctx, func(tx *Tx) error { _, err := tx.Get(a); return err })
	if !errors.Is(err, sealrow.ErrOpen) {
		t.Fatalf("swapped row: %v", err)
	}
}

func TestNewerFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	open(t, path).Close()
	raw, _ := sql.Open("sqlite", path)
	_, err := raw.Exec(`UPDATE meta SET v=? WHERE k='format'`, strconv.Itoa(Format+1))
	raw.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrNewerFormat) {
		t.Fatalf("newer: %v", err)
	}
}

func TestAudit(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	_ = d.Update(ctx, func(tx *Tx) error {
		for i := range 5 {
			if err := tx.AppendAudit(fmt.Appendf(nil, "e%d", i)); err != nil {
				return err
			}
		}
		return nil
	})
	_ = d.View(ctx, func(tx *Tx) error {
		rows, err := tx.Audit(0, 3)
		if err != nil || len(rows) != 3 || string(rows[0].Data) != "e0" {
			t.Fatalf("%v %v", rows, err)
		}
		rest, _ := tx.Audit(rows[2].Seq, 10)
		if len(rest) != 2 || string(rest[1].Data) != "e4" {
			t.Fatalf("rest %v", rest)
		}
		if err := tx.AppendAudit(nil); !errors.Is(err, ErrReadOnly) {
			t.Fatalf("audit in view: %v", err)
		}
		return nil
	})
}

func TestBackup(t *testing.T) {
	dir := t.TempDir()
	d := open(t, filepath.Join(dir, "store.db"))
	_ = d.Update(ctx, func(tx *Tx) error { _, err := tx.Put("server", "", []byte("a")); return err })
	dst := filepath.Join(dir, "copy.db")
	if err := d.Backup(ctx, dst); err != nil {
		t.Fatal(err)
	}
	if err := d.Backup(ctx, dst); err == nil {
		t.Fatal("overwrote a backup")
	}
	if fi, _ := os.Stat(dst); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode %v", fi.Mode().Perm())
	}
	c := open(t, dst)
	_ = c.View(ctx, func(tx *Tx) error {
		if l, _ := tx.List("server"); len(l) != 1 || string(l[0].Data) != "a" {
			t.Fatalf("backup holds %v", l)
		}
		return nil
	})
}

// TestUniqueAcrossProcesses runs several processes that each add names
// with a read, check and write inside one write step. Every add must land
// once, with no lost update and no duplicate.
func TestUniqueAcrossProcesses(t *testing.T) {
	if p := os.Getenv("SEALDB_CHILD"); p != "" {
		child(t, p, os.Getenv("SEALDB_NAME"))
		return
	}
	path := filepath.Join(t.TempDir(), "store.db")
	open(t, path).Close()
	const procs, each = 4, 15
	cmds := make([]*exec.Cmd, procs)
	outs := make([]*bytes.Buffer, procs) // each child's output, shown when one fails
	for i := range cmds {
		c := exec.Command(os.Args[0], "-test.run=^TestUniqueAcrossProcesses$", "-test.count=1")
		c.Env = append(os.Environ(), "SEALDB_CHILD="+path, "SEALDB_NAME="+strconv.Itoa(i))
		outs[i] = new(bytes.Buffer)
		c.Stdout, c.Stderr = outs[i], outs[i]
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		cmds[i] = c
	}
	for i, c := range cmds {
		if err := c.Wait(); err != nil {
			t.Fatalf("child %d: %v\n%s", i, err, outs[i])
		}
	}
	d := open(t, path)
	_ = d.View(ctx, func(tx *Tx) error {
		l, err := tx.List("server")
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, r := range l {
			if seen[string(r.Data)] {
				t.Fatalf("duplicate %s", r.Data)
			}
			seen[string(r.Data)] = true
		}
		// each child tries "shared" too: it must exist exactly once
		if len(l) != procs*each+1 || !seen["shared"] {
			t.Fatalf("%d records, want %d", len(l), procs*each+1)
		}
		return nil
	})
}

func child(t *testing.T, path, name string) {
	d := open(t, path)
	add := func(n string) error {
		return d.Update(ctx, func(tx *Tx) error {
			l, err := tx.List("server")
			if err != nil {
				return err
			}
			for _, r := range l {
				if string(r.Data) == n {
					return nil
				}
			}
			_, err = tx.Put("server", "", []byte(n))
			return err
		})
	}
	for i := range 15 {
		if err := add(name + "-" + strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
		if i == 7 {
			if err := add("shared"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestTamperedColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	var id string
	_ = d.Update(ctx, func(tx *Tx) error {
		r, err := tx.Put("server", "", []byte("a"))
		id = r.ID
		for i := range 3 {
			if err == nil {
				err = tx.AppendAudit(fmt.Appendf(nil, "e%d", i))
			}
		}
		return err
	})
	d.Close()
	for _, q := range []string{
		`UPDATE records SET deleted=1 WHERE type='server'`,
		`UPDATE records SET mtime=mtime+1 WHERE type='server'`,
	} {
		raw, _ := sql.Open("sqlite", path)
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
		d := open(t, path)
		err := d.View(ctx, func(tx *Tx) error { _, err := tx.Get(id); return err })
		if !errors.Is(err, ErrTampered) {
			t.Fatalf("%s: %v", q, err)
		}
		d.Close()
		raw.Close()
	}
	// audit: an entry removed from the middle, or its time edited
	for _, q := range []string{`DELETE FROM audit WHERE seq=2`, `UPDATE audit SET time=time+1 WHERE seq=1`} {
		p2 := filepath.Join(t.TempDir(), "a.db")
		d := open(t, p2)
		_ = d.Update(ctx, func(tx *Tx) error {
			for i := range 3 {
				if err := tx.AppendAudit(fmt.Appendf(nil, "e%d", i)); err != nil {
					return err
				}
			}
			return nil
		})
		d.Close()
		raw, _ := sql.Open("sqlite", p2)
		_, _ = raw.Exec(q)
		raw.Close()
		d = open(t, p2)
		err := d.View(ctx, func(tx *Tx) error { _, err := tx.Audit(0, 10); return err })
		if !errors.Is(err, ErrTampered) {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

func TestNestedAndOddPath(t *testing.T) {
	name := "a#b?c%41"
	if runtime.GOOS == "windows" {
		name = "a#b c%41" // a Windows name holds no ?
	}
	dir := filepath.Join(t.TempDir(), name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "store.db")
	// an existing store with a wide mode is narrowed
	made, err := Create(ctx, path, key(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	made.Close()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	d := open(t, path)
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	err = d.Update(ctx, func(tx *Tx) error {
		if _, err := tx.Put("server", "", []byte("a")); err != nil {
			return err
		}
		return d.Backup(ctx, filepath.Join(dir, "inside.db"))
	})
	if !errors.Is(err, ErrNested) {
		t.Fatalf("backup inside a step: %v", err)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Name() != "store.db" {
			t.Fatalf("stray file %s: the path was read as a URI", e.Name())
		}
	}
	copyName := "copy?x.db" // ? would start a URI query if the path were read as one
	if runtime.GOOS == "windows" {
		copyName = "copy#x.db" // Windows refuses ? in a file name
	}
	if err := d.Backup(ctx, filepath.Join(dir, copyName)); err != nil {
		t.Fatal(err)
	}
	c := open(t, filepath.Join(dir, copyName))
	_ = c.View(ctx, func(tx *Tx) error { _, err := tx.List("server"); return err })
}

func TestWrongKeyOnOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	open(t, path).Close()
	if _, err := Open(ctx, path, key(t, 2)); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong key: %v", err)
	}
	raw, _ := sql.Open("sqlite", path)
	_, _ = raw.Exec(`DELETE FROM records WHERE id='keycheck'`)
	raw.Close()
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrTampered) {
		t.Fatalf("keycheck removed: %v", err)
	}
}

func TestMetaAndPeek(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	if _, err := Peek(ctx, path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("peek missing: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("peek made the file")
	}
	d := open(t, path)
	err := d.Update(ctx, func(tx *Tx) error {
		if err := tx.SetMeta("format", "9"); err == nil {
			t.Fatal("format set from outside")
		}
		return tx.SetMeta("key_mode", "keyfile")
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = d.View(ctx, func(tx *Tx) error {
		if v, _ := tx.Meta("key_mode"); v != "keyfile" {
			t.Fatalf("meta %q", v)
		}
		if v, _ := tx.Meta("none"); v != "" {
			t.Fatalf("unset meta %q", v)
		}
		if err := tx.SetMeta("a", "b"); !errors.Is(err, ErrReadOnly) {
			t.Fatalf("set in view: %v", err)
		}
		return nil
	})
	m, err := Peek(ctx, path)
	if err != nil || m["key_mode"] != "keyfile" || m["format"] != strconv.Itoa(Format) {
		t.Fatalf("peek %v %v", m, err)
	}
	// the keycheck is a record, but List of other types never shows it
	_ = d.View(ctx, func(tx *Tx) error {
		if l, _ := tx.List("server"); len(l) != 0 {
			t.Fatalf("list %v", l)
		}
		return nil
	})
}

// Goroutines of one process take turns; only a call from inside a step
// is refused.
func TestConcurrentStepsWait(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := d.Update(ctx, func(tx *Tx) error {
				_, err := tx.Put("server", "", []byte(strconv.Itoa(i)))
				return err
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	_ = d.View(ctx, func(tx *Tx) error {
		if l, _ := tx.List("server"); len(l) != 16 {
			t.Fatalf("%d records", len(l))
		}
		return nil
	})
}

// A step called from inside a step joins it: a read sees the changes so
// far, a write is a savepoint undone alone on its own error and with the
// outer step on the outer's.
func TestNestedSteps(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	count := func() int {
		n := 0
		_ = d.View(ctx, func(tx *Tx) error { l, _ := tx.List("server"); n = len(l); return nil })
		return n
	}
	boom := errors.New("boom")
	err := d.Update(ctx, func(tx *Tx) error {
		if _, err := tx.Put("server", "", []byte("a")); err != nil {
			return err
		}
		if err := d.View(ctx, func(in *Tx) error {
			if l, _ := in.List("server"); len(l) != 1 {
				t.Fatalf("inner read sees %d", len(l))
			}
			return nil
		}); err != nil {
			return err
		}
		// an inner write that fails is undone alone
		if err := d.Update(ctx, func(in *Tx) error {
			_, _ = in.Put("server", "", []byte("b"))
			return boom
		}); !errors.Is(err, boom) {
			t.Fatalf("inner error: %v", err)
		}
		// an inner write that works stays with the outer
		return d.Update(ctx, func(in *Tx) error {
			_, err := in.Put("server", "", []byte("c"))
			return err
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("%d records, want 2 (a and c)", n)
	}
	// the outer step's error undoes the inner writes too
	_ = d.Update(ctx, func(tx *Tx) error {
		_ = d.Update(ctx, func(in *Tx) error { _, err := in.Put("server", "", []byte("d")); return err })
		return boom
	})
	if n := count(); n != 2 {
		t.Fatalf("%d records after an undone step", n)
	}
	// no change inside a read
	err = d.View(ctx, func(tx *Tx) error {
		return d.Update(ctx, func(*Tx) error { return nil })
	})
	if !errors.Is(err, ErrNested) {
		t.Fatalf("write inside read: %v", err)
	}
}

func TestRekey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	var id, gone string
	_ = d.Update(ctx, func(tx *Tx) error {
		r, _ := tx.Put("server", "", []byte("a"))
		g, _ := tx.Put("server", "", []byte("b"))
		id, gone = r.ID, g.ID
		_ = tx.Delete(gone)
		return tx.AppendAudit([]byte("e1"))
	})
	boom := errors.New("boom")
	if err := d.Rekey(ctx, key(t, 2), func(*Tx) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("failed rekey: %v", err)
	}
	if err := d.View(ctx, func(tx *Tx) error { _, err := tx.Get(id); return err }); err != nil {
		t.Fatalf("a failed rekey changed the key: %v", err)
	}
	err := d.Rekey(ctx, key(t, 2), func(tx *Tx) error {
		r, err := tx.Get(id) // the new key is in force inside
		if err != nil || string(r.Data) != "a" {
			t.Fatalf("inside: %q %v", r.Data, err)
		}
		return tx.SetMeta("key_mode", "passphrase")
	})
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("old key still opens: %v", err)
	}
	d2, err := Open(ctx, path, key(t, 2))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	_ = d2.View(ctx, func(tx *Tx) error {
		if r, err := tx.Get(id); err != nil || string(r.Data) != "a" {
			t.Fatalf("record: %v", err)
		}
		if r, err := tx.Get(gone); err != nil || !r.Deleted {
			t.Fatalf("deleted record: %+v %v", r, err)
		}
		if a, err := tx.Audit(0, 10); err != nil || len(a) != 1 || string(a[0].Data) != "e1" {
			t.Fatalf("audit: %v %v", a, err)
		}
		if m, _ := tx.Meta("key_mode"); m != "passphrase" {
			t.Fatalf("meta %q", m)
		}
		return nil
	})
}

// The generation counts write steps that change records or add audit
// entries, a meta change too (its sealed copy is a record), and a step
// counts once however many records (or savepoints) it changes.
func TestGeneration(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	var seen []uint64
	d.OnGeneration = func(n uint64) { seen = append(seen, n) }
	g0, _ := d.Generation(ctx)
	_ = d.Update(ctx, func(tx *Tx) error {
		_, _ = tx.Put("server", "", []byte("a"))
		_, _ = tx.Put("server", "", []byte("b"))
		return d.Update(ctx, func(in *Tx) error { _, err := in.Put("server", "", []byte("c")); return err })
	})
	_ = d.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte("x")) })
	_ = d.Update(ctx, func(tx *Tx) error { return tx.SetMeta("k", "v") })
	_ = d.View(ctx, func(tx *Tx) error { _, _ = tx.List("server"); return nil })
	g1, _ := d.Generation(ctx)
	if g1 != g0+3 || len(seen) != 3 || seen[2] != g1 {
		t.Fatalf("generation %d -> %d, told %v", g0, g1, seen)
	}
	var id string
	_ = d.View(ctx, func(tx *Tx) error { l, _ := tx.List("server"); id = l[0].ID; return nil })
	_ = d.Update(ctx, func(tx *Tx) error { return tx.Delete(id) })
	if g2, _ := d.Generation(ctx); g2 != g1+1 {
		t.Fatalf("a delete did not count: %d", g2)
	}
	// a failed step does not count
	_ = d.Update(ctx, func(tx *Tx) error { _, _ = tx.Put("server", "", nil); return errors.New("no") })
	if g3, _ := d.Generation(ctx); g3 != g1+1 {
		t.Fatalf("a failed step counted: %d", g3)
	}
}

// Open never makes a store: a missing file stays missing, an empty one
// stays empty. Only Create makes one, and never over a file.
func TestOpenNeverCreates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.db")
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing store: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("Open made a file: %v", err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrNotStore) {
		t.Fatalf("an empty file: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() != 0 {
		t.Fatalf("Open wrote into an empty file: %v", err)
	}
	if _, err := Create(ctx, path, key(t, 1)); !errors.Is(err, os.ErrExist) {
		t.Fatalf("Create over a file: %v", err)
	}
	os.Remove(path)
	d, err := Create(ctx, path, key(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	d = open(t, path)
	if _, err := d.Generation(ctx); err != nil {
		t.Fatal(err)
	}
}

// StopWrites stops writes, never reads; CloseIdle closes only a handle
// with no step running, and every later step gets its error; a closed
// handle's step gets ErrClosed, never a raw database error.
func TestStopWritesAndCloseIdle(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	stop := errors.New("stopped")
	d.StopWrites(stop)
	if err := d.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte("x")) }); !errors.Is(err, stop) {
		t.Fatalf("a write: %v", err)
	}
	if _, err := d.Generation(ctx); err != nil {
		t.Fatalf("a read: %v", err)
	}
	gone := errors.New("gone")
	inStep, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() { done <- d.View(ctx, func(*Tx) error { close(inStep); <-release; return nil }) }()
	<-inStep
	if d.CloseIdle(gone) {
		t.Fatal("closed with a step running")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !d.CloseIdle(gone) {
		t.Fatal("an idle handle was not closed")
	}
	if _, err := d.Generation(ctx); !errors.Is(err, gone) {
		t.Fatalf("a read after CloseIdle: %v", err)
	}
	d2 := open(t, filepath.Join(t.TempDir(), "store.db"))
	d2.Close()
	if _, err := d2.Generation(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("a read after Close: %v", err)
	}
}

// Open refuses what it cannot check: no key, a store whose key-check
// record is gone; a broken table is a database error, not tampering.
func TestOpenRefusals(t *testing.T) {
	dir := t.TempDir()
	for name, openFn := range map[string]func(context.Context, string, *sealrow.Key) (*DB, error){
		"Open": Open, "OpenReadOnly": OpenReadOnly, "Create": Create,
	} {
		path := filepath.Join(dir, name+".db")
		if name != "Create" {
			open(t, path).Close()
		}
		if _, err := openFn(ctx, path, nil); err == nil {
			t.Errorf("%s without a key", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "Create.db")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Create without a key made the file: %v", err)
	}
	t.Run("every record removed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "store.db")
		open(t, path).Close()
		if _, err := rawDB(t, path).Exec(`DELETE FROM records`); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrTampered) {
			t.Fatalf("got %v, want ErrTampered", err)
		}
	})
	t.Run("meta seal sealed under another key", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "store.db")
		open(t, path).Close()
		foreignRecord(t, path, metaSealID)
		if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, sealrow.ErrOpen) {
			t.Fatalf("got %v, want the meta seal refused as not opening", err)
		}
	})
	t.Run("a record of another type under the meta seal's ID", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "store.db")
		SealNewStores = false
		d := open(t, path)
		SealNewStores = true
		if err := d.Update(ctx, func(tx *Tx) error {
			b, err := tx.metaText()
			if err == nil {
				_, err = tx.Put("note", metaSealID, b) // the right text, the wrong type
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		d.Close()
		if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrMetaTampered) {
			t.Fatalf("got %v, want ErrMetaTampered", err)
		}
	})
	t.Run("records table without its columns", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "store.db")
		open(t, path).Close()
		if _, err := rawDB(t, path).Exec(`DROP TABLE records; CREATE TABLE records(id TEXT)`); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, path, key(t, 1)); err == nil || errors.Is(err, ErrTampered) {
			t.Fatalf("got %v, want a database error", err)
		}
	})
}

// OpenReadOnly reads, refuses every write, and changes nothing on disk;
// a missing store is os.ErrNotExist and is not made.
func TestOpenReadOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.db")
	d := open(t, path)
	id := put(t, d, "server", "", "a")
	d.Close()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := OpenReadOnly(ctx, path, key(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.View(ctx, func(tx *Tx) error {
		rec, err := tx.Get(id)
		if err == nil && string(rec.Data) != "a" {
			err = errors.New("read " + string(rec.Data))
		}
		return err
	}); err != nil {
		t.Errorf("a read: %v", err)
	}
	if err := r.Update(ctx, func(tx *Tx) error { _, err := tx.Put("server", "", []byte("b")); return err }); err == nil {
		t.Error("a write through a read-only handle")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("the file changed")
	}
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v, want it left at 0644", fi.Mode().Perm())
	}
	missing := filepath.Join(dir, "missing.db")
	if _, err := OpenReadOnly(ctx, missing, key(t, 1)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing store: %v", err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("OpenReadOnly made a file: %v", err)
	}
	t.Run("a folder that cannot be searched", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("folder modes do not stop this user here")
		}
		locked := filepath.Join(t.TempDir(), "locked")
		if err := os.Mkdir(locked, 0o700); err != nil {
			t.Fatal(err)
		}
		open(t, filepath.Join(locked, "store.db")).Close()
		if err := os.Chmod(locked, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
		if _, err := OpenReadOnly(ctx, filepath.Join(locked, "store.db"), key(t, 1)); !errors.Is(err, os.ErrPermission) {
			t.Errorf("got %v, want the permission error", err)
		}
	})
}

// A change inside a read step is ErrReadOnly and changes nothing.
func TestReadOnlyStepsRefuse(t *testing.T) {
	path, d, p := policyStore(t)
	gen, err := d.Generation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, step := range map[string]func(*Tx) error{
		"Put":         func(tx *Tx) error { _, err := tx.Put("note", "", nil); return err },
		"Delete":      func(tx *Tx) error { return tx.Delete("n1") },
		"AppendAudit": func(tx *Tx) error { return tx.AppendAudit(nil) },
		"SetMeta":     func(tx *Tx) error { return tx.SetMeta("note", "x") },
		"SealMeta":    func(tx *Tx) error { return tx.SealMeta() },
		"SealPolicy":  func(tx *Tx) error { return tx.SealPolicy(p) },
	} {
		if err := d.View(ctx, step); !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s in a read step: %v", name, err)
		}
	}
	if g, err := d.Generation(ctx); err != nil || g != gen {
		t.Errorf("generation %d, want %d (%v)", g, gen, err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("a read step changed the file")
	}
	// a store without the sealed meta copy: SetMeta seals nothing after
	// its write, so only its own check stops it
	SealNewStores = false
	o := open(t, filepath.Join(t.TempDir(), "store.db"))
	SealNewStores = true
	if err := o.View(ctx, func(tx *Tx) error { return tx.SetMeta("note", "x") }); !errors.Is(err, ErrReadOnly) {
		t.Errorf("SetMeta in a read step of an unsealed store: %v", err)
	}
	if err := o.View(ctx, func(tx *Tx) error {
		v, err := tx.Meta("note")
		if err == nil && v != "" {
			err = errors.New("set to " + v)
		}
		return err
	}); err != nil {
		t.Error(err)
	}
}

// Backup never writes over a file, reports a missing folder as such, and
// a closed store makes no copy.
func TestBackupRefusals(t *testing.T) {
	dir := t.TempDir()
	d := open(t, filepath.Join(dir, "store.db"))
	there := filepath.Join(dir, "there")
	if err := os.WriteFile(there, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Backup(ctx, there); err == nil {
		t.Error("a backup onto a file")
	}
	if b, _ := os.ReadFile(there); string(b) != "keep me" {
		t.Errorf("the file holds %q", b)
	}
	if err := d.Backup(ctx, filepath.Join(dir, "no", "copy.db")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a backup into a missing folder: %v", err)
	}
	// a copy that cannot be flushed to disk is not kept
	saved := syncOpened
	syncOpened = func(f *os.File) error {
		if filepath.Base(f.Name()) == "unsynced.db" {
			return errBoom
		}
		return saved(f)
	}
	unsynced := filepath.Join(dir, "unsynced.db")
	err := d.Backup(ctx, unsynced)
	syncOpened = saved
	if !errors.Is(err, errBoom) {
		t.Errorf("a backup that could not be flushed: %v", err)
	}
	if _, err := os.Stat(unsynced); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the unflushed copy was kept: %v", err)
	}
	d.Close()
	dst := filepath.Join(dir, "copy.db")
	if err := d.Backup(ctx, dst); !errors.Is(err, ErrClosed) {
		t.Errorf("a backup of a closed store: %v", err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a closed store left a file: %v", err)
	}
}

// Peek and RollBack read a store without its key; neither makes a file,
// and a file that is not a store is an error.
func TestPeekRollBackErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.db")
	open(t, path).Close()
	junk := filepath.Join(dir, "junk.db")
	if err := os.WriteFile(junk, bytes.Repeat([]byte("not a store "), 100), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.db")
	if _, err := Peek(ctx, junk); err == nil {
		t.Error("Peek read a file that is not a store")
	}
	if err := RollBack(ctx, path); err != nil {
		t.Errorf("RollBack of a store: %v", err)
	}
	if err := RollBack(ctx, junk); err == nil {
		t.Error("RollBack read a file that is not a store")
	}
	if err := RollBack(ctx, missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("RollBack of a missing store: %v", err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("RollBack made a file: %v", err)
	}
	d, err := Open(ctx, path, key(t, 1))
	if err != nil {
		t.Fatalf("the store after RollBack: %v", err)
	}
	// Windows cannot remove the temp folder while the store is open.
	d.Close()
}

// A setting that is not there reads as empty, with no error.
func TestMetaNotSet(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	if err := d.View(ctx, func(tx *Tx) error {
		v, err := tx.Meta("not-set")
		if err == nil && v != "" {
			err = errors.New("value " + v)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// The rules of a step called from inside another one.
func TestNestedStepRules(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	t.Run("a read inside a read", func(t *testing.T) {
		err := d.View(ctx, func(*Tx) error {
			return d.View(ctx, func(in *Tx) error { _, err := in.List("server"); return err })
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a read inside a write cannot write", func(t *testing.T) {
		err := d.Update(ctx, func(*Tx) error {
			return d.View(ctx, func(in *Tx) error { _, err := in.Put("server", "", nil); return err })
		})
		if !errors.Is(err, ErrReadOnly) {
			t.Fatalf("got %v, want ErrReadOnly", err)
		}
	})
	t.Run("a kept inner write is in the index", func(t *testing.T) {
		var id string
		err := d.Update(ctx, func(*Tx) error {
			return d.Update(ctx, func(in *Tx) error {
				r, err := in.Put("server", "", []byte("inner"))
				id = r.ID
				return err
			})
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.View(ctx, func(tx *Tx) error { _, err := tx.Get(id); return err }); err != nil {
			t.Fatalf("the inner write after the step: %v", err)
		}
	})
	t.Run("writes stopped inside a step", func(t *testing.T) {
		o := open(t, filepath.Join(t.TempDir(), "store.db"))
		stop := errors.New("stopped")
		err := o.Update(ctx, func(*Tx) error {
			o.StopWrites(stop)
			return o.Update(ctx, func(*Tx) error { return nil })
		})
		if !errors.Is(err, stop) {
			t.Fatalf("got %v, want the stop error", err)
		}
	})
}
