package sealdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/sealrow"
)

// testPolicy covers a "server" row's mark ("NAME MARK"; no mark, nothing
// covered) and a "pin" row whole.
func testPolicy(t *testing.T, fill byte) *Policy {
	t.Helper()
	p, err := NewPolicy(bytes.Repeat([]byte{fill}, 32), map[string]Part{
		"server": func(b []byte) ([]byte, string, error) {
			name, mark, _ := strings.Cut(string(b), " ")
			if mark == "" {
				return nil, name, nil
			}
			return []byte(mark), name, nil
		},
		"pin": Whole,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// policyStore is a store with a protected server, a plain one, a pin and a
// note, its safety rows under p's MAC, and d checking them.
func policyStore(t *testing.T) (path string, d *DB, p *Policy) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "store.db")
	d = open(t, path)
	p = testPolicy(t, 5)
	err := d.Update(ctx, func(tx *Tx) error {
		for _, r := range [][3]string{{"server", "s1", "web-1 protected"}, {"server", "s2", "web-2"}, {"pin", "p1", "web-1 AAAA"}, {"note", "n1", "hello"}} {
			if _, err := tx.Put(r[0], r[1], []byte(r[2])); err != nil {
				return err
			}
		}
		return tx.SealPolicy(p)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	return path, d, p
}

// rowKeyHandle opens the store as a process given only the row key would:
// it seals rows, but has no policy key.
func rowKeyHandle(t *testing.T, path string) *DB {
	t.Helper()
	o, err := Open(ctx, path, key(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close() })
	return o
}

func rowKeyPut(t *testing.T, path, typ, id, data string) {
	t.Helper()
	err := rowKeyHandle(t, path).Update(ctx, func(tx *Tx) error {
		_, err := tx.Put(typ, id, []byte(data))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPolicyMissing(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "store.db"))
	err := d.SetPolicy(ctx, testPolicy(t, 5))
	if !errors.Is(err, ErrPolicyMissing) || !errors.Is(err, ErrTampered) {
		t.Fatalf("a store without its MAC: %v", err)
	}
}

// A safety row changed with the row key alone stops the next step, which
// names the row.
func TestPolicyTamperRefused(t *testing.T) {
	for _, tc := range []struct {
		name, typ, id, change, label string
		do                           func(t *testing.T, path string)
	}{
		{"mark removed", "server", "s1", "removed", "web-1", func(t *testing.T, path string) { rowKeyPut(t, path, "server", "s1", "web-1") }},
		{"mark added", "server", "s2", "added", "web-2", func(t *testing.T, path string) { rowKeyPut(t, path, "server", "s2", "web-2 protected") }},
		{"marked row added", "server", "s3", "added", "web-3", func(t *testing.T, path string) { rowKeyPut(t, path, "server", "s3", "web-3 protected") }},
		{"pin changed", "pin", "p1", "changed", "", func(t *testing.T, path string) { rowKeyPut(t, path, "pin", "p1", "web-1 BBBB") }},
		{"pin gone", "pin", "p1", "removed", "", func(t *testing.T, path string) {
			err := rowKeyHandle(t, path).Update(ctx, func(tx *Tx) error { return tx.Delete("p1") })
			if err != nil {
				t.Fatal(err)
			}
		}},
		{"MAC from another key", policyType, policyID, "", "", func(t *testing.T, path string) {
			err := rowKeyHandle(t, path).Update(ctx, func(tx *Tx) error { return tx.SealPolicy(testPolicy(t, 6)) })
			if err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, d, _ := policyStore(t)
			tc.do(t, path)
			var pe *PolicyError
			err := d.View(ctx, func(*Tx) error { return nil })
			if !errors.As(err, &pe) || !errors.Is(err, ErrTampered) {
				t.Fatalf("got %v, want a PolicyError", err)
			}
			if pe.Type != tc.typ || pe.ID != tc.id || pe.Change != tc.change || pe.Label != tc.label {
				t.Errorf("got %+v, want %s %s %q %q", *pe, tc.typ, tc.id, tc.change, tc.label)
			}
			if err := d.Update(ctx, func(*Tx) error { return nil }); !errors.As(err, &pe) {
				t.Errorf("a write step went on: %v", err)
			}
		})
	}
}

// A stripped MAC is missing, never made again by a later step.
func TestPolicyStripped(t *testing.T) {
	path, d, _ := policyStore(t)
	err := rowKeyHandle(t, path).Update(ctx, func(tx *Tx) error { return tx.Delete(policyID) })
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Update(ctx, func(*Tx) error { return nil }); !errors.Is(err, ErrPolicyMissing) {
		t.Fatalf("got %v, want ErrPolicyMissing", err)
	}
}

// Rows and parts the MAC does not cover change freely.
func TestPolicyOtherRowsFree(t *testing.T) {
	path, d, _ := policyStore(t)
	rowKeyPut(t, path, "note", "n1", "bye")
	rowKeyPut(t, path, "server", "s2", "web-2b")
	if err := d.View(ctx, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// A write step through the store's own handle keeps the MAC: the next
// handle with the policy opens it, one without changes it unseen no more.
func TestPolicyLegitWrite(t *testing.T) {
	path, d, p := policyStore(t)
	var before uint64
	_ = d.View(ctx, func(tx *Tx) error {
		r, err := tx.Get(policyID)
		before = r.Version
		return err
	})
	err := d.Update(ctx, func(tx *Tx) error {
		if _, err := tx.Put("server", "s2", []byte("web-2 protected")); err != nil {
			return err
		}
		return tx.Delete("p1")
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = d.View(ctx, func(tx *Tx) error {
		r, err := tx.Get(policyID)
		if err != nil || r.Version != before+1 {
			t.Errorf("MAC record version %d, want %d (%v)", r.Version, before+1, err)
		}
		return nil
	})
	d.Close()
	d2 := rowKeyHandle(t, path)
	if err := d2.SetPolicy(ctx, p); err != nil {
		t.Fatalf("after a legit write: %v", err)
	}
	// a write that touches no safety row leaves the MAC record alone
	if err := d2.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte("x")) }); err != nil {
		t.Fatal(err)
	}
	_ = d2.View(ctx, func(tx *Tx) error {
		if r, _ := tx.Get(policyID); r.Version != before+1 {
			t.Errorf("an audit entry rewrote the MAC (version %d)", r.Version)
		}
		return nil
	})
}

// Upgrade moves a format-1 store to this format: rows under the new key,
// the MAC written once.
func TestUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	CreateFormat = 1 // as an older komando made it
	d := open(t, path)
	CreateFormat = Format
	err := d.Update(ctx, func(tx *Tx) error {
		_, err := tx.Put("server", "s1", []byte("web-1 protected"))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	p := testPolicy(t, 5)
	if err := d.Upgrade(ctx, key(t, 2), p); err != nil {
		t.Fatal(err)
	}
	if m, _ := Peek(ctx, path); m["format"] != "2" {
		t.Errorf("format %q after the upgrade", m["format"])
	}
	if err := d.Upgrade(ctx, key(t, 2), p); err == nil {
		t.Error("a second upgrade ran")
	}
	d.Close()
	if _, err := Open(ctx, path, key(t, 1)); !errors.Is(err, ErrWrongKey) {
		t.Errorf("the old row key still opens it: %v", err)
	}
	d2, err := Open(ctx, path, key(t, 2))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if err := d2.SetPolicy(ctx, p); err != nil {
		t.Fatalf("the upgraded store's MAC: %v", err)
	}
	_ = d2.View(ctx, func(tx *Tx) error {
		if r, err := tx.Get("s1"); err != nil || string(r.Data) != "web-1 protected" {
			t.Errorf("row after the upgrade: %q %v", r.Data, err)
		}
		return nil
	})
}

// Rekey with a new policy key: the MAC is written under it in the same
// step, and the old policy key no longer matches.
func TestRekeyNewPolicy(t *testing.T) {
	path, d, p := policyStore(t)
	p2 := testPolicy(t, 6)
	if err := d.Rekey(ctx, key(t, 2), func(tx *Tx) error { return tx.SealPolicy(p2) }); err != nil {
		t.Fatal(err)
	}
	if err := d.View(ctx, func(*Tx) error { return nil }); err != nil {
		t.Fatalf("after the rekey: %v", err)
	}
	d.Close()
	o, err := Open(ctx, path, key(t, 2))
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	var pe *PolicyError
	if err := o.SetPolicy(ctx, p); !errors.As(err, &pe) || pe.Type != policyType {
		t.Errorf("the old policy key: %v", err)
	}
	if err := o.SetPolicy(ctx, p2); err != nil {
		t.Errorf("the new policy key: %v", err)
	}
}

// formatOneStore is a store as an older komando made it (format 1) with
// one protected server, s1.
func formatOneStore(t *testing.T) (string, *DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.db")
	CreateFormat = 1
	d := open(t, path)
	CreateFormat = Format
	put(t, d, "server", "s1", "web-1 protected")
	return path, d
}

// Upgrade refuses without its key and policy, and over a row the old key
// does not open; the handle keeps the key that opens the store, before
// and after, whether the upgrade ran or not.
func TestUpgradeRefusals(t *testing.T) {
	p := testPolicy(t, 5)
	read := func(d *DB) error { return d.View(ctx, func(tx *Tx) error { _, err := tx.Get("s1"); return err }) }
	t.Run("no row key or no policy", func(t *testing.T) {
		path, d := formatOneStore(t)
		if err := d.Upgrade(ctx, nil, p); err == nil {
			t.Error("an upgrade without a row key ran")
		}
		if err := d.Upgrade(ctx, key(t, 2), nil); err == nil {
			t.Error("an upgrade without a policy ran")
		}
		if f := formatOf(t, path); f != "1" {
			t.Errorf("format %s", f)
		}
	})
	t.Run("a record the old key does not open", func(t *testing.T) {
		path, d := formatOneStore(t)
		bad := put(t, d, "note", "", "x")
		was := foreignRecord(t, path, bad)
		err := d.Upgrade(ctx, key(t, 2), p)
		if !errors.Is(err, sealrow.ErrOpen) || !strings.Contains(err.Error(), "record "+bad) {
			t.Fatalf("upgrade: %v", err)
		}
		if f := formatOf(t, path); f != "1" {
			t.Errorf("format %s", f)
		}
		if !bytes.Equal(was, rawBytes(t, path, `SELECT data FROM records WHERE id=?`, bad)) {
			t.Error("the damaged record was sealed again")
		}
		if err := read(d); err != nil {
			t.Errorf("the handle after a refused upgrade: %v", err)
		}
	})
	t.Run("the meta table changed after the handle opened", func(t *testing.T) {
		path, d := formatOneStore(t)
		rawMeta(t, path, `INSERT INTO meta(k,v) VALUES('note','x')`)
		s1 := rawBytes(t, path, `SELECT data FROM records WHERE id='s1'`)
		if err := d.Upgrade(ctx, key(t, 2), p); !errors.Is(err, ErrMetaTampered) {
			t.Fatalf("got %v, want ErrMetaTampered", err)
		}
		if f := formatOf(t, path); f != "1" {
			t.Errorf("format %s", f)
		}
		if !bytes.Equal(s1, rawBytes(t, path, `SELECT data FROM records WHERE id='s1'`)) {
			t.Error("a record was sealed again")
		}
	})
	t.Run("a failed upgrade keeps the old key", func(t *testing.T) {
		_, d, _ := policyStore(t) // not format 1
		if err := d.Upgrade(ctx, key(t, 2), p); err == nil {
			t.Fatal("upgraded a store not of format 1")
		}
		if err := read(d); err != nil {
			t.Errorf("the handle after a failed upgrade: %v", err)
		}
	})
	t.Run("a kept upgrade swaps the key", func(t *testing.T) {
		_, d := formatOneStore(t)
		if err := d.Upgrade(ctx, key(t, 2), p); err != nil {
			t.Fatal(err)
		}
		if err := read(d); err != nil {
			t.Errorf("the handle after the upgrade: %v", err)
		}
	})
}

// A store without the sealed copy of its meta table gets none from an
// upgrade: only a person carries it over (SealMeta).
func TestUpgradeMakesNoMetaSeal(t *testing.T) {
	SealNewStores = false
	_, d := formatOneStore(t)
	SealNewStores = true
	if err := d.Upgrade(ctx, key(t, 2), testPolicy(t, 5)); err != nil {
		t.Fatal(err)
	}
	if have, err := d.MetaSealed(ctx); err != nil || have {
		t.Fatalf("meta sealed %v, %v", have, err)
	}
}

func TestNewPolicyKeyLength(t *testing.T) {
	for _, n := range []int{0, 31, 33} {
		if _, err := NewPolicy(make([]byte, n), nil); err == nil {
			t.Errorf("a %d-byte policy key was taken", n)
		}
	}
	if _, err := NewPolicy(make([]byte, 32), nil); err != nil {
		t.Errorf("a 32-byte policy key: %v", err)
	}
}

func TestPolicyErrorText(t *testing.T) {
	for _, tc := range []struct {
		e    PolicyError
		want string
	}{
		{PolicyError{Type: policyType, ID: policyID}, "sealdb: the safety rows' policy MAC does not match the policy key"},
		{PolicyError{Type: "pin", ID: "p1", Change: "removed"}, "sealdb: safety row pin p1 was removed without the policy key"},
		{PolicyError{Type: "server", ID: "s1", Label: "web-1", Change: "changed", More: 2},
			"sealdb: safety row server s1 (web-1) was changed without the policy key, and 2 more"},
	} {
		if got := tc.e.Error(); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

// A MAC record whose list is cut short is refused, even with a MAC that
// matches it.
func TestPolicyRowDecode(t *testing.T) {
	str := func(s string) []byte { return append(binary.AppendUvarint(nil, uint64(len(s))), s...) }
	for _, tc := range []struct {
		name string
		list []byte
	}{
		{"a name longer than the rest", binary.AppendUvarint(nil, 50)},
		{"a sum shorter than a hash", append(append(str("server"), str("s1")...), make([]byte, 31)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, d, p := policyStore(t)
			if err := d.Update(ctx, func(tx *Tx) error {
				_, err := tx.Put(policyType, policyID, append(append([]byte{policyFormat}, p.tag(tc.list)...), tc.list...))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			var pe *PolicyError
			if err := d.View(ctx, func(*Tx) error { return nil }); !errors.As(err, &pe) || pe.Type != policyType {
				t.Fatalf("got %v, want the MAC record refused", err)
			}
		})
	}
}

// A part that cannot read a safety row stops the check with its error.
func TestPolicyPartError(t *testing.T) {
	path, d, _ := policyStore(t)
	d.Close()
	p, err := NewPolicy(bytes.Repeat([]byte{5}, 32), map[string]Part{
		"server": func([]byte) ([]byte, string, error) { return nil, "", errBoom },
		"pin":    Whole,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rowKeyHandle(t, path).SetPolicy(ctx, p); !errors.Is(err, errBoom) {
		t.Fatalf("got %v, want the part's error", err)
	}
}

// Two rows changed at once: the error names the first, by type and ID,
// and counts the other.
func TestPolicyTwoChanges(t *testing.T) {
	path, d, _ := policyStore(t)
	rowKeyPut(t, path, "server", "s1", "web-1")
	rowKeyPut(t, path, "pin", "p1", "web-1 BBBB")
	var pe *PolicyError
	if err := d.View(ctx, func(*Tx) error { return nil }); !errors.As(err, &pe) {
		t.Fatalf("got %v", err)
	}
	if pe.Type != "pin" || pe.ID != "p1" || pe.More != 1 {
		t.Errorf("got %+v, want pin p1 and 1 more", *pe)
	}
}

// A write that touches a safety row but leaves what the MAC covers as it
// was does not write the MAC again.
func TestPolicyUnchangedNotRewritten(t *testing.T) {
	path, d, _ := policyStore(t)
	version := func() uint64 {
		var v uint64
		if err := rawDB(t, path).QueryRow(`SELECT version FROM records WHERE id=?`, policyID).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := version()
	put(t, d, "server", "s2", "web-2b") // no mark before or after
	if v := version(); v != before {
		t.Errorf("MAC record version %d, want %d", v, before)
	}
}

// SetPolicy makes the handle check the rows from then on.
func TestSetPolicyChecksLaterSteps(t *testing.T) {
	path, d, p := policyStore(t)
	d.Close()
	o := rowKeyHandle(t, path)
	if err := o.SetPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	rowKeyPut(t, path, "server", "s1", "web-1")
	var pe *PolicyError
	if err := o.View(ctx, func(*Tx) error { return nil }); !errors.As(err, &pe) {
		t.Fatalf("a changed safety row after SetPolicy: %v", err)
	}
}

// A write whose safety row the policy cannot read fails, and nothing of it
// is kept.
func TestPolicyKeepFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	d := open(t, path)
	p, err := NewPolicy(bytes.Repeat([]byte{5}, 32), map[string]Part{
		"server": func(b []byte) ([]byte, string, error) {
			if string(b) == "bad" {
				return nil, "", errBoom
			}
			return b, "", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Update(ctx, func(tx *Tx) error {
		if _, err := tx.Put("server", "s1", []byte("ok")); err != nil {
			return err
		}
		return tx.SealPolicy(p)
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Update(ctx, func(tx *Tx) error { _, err := tx.Put("server", "s1", []byte("bad")); return err }); !errors.Is(err, errBoom) {
		t.Fatalf("got %v, want the part's error", err)
	}
	if err := rowKeyHandle(t, path).View(ctx, func(tx *Tx) error {
		r, err := tx.Get("s1")
		if err == nil && string(r.Data) != "ok" {
			err = errors.New("kept: " + string(r.Data))
		}
		return err
	}); err != nil {
		t.Error(err)
	}
}

// KeyCurrent is the empty step a handle's reuse is checked with: it answers
// ErrKeyChanged as a step does, scans no policy rows, and leaves the policy
// to the steps that read (the next View still refuses a changed safety row).
func TestKeyCurrentChecksTheKeyAndNotThePolicy(t *testing.T) {
	path, d, _ := policyStore(t)
	scans := PolicyScans()
	if err := d.KeyCurrent(ctx); err != nil {
		t.Fatal(err)
	}
	if n := PolicyScans() - scans; n != 0 {
		t.Errorf("KeyCurrent scanned the policy %d times", n)
	}
	scans = PolicyScans()
	if err := d.View(ctx, func(*Tx) error { return nil }); err != nil || PolicyScans()-scans != 1 {
		t.Errorf("a View: %v, scans %d, want 1", err, PolicyScans()-scans)
	}
	// a changed safety row: KeyCurrent does not see it, the next step does
	rowKeyPut(t, path, "server", "s1", "web-1")
	if err := d.KeyCurrent(ctx); err != nil {
		t.Errorf("KeyCurrent: %v", err)
	}
	var pe *PolicyError
	if err := d.View(ctx, func(*Tx) error { return nil }); !errors.As(err, &pe) {
		t.Errorf("a View after the change: %v", err)
	}
	// a key another handle changed
	path2 := filepath.Join(t.TempDir(), "store.db")
	a, b := open(t, path2), open(t, path2)
	if err := a.Rekey(ctx, key(t, 2), nil); err != nil {
		t.Fatal(err)
	}
	if err := b.KeyCurrent(ctx); !errors.Is(err, ErrKeyChanged) {
		t.Errorf("KeyCurrent after a rekey: %v", err)
	}
}

// Steps counts the steps of this process (a View, an Update, and the key-only step),
// PolicyScans the ones that scanned the policy rows: a benchmark and a test keep one
// command's passes to the ones it needs.
func TestStepsAndPolicyScansCountTheStepsOfThisProcess(t *testing.T) {
	_, d, _ := policyStore(t)
	steps, scans := Steps(), PolicyScans()
	if err := d.View(ctx, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if Steps()-steps != 1 || PolicyScans()-scans != 1 {
		t.Errorf("a View: %d steps, %d scans, want 1 and 1", Steps()-steps, PolicyScans()-scans)
	}
	if err := d.Update(ctx, func(tx *Tx) error { return tx.AppendAudit([]byte("counted")) }); err != nil {
		t.Fatal(err)
	}
	if Steps()-steps != 2 || PolicyScans()-scans != 2 {
		t.Errorf("a View and an Update: %d steps, %d scans, want 2 and 2", Steps()-steps, PolicyScans()-scans)
	}
	if err := d.KeyCurrent(ctx); err != nil {
		t.Fatal(err)
	}
	if Steps()-steps != 3 || PolicyScans()-scans != 2 {
		t.Errorf("and KeyCurrent: %d steps, %d scans, want 3 and 2", Steps()-steps, PolicyScans()-scans)
	}
}
