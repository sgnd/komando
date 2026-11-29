package sealdb

import (
	"context"
	"errors"
	"testing"
)

// A context that ends inside a step (the person stops komando): each call
// that reads or writes the file returns the context's error, never a
// result as if it had worked, and never ErrTampered.
func TestStepErrorsOnCancel(t *testing.T) {
	_, d, p := policyStore(t)
	ended, cancel := context.WithCancel(ctx)
	cancel()
	check := func(t *testing.T, got error) {
		t.Helper()
		if !errors.Is(got, context.Canceled) || errors.Is(got, ErrTampered) {
			t.Errorf("got %v, want the context's error", got)
		}
	}
	tests := []struct {
		name  string
		write bool
		call  func(tx *Tx) error
	}{
		{"read the chain head", false, func(tx *Tx) error { _, err := tx.lastAudit(); return err }},
		{"append an audit entry", true, func(tx *Tx) error { return tx.AppendAudit(nil) }},
		{"read the audit log", false, func(tx *Tx) error { _, err := tx.Audit(0, 10); return err }},
		{"read the index", false, func(tx *Tx) error { tx.ix = &ixState{}; _, err := tx.index(); return err }},
		{"make the index from the rows", false, func(tx *Tx) error { return tx.indexFromRows(&ixState{}) }},
		{"read the meta table", false, func(tx *Tx) error { _, err := tx.metaText(); return err }},
		{"list the record IDs", false, func(tx *Tx) error { _, err := tx.recordIDs(); return err }},
		{"list the safety rows", false, func(tx *Tx) error { _, err := p.rows(tx); return err }},
		{"check the policy", false, func(tx *Tx) error { _, err := p.check(tx); return err }},
		{"read a record", false, func(tx *Tx) error { _, err := tx.Get("s1"); return err }},
		{"list a type", false, func(tx *Tx) error { _, err := tx.List("server"); return err }},
		{"delete a record", true, func(tx *Tx) error { return tx.Delete("s2") }},
		{"put a new record", true, func(tx *Tx) error { _, err := tx.Put("note", "", nil); return err }},
		{"put over a record", true, func(tx *Tx) error { _, err := tx.Put("server", "s1", []byte("x")); return err }},
		{"seal every row again", true, func(tx *Tx) error { return tx.resealAll(tx.key, key(t, 2)) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			step := d.View
			if tc.write {
				step = d.Update
			}
			var got error
			// the step's own end may fail too; only the call is judged
			_ = step(ctx, func(tx *Tx) error {
				if _, err := tx.index(); err != nil { // loaded before the context ends
					return err
				}
				tx.ctx = ended
				got = tc.call(tx)
				return nil
			})
			check(t, got)
		})
	}
	t.Run("a nested write cannot open its savepoint", func(t *testing.T) {
		ran := false
		var got error
		_ = d.Update(ctx, func(tx *Tx) error {
			tx.ctx = ended
			got = d.Update(ctx, func(*Tx) error { ran = true; return nil })
			return nil
		})
		check(t, got)
		if ran {
			t.Error("the nested write ran without its savepoint")
		}
	})
	t.Run("a nested write cannot release its savepoint", func(t *testing.T) {
		var got error
		_ = d.Update(ctx, func(*Tx) error {
			got = d.Update(ctx, func(in *Tx) error { in.ctx = ended; return nil })
			return nil
		})
		check(t, got)
	})
}
