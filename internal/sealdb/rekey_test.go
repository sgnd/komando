package sealdb

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/sealrow"
)

// Rekey refuses a store it cannot carry whole: a row the old key does not
// open stops it, and nothing is sealed again, so the old key still opens
// every other row and the damaged row keeps its bytes (never an empty row
// sealed under the new key).
func TestRekeyRefusals(t *testing.T) {
	tests := []struct {
		name   string
		damage func(t *testing.T, path, id string) (q string, was []byte) // the damaged row and its bytes
		names  func(id string) string                                     // the error names the row
	}{
		{"a record the old key does not open", func(t *testing.T, path, id string) (string, []byte) {
			return `SELECT data FROM records WHERE id='` + id + `'`, foreignRecord(t, path, id)
		}, func(id string) string { return "record " + id }},
		{"an audit entry the old key does not open", func(t *testing.T, path, _ string) (string, []byte) {
			return `SELECT data FROM audit WHERE seq=2`, foreignAudit(t, path, 2)
		}, func(string) string { return "audit 2" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, d, _ := auditStore(t)
			keep := put(t, d, "server", "", "keep")
			bad := put(t, d, "server", "", "bad")
			q, was := tt.damage(t, path, bad)
			err := d.Rekey(ctx, key(t, 2), nil)
			if !errors.Is(err, sealrow.ErrOpen) {
				t.Fatalf("rekey: %v", err)
			}
			if !strings.Contains(err.Error(), tt.names(bad)) {
				t.Errorf("the error does not name the row: %v", err)
			}
			if now := rawBytes(t, path, q); !bytes.Equal(now, was) {
				t.Error("the damaged row was sealed again")
			}
			d.Close()
			o, err := Open(ctx, path, key(t, 1))
			if err != nil {
				t.Fatalf("the old key after a refused rekey: %v", err)
			}
			defer o.Close()
			if err := o.View(ctx, func(tx *Tx) error {
				r, err := tx.Get(keep)
				if err == nil && string(r.Data) != "keep" {
					err = errors.New("record changed: " + string(r.Data))
				}
				return err
			}); err != nil {
				t.Error(err)
			}
		})
	}
	t.Run("no new key", func(t *testing.T) {
		d := open(t, filepath.Join(t.TempDir(), "store.db"))
		if err := d.Rekey(ctx, nil, nil); err == nil {
			t.Fatal("a rekey without a key ran")
		}
		if err := d.View(ctx, func(*Tx) error { return nil }); err != nil {
			t.Fatalf("the handle after it: %v", err)
		}
	})
}
