package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// BenchmarkInventoryKeychain counts what each call asks the keychain for when
// the store's key is in the keychain, which is the default on a Mac. No
// keychain is touched: the store is made and opened with stand-ins for the key
// (store.KeySource says "keychain" and gives a fixed key) and for the change count
// (store.GenerationKeeper keeps it in memory). Each cold call (the store is
// closed before it, as a new process starts) reports
//
//	keysrc/op  reads of the store's key      (one `security find-generic-password`)
//	cntget/op  reads of the change count     (one `security find-generic-password`)
//	cntset/op  writes of the change count    (one `security add-generic-password`)
//
// and a process also pays one `security default-keychain` (not counted here).
// Only the counts are the result: the time of a stand-in is not a keychain's.
func BenchmarkInventoryKeychain(b *testing.B) {
	var key, get, set atomic.Int64
	var mu sync.Mutex
	var count uint64
	fixed := bytes.Repeat([]byte{7}, 32)
	savedKey, savedKeeper := store.KeySource, store.GenerationKeeper
	store.KeySource = func(meta map[string]string, create bool) ([]byte, map[string]string, error) {
		if create {
			key.Add(1)
			return fixed, map[string]string{"key_mode": "keychain"}, nil
		}
		if meta["key_mode"] == "keychain" {
			key.Add(1)
			return fixed, nil, nil
		}
		return savedKey(meta, create)
	}
	store.GenerationKeeper = store.GenerationKeep{
		Get: func() (uint64, bool, error) {
			get.Add(1)
			mu.Lock()
			defer mu.Unlock()
			return count, count > 0, nil
		},
		Set: func(n uint64) error {
			set.Add(1)
			mu.Lock()
			defer mu.Unlock()
			count = n
			return nil
		},
		Del: func() {},
	}
	b.Cleanup(func() { store.KeySource, store.GenerationKeeper = savedKey, savedKeeper; store.Close() })

	home := filepath.Join(b.TempDir(), "home")
	b.Setenv("KOMANDO_HOME", home)
	b.Setenv("KOMANDO_KEYCHAIN", "off")
	store.Close()
	err := store.Update(store.Save(), func(s *store.State) error {
		for i := range 30 {
			name := fmt.Sprintf("h%02d", i)
			s.Hosts[name] = &store.Host{Name: name, Address: fmt.Sprintf("10.0.0.%d", i+1), Port: 22, User: "deploy", Groups: []string{"g"}}
		}
		s.Conns["pg"] = &store.Conn{Name: "pg", Kind: "postgres", URL: "postgres://app@10.1.0.1:5432/db", PasswordRef: "credential:pw"} // never connected to
		s.Conns["loc"] = &store.Conn{Name: "loc", Kind: "web", URL: "http://127.0.0.1:1/"}                                              // a port nobody listens on: refused at once
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
	if err := vault.Set(store.Save(), "pw", "secret-value-xx"); err != nil {
		b.Fatal(err)
	}
	store.Close()
	if _, err := os.Stat(filepath.Join(home, "store.key")); err == nil {
		b.Fatal("the store made a key file: the stand-in did not say keychain")
	}

	for _, op := range []benchOp{
		{"version", []string{"version"}, true},
		{"list", []string{"list", "-o", "json"}, true},
		{"status", []string{"status", "-o", "json"}, true},
		{"status-changed", []string{"status", "--changed", "-o", "json"}, true},
		{"show-host", []string{"host", "ssh", "show", "h00", "-o", "json"}, true},
		{"export-hosts", []string{"export", "kind:host", "-o", "json"}, true},
		{"export-missing", []string{"export", "no-such-name", "-o", "json"}, true},
		{"test-local", []string{"test", "loc", "-o", "json"}, true}, // writes the audit entry
	} {
		b.Run(op.name, func(b *testing.B) {
			store.Close()
			benchRun(home, op.args...) // once, so a first-run notice is not counted
			key.Store(0)
			get.Store(0)
			set.Store(0)
			for b.Loop() {
				b.StopTimer()
				store.Close()
				b.StartTimer()
				benchRun(home, op.args...)
			}
			f := float64(b.N)
			b.ReportMetric(float64(key.Load())/f, "keysrc/op")
			b.ReportMetric(float64(get.Load())/f, "cntget/op")
			b.ReportMetric(float64(set.Load())/f, "cntset/op")
		})
	}
}
