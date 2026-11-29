package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// damageStore puts bytes that are no store in place of store.db.
func damageStore(t *testing.T) {
	t.Helper()
	store.Close() // Windows cannot replace an open file
	if err := os.WriteFile(store.DBPath(), []byte("not a store at all, just some bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func wantMode(t *testing.T, want string) {
	t.Helper()
	m, err := storeMeta()
	if err != nil || m["key_mode"] != want {
		t.Fatalf("key mode %q %v, want %q", m["key_mode"], err, want)
	}
}

func noFile(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("%s is there: %v", p, err)
	}
}

// ChangeKey and Opens refuse what they cannot do safely, and a refused
// change leaves the store, its key and its values as they were.
func TestChangeKeyRefusals(t *testing.T) {
	t.Run("a write that names neither save nor preview", func(t *testing.T) {
		passHome(t, oldPass)
		mustSet(t, someSecrets)
		before := vaultBytes(t)
		if _, err := ChangeKey(store.Write{}, "", newPass); err == nil {
			t.Fatal("changed with the zero Write")
		}
		if !bytes.Equal(before, vaultBytes(t)) {
			t.Fatal("the store changed")
		}
	})
	t.Run("no store and no new passphrase", func(t *testing.T) {
		freshHome(t)
		if _, err := ChangeKey(store.Save(), "", ""); !errors.Is(err, ErrNoPassphrase) {
			t.Fatalf("got %v", err)
		}
		noFile(t, store.DBPath())
		if err := Opens(""); err != nil {
			t.Fatalf("opens with no store: %v", err)
		}
	})
	t.Run("a damaged store file", func(t *testing.T) {
		keyfileHome(t)
		mustSet(t, someSecrets)
		damageStore(t)
		// the store file's own read error, not a key mode read from nothing
		if err := Opens(""); err == nil || errors.Is(err, ErrKey) {
			t.Fatalf("opens a damaged store: %v", err)
		}
		if _, err := ChangeKey(store.Save(), "", newPass); err == nil || errors.Is(err, ErrKey) {
			t.Fatalf("changed the key of a damaged store: %v", err)
		}
	})
	t.Run("a locked passphrase store", func(t *testing.T) {
		passHome(t, oldPass)
		mustSet(t, someSecrets)
		usePass("")
		store.Close() // a new process: the passphrase is not known
		before := vaultBytes(t)
		if err := Opens(""); !errors.Is(err, ErrLocked) {
			t.Fatalf("opens: %v", err)
		}
		if _, err := ChangeKey(store.Save(), "", newPass); !errors.Is(err, ErrLocked) {
			t.Fatalf("change: %v", err)
		}
		if !bytes.Equal(before, vaultBytes(t)) {
			t.Fatal("the store changed")
		}
	})
	t.Run("an old passphrase on a key-file store", func(t *testing.T) {
		keyfileHome(t)
		mustSet(t, someSecrets)
		if err := Opens("not this store's passphrase"); err != nil {
			t.Fatalf("a key-file store opens by its key file: %v", err)
		}
	})
	t.Run("a store.key in the way", func(t *testing.T) {
		passHome(t, oldPass)
		mustSet(t, someSecrets)
		if err := os.WriteFile(storeKeyFile(), []byte("someone else's key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ChangeKey(store.Save(), "", ""); err == nil {
			t.Fatal("changed to a key file over a store.key")
		}
		if b, _ := os.ReadFile(storeKeyFile()); string(b) != "someone else's key" {
			t.Fatalf("store.key replaced: %q", b)
		}
		wantMode(t, "passphrase")
		wantValues(t, someSecrets)
	})
	t.Run("a value that does not decrypt, to a key file", func(t *testing.T) {
		passHome(t, oldPass)
		mustSet(t, someSecrets)
		breakValue(t, "api-token")
		if _, err := ChangeKey(store.Save(), "", ""); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("got %v, want ErrDecrypt", err)
		}
		wantMode(t, "passphrase")
		noFile(t, storeKeyFile())
		noFile(t, newKeyFilePath())
		wantValues(t, map[string]string{"db-pass": "s3cret value"})
	})
	t.Run("the passphrase from the environment, in a new process", func(t *testing.T) {
		passHome(t, oldPass)
		mustSet(t, someSecrets)
		store.Close()
		if _, err := ChangeKey(store.Save(), "", newPass); err != nil {
			t.Fatal(err)
		}
		wantValues(t, someSecrets)
	})
	t.Run("the old passphrase given, none in the environment", func(t *testing.T) {
		passHome(t, oldPass)
		mustSet(t, someSecrets)
		usePass("")
		store.Close()
		if _, err := ChangeKey(store.Save(), oldPass, newPass); err != nil {
			t.Fatal(err)
		}
		wantValues(t, someSecrets)
	})
}

// settleNewKeyFile keeps store.key.new when it cannot tell whether the
// store uses it (it may be the only key), and removes it when the store
// does not.
func TestSettleNewKeyFile(t *testing.T) {
	t.Run("no store.key.new", func(t *testing.T) {
		passHome(t, oldPass)
		mustSet(t, someSecrets)
		if err := settleNewKeyFile(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a damaged store", func(t *testing.T) {
		passHome(t, oldPass)
		mustSet(t, someSecrets)
		key := bytes.Repeat([]byte{7}, keyLen)
		if err := os.WriteFile(newKeyFilePath(), key, 0o600); err != nil {
			t.Fatal(err)
		}
		damageStore(t)
		if err := settleNewKeyFile(); err == nil {
			t.Fatal("settled beside a damaged store")
		}
		if b, err := os.ReadFile(newKeyFilePath()); err != nil || !bytes.Equal(b, key) {
			t.Fatalf("store.key.new not kept: %v", err)
		}
	})
	t.Run("a passphrase store", func(t *testing.T) {
		passHome(t, oldPass)
		mustSet(t, someSecrets)
		if err := os.WriteFile(newKeyFilePath(), make([]byte, keyLen), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := settleNewKeyFile(); err != nil {
			t.Fatal(err)
		}
		noFile(t, newKeyFilePath())
		noFile(t, storeKeyFile())
	})
}

// The value key needs a 32-byte master key: a shorter one is refused by
// the key derivation, before any cipher is made.
func TestVaultAEADFromShortMaster(t *testing.T) {
	if a, err := vaultAEADFrom(make([]byte, 5)); err == nil || a != nil || !strings.Contains(err.Error(), "sealkey: master key is 5 bytes") {
		t.Fatalf("got %v %v", a, err)
	}
}

// KeyToFile has nothing to move without a store, and stops at a store
// file it cannot read.
func TestKeyToFileNoStore(t *testing.T) {
	keyfileHome(t)
	if err := KeyToFile(); err != nil {
		t.Fatalf("no store: %v", err)
	}
	noFile(t, store.DBPath())
	mustSet(t, someSecrets)
	damageStore(t)
	if err := KeyToFile(); err == nil {
		t.Fatal("a damaged store: no error")
	}
}

// A change to a new passphrase leaves a store.key.new it did not make: it
// is not this change's key.
func TestChangeKeyStaleNewKeyFile(t *testing.T) {
	passHome(t, oldPass)
	mustSet(t, someSecrets)
	if err := os.WriteFile(newKeyFilePath(), make([]byte, keyLen), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ChangeKey(store.Save(), "", newPass); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(newKeyFilePath()); err != nil {
		t.Fatalf("store.key.new was touched: %v", err)
	}
}

// An old key file that cannot be removed is reported as left, with the
// reason, never as removed.
func TestChangeKeyOldKeyFileStays(t *testing.T) {
	unixOnly(t, "a folder without write permission")
	if os.Geteuid() == 0 {
		t.Skip("root removes files from a read-only folder")
	}
	keyfileHome(t)
	mustSet(t, someSecrets)
	home := filepath.Dir(storeKeyFile())
	if err := os.Chmod(home, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(home, 0o700) })
	removed, left := removeOldStoreKey("keyfile")
	if removed != "" || !strings.Contains(left, "is still there") {
		t.Fatalf("removed %q, left %q", removed, left)
	}
}

// Check reads the key mode of the store file, and stops at a store file it
// cannot read; only a passphrase store has a passphrase to judge.
func TestCheckStoreFile(t *testing.T) {
	keyfileHome(t)
	mustSet(t, someSecrets)
	s, err := Check()
	if err != nil || s.Mode != "keyfile" || s.OldKDF || s.ShortPass || s.NoVaultYet {
		t.Fatalf("a key-file store: %+v %v", s, err)
	}
	damageStore(t)
	if s, err := Check(); err == nil {
		t.Fatalf("a damaged store: %+v", s)
	}
}

// sealedAEAD is the store's error when there is no store, not a key
// derived from nothing.
func TestSealedAEADNoStore(t *testing.T) {
	keyfileHome(t)
	if a, err := sealedAEAD(); !errors.Is(err, store.ErrNoStore) || a != nil {
		t.Fatalf("got %v %v", a, err)
	}
}

// A change to a key file whose new key cannot take its name is reported
// as an error, never as done.
func TestChangeKeySettleFails(t *testing.T) {
	passHome(t, oldPass)
	mustSet(t, someSecrets)
	saved := settleKeyFile
	t.Cleanup(func() { settleKeyFile = saved })
	settleKeyFile = func() error { return errors.New("store.key.new cannot be renamed") }
	if _, err := ChangeKey(store.Save(), "", ""); err == nil || !strings.Contains(err.Error(), "cannot be renamed") {
		t.Fatalf("got %v", err)
	}
}
