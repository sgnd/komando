package vault

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/crypto/scrypt"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/tmpclean"
)

// The master key of the sealed store, kept the
// three ways the vault key is kept: in the OS keychain, in a key file
// beside the store (store.key, never vault.key), or made from the
// passphrase in $KOMANDO_VAULT_PASS with a salt kept in the store.
// sealrow derives the row key from it under its own label, so it is never
// used as is.

func init() { store.KeySource = storeMaster }

// storeKeyFile is the key file of a sealed store without a keychain.
func storeKeyFile() string { return store.Path("store.key") }

func storeMaster(meta map[string]string, create bool) ([]byte, map[string]string, error) {
	if create {
		return newStoreMaster(meta["key_mode"] == "keyfile")
	}
	switch meta["key_mode"] {
	case "passphrase":
		p := Passphrase()
		if p == "" {
			return nil, nil, ErrLocked
		}
		salt, err := hex.DecodeString(meta["salt"])
		n, nerr := strconv.Atoi(meta["scrypt_n"])
		if err != nil || len(salt) < 16 || nerr != nil || n < 2 {
			return nil, nil, fmt.Errorf("%w: the store's passphrase settings are damaged", ErrKey)
		}
		k, err := scrypt.Key([]byte(p), salt, n, 8, 1, keyLen)
		return k, nil, err
	case "keychain":
		k, err := keychainGet()
		if err != nil && agentKeychainPath() {
			return nil, nil, fmt.Errorf("%w; an AI agent's KOMANDO_KEYCHAIN path is not used (its calls use the default keychain): if this store's key is in that keychain file, a person runs the command in their own terminal", err)
		}
		if err != nil {
			return nil, nil, err
		}
		if len(k) < keyLen {
			return nil, nil, fmt.Errorf("%w: the keychain item holds %d bytes, not %d", ErrKey, len(k), keyLen)
		}
		return k[:keyLen], nil, nil
	case "keyfile":
		kp := storeKeyFile()
		if _, err := os.Stat(kp); errors.Is(err, os.ErrNotExist) {
			_ = settleNewKeyFile() // a key change stopped before the rename
		}
		b, err := os.ReadFile(kp)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: %s is missing, and the store cannot be opened without it; restore it from a backup", ErrKey, kp)
		}
		if err != nil {
			return nil, nil, err
		}
		if len(b) < keyLen {
			return nil, nil, fmt.Errorf("%w: %s holds %d bytes, not %d (cut short?); restore it from a backup", ErrKey, kp, len(b), keyLen)
		}
		return b[:keyLen], nil, nil
	}
	return nil, nil, fmt.Errorf("%w: the store names a key mode this komando does not know (%q); update komando", ErrKey, meta["key_mode"])
}

// newStoreMaster picks where a new store's key lives, as a new vault does:
// the passphrase when one is given, else the keychain, else a passphrase
// a person gives now (NewStorePassphrase), else a key file.
// noKeychain: the keychain could not be read, so it is not asked.
func newStoreMaster(noKeychain bool) ([]byte, map[string]string, error) {
	if p := Passphrase(); p != "" {
		return passphraseMaster(p)
	}
	if !noKeychain {
		if k, ok := keychainNewKey(); ok && len(k) >= keyLen {
			return k[:keyLen], map[string]string{"key_mode": "keychain"}, nil
		}
	}
	if NewStorePassphrase != nil {
		p, err := NewStorePassphrase()
		if err != nil {
			return nil, nil, err
		}
		if p != "" {
			passMu.Lock()
			pass, passFromEnv = p, false // komando's own background processes get it (Handoff)
			passMu.Unlock()
			return passphraseMaster(p)
		}
	}
	if err := store.EnsureHome(); err != nil {
		return nil, nil, err
	}
	k, err := newKeyFile(storeKeyFile())
	if err != nil {
		return nil, nil, err
	}
	if len(k) < keyLen {
		return nil, nil, fmt.Errorf("%w: %s holds %d bytes, not %d", ErrKey, storeKeyFile(), len(k), keyLen)
	}
	return k[:keyLen], map[string]string{"key_mode": "keyfile"}, nil
}

// NewStorePassphrase, when set, is asked before a new store gets its key
// in store.key because no keychain could be used (none, or it could not be
// read): a passphrase protects the
// store instead, "" keeps the key file. The CLI asks a person at a
// terminal, and nobody else.
var NewStorePassphrase func() (string, error)

// passphraseMaster is a new store's key made from the passphrase p, with
// a new salt.
func passphraseMaster(p string) ([]byte, map[string]string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	k, err := scrypt.Key([]byte(p), salt, PassphraseN, 8, 1, keyLen)
	if err != nil {
		return nil, nil, err
	}
	return k, map[string]string{"key_mode": "passphrase", "salt": hex.EncodeToString(salt), "scrypt_n": strconv.Itoa(PassphraseN)}, nil
}

// newKeyFile creates the key file kp with a new random key, but never replaces
// one that is already there: when another komando process made it first,
// that key is returned, so every process encrypts with the key on disk.
// The key is written in full before it appears under its name.
func newKeyFile(kp string) ([]byte, error) {
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(kp), ".tmp-key-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmpclean.Add(tmp.Name())() // it holds the key
	_, err = tmp.Write(key)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	// a hard link fails when the name exists, and never shows a half-written key
	switch err = os.Link(tmp.Name(), kp); {
	case err == nil:
		return key, nil
	case errors.Is(err, os.ErrExist):
		return os.ReadFile(kp)
	}
	// a file system without hard links: create the name exclusively
	f, err := os.OpenFile(kp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return os.ReadFile(kp)
	}
	if err != nil {
		return nil, err
	}
	_, err = f.Write(key)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(kp)
		return nil, err
	}
	return key, nil
}
