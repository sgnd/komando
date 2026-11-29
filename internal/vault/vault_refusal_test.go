package vault

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/sgnd/komando/internal/store"
)

// breakValue makes the stored value of name one that does not decrypt.
func breakValue(t *testing.T, name string) {
	t.Helper()
	if err := changeSealed(func(f *file) error {
		e := f.Entries[name]
		e.Data = bytes.Clone(e.Data)
		e.Data[0] ^= 0xff
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func listNames(t *testing.T) []string {
	t.Helper()
	l, err := List()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, i := range l {
		names = append(names, i.Name)
	}
	return names
}

// A value that does not decrypt is an error on every call that opens it:
// never an empty value, never sealed again under a new name, and a move
// never deletes the original. Nothing is written.
func TestVaultUndecryptableValue(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"get", func() error {
			v, err := Get("bad")
			if v != "" {
				return errors.New("a value came out: " + v)
			}
			return err
		}},
		{"set another name", func() error { return Set(store.Save(), "new", "v") }},
		{"set the same name", func() error { return Set(store.Save(), "bad", "v") }},
		{"copy", func() error { return Copy(store.Save(), "bad", "new", false) }},
		{"rename", func() error { return Rename(store.Save(), "bad", "new", false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyfileHome(t)
			if err := Set(store.Save(), "bad", "s3cret"); err != nil {
				t.Fatal(err)
			}
			breakValue(t, "bad")
			before := vaultBytes(t)
			if err := tc.call(); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("got %v, want ErrDecrypt", err)
			}
			if !bytes.Equal(before, vaultBytes(t)) {
				t.Fatal("the store changed")
			}
			if names := listNames(t); !slices.Equal(names, []string{"bad"}) {
				t.Fatalf("names %q", names)
			}
		})
	}
}

// A handoff on stdin that cannot be read, or holds a line that is not
// base64, is an error and leaves the passphrase this process has.
func TestReadPassStdinBad(t *testing.T) {
	freshHome(t)
	t.Cleanup(func() { usePass("") })
	for _, tc := range []struct {
		name string
		in   io.Reader
	}{
		{"not base64", strings.NewReader(handoffMark + "KOMANDO_VAULT_PASS %%%\n")},
		{"read fails", iotest.ErrReader(errors.New("stdin closed"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			usePass("kept passphrase")
			err := ReadPassStdin(tc.in)
			if err == nil || !strings.Contains(err.Error(), "reading the vault passphrase from stdin") {
				t.Fatalf("got %v", err)
			}
			passMu.Lock()
			got := pass
			passMu.Unlock()
			if got != "kept passphrase" {
				t.Fatalf("passphrase %q after a bad handoff", got)
			}
		})
	}
}

// A change through the zero Write, which names neither save nor preview,
// changes nothing.
func TestChangeRefusesZeroWrite(t *testing.T) {
	keyfileHome(t)
	if err := Set(store.Save(), "db", "s3cret"); err != nil {
		t.Fatal(err)
	}
	before := vaultBytes(t)
	for name, call := range map[string]func() error{
		"set":         func() error { return Set(store.Write{}, "new", "v") },
		"delete":      func() error { return Delete(store.Write{}, "db") },
		"copy":        func() error { return Copy(store.Write{}, "db", "new", false) },
		"rename many": func() error { return RenameMany(store.Write{}, map[string]string{"db": "new"}) },
	} {
		if err := call(); err == nil || !strings.Contains(err.Error(), "neither Save nor Preview") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !bytes.Equal(before, vaultBytes(t)) {
		t.Fatal("the store changed")
	}
}

// SelfEnv hands KOMANDO_VAULT_PASS on only when there is a passphrase,
// never as an empty variable.
func TestSelfEnvNoPassphrase(t *testing.T) {
	freshHome(t)
	for _, e := range SelfEnv() {
		if strings.HasPrefix(e, "KOMANDO_VAULT_PASS=") {
			t.Fatalf("SelfEnv holds %q with no passphrase", e)
		}
	}
}

// The copy of a value takes a password or token kind along; any other
// kind (an SSH key's passphrase) copies into a plain token.
func TestCopyKind(t *testing.T) {
	for in, want := range map[string]string{store.CredPassword: store.CredPassword, store.CredToken: store.CredToken, store.CredKey: "", "": ""} {
		if got := copyKind(in); got != want {
			t.Errorf("copyKind(%q) = %q, want %q", in, got, want)
		}
	}
	keyfileHome(t)
	putRaw(t, store.KindCredential, mustJSON(t, store.Credential{Name: "deploy-key", Kind: store.CredKey, Key: &store.CredentialKey{Path: "/keys/id_ed25519"}}))
	if err := Set(store.Save(), "deploy-key", "key passphrase"); err != nil {
		t.Fatal(err)
	}
	if err := Copy(store.Save(), "deploy-key", "copied", false); err != nil {
		t.Fatal(err)
	}
	if k := kindOf(t, "copied"); k != store.CredToken {
		t.Fatalf("the copy of a key's value is a %q", k)
	}
}

func TestFirstLine(t *testing.T) {
	for _, tc := range []struct{ s, fallback, want string }{
		{"", "the fallback", "the fallback"},
		{"one", "the fallback", "one"},
		{"one\ntwo", "the fallback", "one"},
	} {
		if got := firstLine(tc.s, tc.fallback); got != tc.want {
			t.Errorf("firstLine(%q) = %q, want %q", tc.s, got, tc.want)
		}
	}
}

// A passphrase store opened with no passphrase (a new process without
// KOMANDO_VAULT_PASS) refuses every read and change with ErrLocked.
func TestVaultLockedStoreRefuses(t *testing.T) {
	passHome(t, oldPass)
	mustSet(t, someSecrets)
	usePass("")
	store.Close()
	before := vaultBytes(t)
	for name, call := range map[string]func() error{
		"get": func() error {
			v, err := Get("db-pass")
			if v != "" {
				return errors.New("a value came out: " + v)
			}
			return err
		},
		"list":        func() error { _, err := List(); return err },
		"set":         func() error { return Set(store.Save(), "new", "v") },
		"rename":      func() error { return Rename(store.Save(), "db-pass", "new", false) },
		"rename many": func() error { return RenameMany(store.Save(), map[string]string{"db-pass": "new"}) },
	} {
		if err := call(); !errors.Is(err, ErrLocked) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !bytes.Equal(before, vaultBytes(t)) {
		t.Fatal("the store changed")
	}
}

// A change rewrites only the records it changes: the others keep their
// version.
func TestVaultChangeRewritesOnlyChanged(t *testing.T) {
	keyfileHome(t)
	mustSet(t, map[string]string{"a": "1", "b": "2"})
	versions := func() map[string]uint64 {
		m := map[string]uint64{}
		for _, r := range records(t, store.KindCredential) {
			m[r.ID] = r.Version
		}
		return m
	}
	before := versions()
	if err := Set(store.Save(), "c", "3"); err != nil {
		t.Fatal(err)
	}
	after := versions()
	for id, v := range before {
		if after[id] != v {
			t.Errorf("record %s: version %d, was %d", id, after[id], v)
		}
	}
}
