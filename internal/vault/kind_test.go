package vault

import (
	"errors"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

func kindOf(t *testing.T, name string) string {
	t.Helper()
	l, err := List()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range l {
		if i.Name == name {
			return i.Kind
		}
	}
	t.Fatalf("%s is not listed", name)
	return ""
}

// A new name is saved as the kind its writer gives (SetKind, CreateKind), or
// as a token when the writer does not say (Set, Create). A name that is stored
// keeps its kind when it is set again.
func TestSetKindAndCreateKind(t *testing.T) {
	keyfileHome(t)
	w := store.Save()
	for _, c := range []struct {
		name, kind, want string
		set              func(name string) error
	}{
		{"pw", store.CredPassword, store.CredPassword, func(n string) error { return SetKind(w, n, "v1", store.CredPassword) }},
		{"tk", store.CredToken, store.CredToken, func(n string) error { return SetKind(w, n, "v1", store.CredToken) }},
		{"cpw", store.CredPassword, store.CredPassword, func(n string) error { return CreateKind(w, n, "v1", store.CredPassword) }},
		{"plain", "", store.CredToken, func(n string) error { return Set(w, n, "v1") }},
		{"plainc", "", store.CredToken, func(n string) error { return Create(w, n, "v1") }},
	} {
		if err := c.set(c.name); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := kindOf(t, c.name); got != c.want {
			t.Errorf("%s: kind %q, want %q", c.name, got, c.want)
		}
	}
	// set again with the other kind: the stored kind stays, the value changes
	if err := SetKind(w, "pw", "v2", store.CredToken); err != nil {
		t.Fatal(err)
	}
	if err := SetKind(w, "tk", "v2", store.CredPassword); err != nil {
		t.Fatal(err)
	}
	if kindOf(t, "pw") != store.CredPassword || kindOf(t, "tk") != store.CredToken {
		t.Errorf("a name that is stored changed kind: pw %s, tk %s", kindOf(t, "pw"), kindOf(t, "tk"))
	}
	if v, _ := Get("pw"); v != "v2" {
		t.Errorf("pw = %q, want the new value", v)
	}
	// CreateKind never replaces
	if err := CreateKind(w, "pw", "v3", store.CredPassword); !errors.Is(err, ErrExists) {
		t.Errorf("CreateKind on a stored name: %v, want ErrExists", err)
	}
	if v, _ := Get("pw"); v != "v2" {
		t.Errorf("CreateKind replaced the value: %q", v)
	}
}

// Rename and Copy bring the kind with the value, also over a name that is
// stored: what the new name holds is the old name's value, so it is the old
// name's kind.
func TestRenameAndCopyKeepTheKind(t *testing.T) {
	keyfileHome(t)
	w := store.Save()
	for n, k := range map[string]string{"pw": store.CredPassword, "tk": store.CredToken, "dst-tk": store.CredToken, "dst-pw": store.CredPassword} {
		if err := SetKind(w, n, "value-"+n, k); err != nil {
			t.Fatal(err)
		}
	}
	if err := Copy(w, "pw", "pw-copy", false); err != nil {
		t.Fatal(err)
	}
	if err := Rename(w, "tk", "tk-new", false); err != nil {
		t.Fatal(err)
	}
	if kindOf(t, "pw-copy") != store.CredPassword || kindOf(t, "tk-new") != store.CredToken {
		t.Errorf("copy or rename lost the kind: pw-copy %s, tk-new %s", kindOf(t, "pw-copy"), kindOf(t, "tk-new"))
	}
	// a password over a token: the name now holds a password
	if err := Rename(w, "pw", "dst-tk", true); err != nil {
		t.Fatal(err)
	}
	if got := kindOf(t, "dst-tk"); got != store.CredPassword {
		t.Errorf("password renamed over a token: kind %q, want password", got)
	}
	if v, _ := Get("dst-tk"); v != "value-pw" {
		t.Errorf("dst-tk = %q", v)
	}
	// and a token over a password
	if err := Copy(w, "tk-new", "dst-pw", true); err != nil {
		t.Fatal(err)
	}
	if got := kindOf(t, "dst-pw"); got != store.CredToken {
		t.Errorf("token copied over a password: kind %q, want token", got)
	}
}
