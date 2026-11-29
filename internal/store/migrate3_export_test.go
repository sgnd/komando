package store

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// The import's reading of an old export file and the move's mapping agree:
// on a format-2 store where every reference field the move maps names a
// vault secret, the fields the move rewrites are the fields the import
// calls old. A field the move starts to map and the import does not read
// fails here.
func TestOldExportFieldsMatchMove(t *testing.T) {
	s := &State{
		Hosts: map[string]*Host{
			"web1": {Rec: Rec{ID: "h1"}, Name: "web1", Address: "192.0.2.10", User: "deploy", PasswordRef: "secret:web1-pw",
				SudoRef: "secret:web1-sudo", Env: map[string]string{"API_TOKEN": "secret:api-token", "PLAIN": "x"},
				WinRMOpts: &WinRMOpts{CA: "secret:win-ca"}},
		},
		Conns: map[string]*Conn{
			"pg1": {Rec: Rec{ID: "c1"}, Name: "pg1", Kind: "postgres", URL: "postgres://app@192.0.2.20:5432/app?ca=secret:db-ca&sslmode=verify-full",
				PasswordRef: "secret:db-pass", Options: map[string]string{"token": "secret:pg-opt"}},
		},
		Vpns: map[string]*Vpn{
			"office": {Rec: Rec{ID: "v1"}, Name: "office", Kind: "wireguard", KeyRef: "secret:wg-key", PSKRef: "secret:wg-psk"},
			"ovpn":   {Rec: Rec{ID: "v2"}, Name: "ovpn", Kind: "openvpn", ConfigRef: "secret:ovpn-conf"},
		},
		Keys: map[string]*Key{
			"deploy": {Rec: Rec{ID: "k1"}, Name: "deploy", PassphraseRef: "secret:deploy-pass"},
		},
		Snippets: map[string]*Snippet{},
	}
	secrets := map[string]secret2{}
	for i, n := range []string{"web1-pw", "web1-sudo", "api-token", "win-ca", "db-ca", "db-pass", "pg-opt", "wg-key", "wg-psk", "ovpn-conf", "deploy-pass"} {
		secrets[n] = secret2{id: "s" + string(rune('a'+i))}
	}
	p := buildPlan3(&snapshot2{state: s, secrets: secrets, counts: map[string]int{}}, nil)
	if len(p.problems) > 0 {
		t.Fatalf("the move found problems in the store: %v", p.problems)
	}
	var moved []string
	for _, r := range p.report.Rewritten {
		moved = append(moved, r.Entry+" "+r.Field)
	}
	keyPass := map[string]string{}
	for n, k := range s.Keys {
		keyPass[n] = k.PassphraseRef
	}
	read := oldExportFields(s.SortedHosts(), s.SortedConns(), s.SortedVpns(), keyPass)
	slices.Sort(moved)
	slices.Sort(read)
	if !slices.Equal(moved, read) {
		t.Errorf("the move rewrites %v\nthe import calls old %v", moved, read)
	}
	if len(read) != 11 {
		t.Errorf("want the 11 fields named, got %d: %v", len(read), read)
	}
}

// A field is old by the move's own reader: secret:NAME is, and so is a
// name format 2's names could not hold (the move maps it too); the new
// spelling, an outside store, plain text and an empty field are not.
func TestOldExportFieldsReader(t *testing.T) {
	for ref, want := range map[string]bool{
		"secret:web1-pw":     true,
		"secret:a b":         true,
		"credential:web1-pw": false,
		"env:PW":             false,
		"op://v/i/f":         false,
		"secret:":            false,
		"":                   false,
		"plain":              false,
	} {
		got := len(oldExportFields([]*Host{{Name: "h", PasswordRef: ref}}, nil, nil, nil)) == 1
		if got != want {
			t.Errorf("%q: old = %v, want %v", ref, got, want)
		}
	}
}

// The refusal names the file and the fields, the release that reads the
// file and doctor, and never a value; nil entries (a file's null) are
// skipped, not read.
func TestRefuseOldExport(t *testing.T) {
	if err := RefuseOldExport("f.json", []*Host{nil, {Name: "web2"}}, []*Conn{nil}, []*Vpn{nil}, nil); err != nil {
		t.Fatalf("a file with no old reference: %v", err)
	}
	hosts := []*Host{{Name: "a", PasswordRef: "secret:p1"}, {Name: "b", PasswordRef: "secret:p2"}, {Name: "c", PasswordRef: "secret:p3"}, {Name: "d", SudoRef: "secret:p4"}}
	err := RefuseOldExport("old.json", hosts, nil, nil, nil)
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != "REFERENCE_UNSUPPORTED" || oe.Exit != out.ExitUsage {
		t.Fatalf("want REFERENCE_UNSUPPORTED (exit 2), got %v", err)
	}
	for _, w := range []string{"old.json", "before v0.18.0", "host a password_ref", "and 1 more fields", "nothing was imported"} {
		if !strings.Contains(oe.Message, w) {
			t.Errorf("message lacks %q: %s", w, oe.Message)
		}
	}
	for _, w := range []string{"komando " + LastFormat2Release, "KOMANDO_HOME", "komando doctor"} {
		if !strings.Contains(oe.Hint, w) {
			t.Errorf("hint lacks %q: %s", w, oe.Hint)
		}
	}
	if strings.Contains(oe.Message+oe.Hint, "p1") || strings.Contains(oe.Message+oe.Hint, "secret:") {
		t.Errorf("the error names a secret: %s / %s", oe.Message, oe.Hint)
	}
}
