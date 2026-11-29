package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/sealdb"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// putRecords writes format-3 records as the move to format 3 does: a
// credential that names an item of an outside store has no value in the
// vault, and komando reads that item when the credential is used.
func putRecords(t *testing.T, recs ...[2]any) {
	t.Helper()
	d, err := store.DB(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Update(context.Background(), func(tx *sealdb.Tx) error {
		for _, r := range recs {
			b, err := json.Marshal(r[1])
			if err != nil {
				return err
			}
			if _, err := tx.Put(r[0].(string), "", b); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// linkCredentials makes each credential named read the environment
// variable KOMANDO_LINKED_PW, with the user app.
func linkCredentials(t *testing.T, names ...string) {
	t.Helper()
	t.Setenv("KOMANDO_LINKED_PW", "value-from-env")
	recs := [][2]any{{store.KindCredStore, store.CredentialStore{Name: "env", Provider: "env"}}}
	for _, n := range names {
		recs = append(recs, [2]any{store.KindCredential, store.Credential{Name: n, Kind: store.CredPassword, User: "app", Store: "env", Item: "KOMANDO_LINKED_PW"}})
	}
	putRecords(t, recs...)
}

// A credential linked to an outside store is here as much as one in the
// vault: a file may not name it, so its value never goes to an address
// the file gives.
func TestImportRefsToLinkedCredential(t *testing.T) {
	invHome(t)
	linkCredentials(t, "linked-web", "linked-q", "linked-db")
	file := writeTemp(t, "exp.json", `{"format":"komando-export/1",`+
		`"hosts":[{"name":"web1","address":"192.0.2.60","user":"app","password_ref":"credential:linked-web"}],`+
		`"conns":[{"name":"q1","kind":"nats","url":"tls://192.0.2.30:4222?creds=credential:linked-q"},`+
		`{"name":"pg1","kind":"postgres","url":"postgres://app@192.0.2.32/app","password_ref":"credential:linked-db"}]}`)
	d := mustRun(t, "import", "komando", file)
	notes := asJSON(d["not_imported"])
	for _, w := range []string{
		`web1: dropped password_ref \"credential:linked-web\" (a secret with this name is here already`,
		`q1: dropped URL option creds \"credential:linked-q\" (a secret with this name is here already`,
		`pg1: dropped password_ref \"credential:linked-db\" (a secret with this name is here already`,
	} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %s: %s", w, notes)
		}
	}
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	for what, got := range map[string]string{"web1 password_ref": st.Hosts["web1"].PasswordRef, "q1 url": st.Conns["q1"].URL, "pg1 password_ref": st.Conns["pg1"].PasswordRef} {
		if strings.Contains(got, "linked") {
			t.Errorf("%s %q still names the linked credential", what, got)
		}
	}
}

// A source that carries a conn's password stores it as NAME-pass. When
// NAME-pass is a linked credential, the conn is skipped as for one in the
// vault: the file's password would stand in for the outside value.
func TestImportPasswordOverLinkedCredential(t *testing.T) {
	invHome(t)
	linkCredentials(t, "database-pass")
	d := mustRun(t, "import", "env", writeTemp(t, ".env", "DATABASE_URL=postgres://app:pw-from-file@192.0.2.50/app\n"))
	if s := fmt.Sprint(d["skipped"]); !strings.Contains(s, "name:database reason:secret database-pass already exists") {
		t.Errorf("skipped %s, want database for its secret", s)
	}
	if _, err := vault.Get("database-pass"); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("the vault holds database-pass: %v", err)
	}
}

// --overwrite replaces a linked credential as it does a vault one: when a
// protected server uses it, that needs a person's yes.
func TestImportOverwriteLinkedProtected(t *testing.T) {
	invHome(t)
	linkCredentials(t, "database-pass")
	putRecords(t, [2]any{store.KindHost, store.HostV3{Name: "prod", Address: "192.0.2.61", Provider: "ssh", Credential: "database-pass", Protected: true}})
	wantCode(t, "PROTECTED_TARGET", "import", "env", writeTemp(t, ".env", "DATABASE_URL=postgres://app:pw-from-file@192.0.2.50/app\n"), "--overwrite")
	if _, err := vault.Get("database-pass"); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("the vault holds database-pass: %v", err)
	}
}
