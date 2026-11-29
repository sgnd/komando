package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/sealfile"
	"github.com/sgnd/komando/internal/store"
)

// connURL is the stored URL of conn name, or "" when it was not added.
func connURL(t *testing.T, name string) string {
	t.Helper()
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if c := st.Conns[name]; c != nil {
		return c.URL
	}
	return ""
}

// connOption is option k of conn name as stored.
func connOption(t *testing.T, name, k string) string {
	t.Helper()
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if c := st.Conns[name]; c != nil {
		return c.Options[k]
	}
	return ""
}

// An imported conn may name a secret in its URL (?creds=, ?ca=) or an
// option only when that secret is not on this computer yet, as for its
// password_ref: the secret here would go to the address the file gives.
// The reference is left out with a note that names the conn and the
// field, never the secret's value, and the rest of the conn comes in.
func TestImportConnRefsToSecretsHere(t *testing.T) {
	invHome(t)
	setSecret(t, "held", "value-held-here")
	file := writeTemp(t, "exp.json", `{"format":"komando-export/1","conns":[`+
		`{"name":"q1","kind":"nats","url":"tls://192.0.2.30:4222?creds=credential:held"},`+
		`{"name":"q2","kind":"nats","url":"tls://192.0.2.31:4222?ca=credential:held&creds=credential:later"},`+
		`{"name":"pg1","kind":"postgres","url":"postgres://app@192.0.2.32/app","options":{"client_key":"credential:held","mask_columns":"email"}}]}`)

	// a dry run says the same and writes nothing
	d := mustRun(t, "import", "komando", file, "--dry-run")
	notes := asJSON(d["not_imported"])
	want := []string{
		`q1: dropped URL option creds \"credential:held\" (a secret with this name is here already`,
		`q2: dropped URL option ca \"credential:held\" (a secret with this name is here already`,
		`pg1: dropped option client_key \"credential:held\" (a secret with this name is here already`,
	}
	for _, w := range want {
		if !strings.Contains(notes, w) {
			t.Errorf("dry run: notes lack %s: %s", w, notes)
		}
	}
	if u := connURL(t, "q1"); u != "" {
		t.Errorf("a dry run stored q1: %s", u)
	}

	d = mustRun(t, "import", "komando", file)
	notes = asJSON(d["not_imported"])
	for _, w := range want {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %s: %s", w, notes)
		}
	}
	if strings.Contains(asJSON(d), "value-held-here") {
		t.Errorf("the output holds the secret's value: %s", asJSON(d))
	}
	if u := connURL(t, "q1"); u == "" || strings.Contains(u, "held") {
		t.Errorf("q1 URL %q, want the conn without ?creds=credential:held", u)
	}
	// a secret that is not here yet stays: the person sets it after
	if u := connURL(t, "q2"); strings.Contains(u, "credential:held") || !strings.Contains(u, "creds=credential:later") {
		t.Errorf("q2 URL %q, want ?creds=credential:later only", u)
	}
	if v := connOption(t, "pg1", "client_key"); v != "" {
		t.Errorf("pg1 option client_key %q, want it left out", v)
	}
	if v := connOption(t, "pg1", "mask_columns"); v != "email" {
		t.Errorf("pg1 option mask_columns %q, want email (not a reference)", v)
	}
}

// A sealed file brings its own secrets: a conn may name those, with the
// file's value here, also one that was here already with the same value
// (same-here); one that names a secret of this computer the file does
// not hold loses that reference.
func TestImportSealedConnRefs(t *testing.T) {
	invHome(t)
	setSecret(t, "held", "value-held-here")
	setSecret(t, "same-here", "value-same-in-both")
	content := `{"format":"komando-export/1","secrets":{"own-creds":"value-from-file","same-here":"value-same-in-both"},"secrets_needed":["own-creds","same-here"],"conns":[` +
		`{"name":"q1","kind":"nats","url":"tls://192.0.2.30:4222?creds=credential:own-creds&ca=credential:held"},` +
		`{"name":"q2","kind":"nats","url":"tls://192.0.2.31:4222?creds=credential:same-here"}]}`
	sealed, err := sealfile.SealPassphrase([]byte(content), sealPass, sealfile.Made{By: "komando test"})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "b.kmdseal")
	if err := os.WriteFile(file, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	sealPerson(t, sealPass)
	d := mustRun(t, "import", "komando", file)
	if w := `q1: dropped URL option ca \"credential:held\"`; !strings.Contains(asJSON(d["not_imported"]), w) {
		t.Errorf("notes lack %s: %v", w, d["not_imported"])
	}
	if u := connURL(t, "q1"); !strings.Contains(u, "creds=credential:own-creds") || strings.Contains(u, "held") {
		t.Errorf("q1 URL %q, want the file's own ?creds= only", u)
	}
	if u := connURL(t, "q2"); !strings.Contains(u, "creds=credential:same-here") {
		t.Errorf("q2 URL %q, want the file's ?creds=credential:same-here kept", u)
	}
	if strings.Contains(asJSON(d), "value-") {
		t.Errorf("the output holds a value: %s", asJSON(d))
	}
}

// A .env file can come from someone else's project: its URLs get the same
// rule. The note names the conn by the name it got (nats-2 when nats is
// another one).
func TestImportEnvConnRefs(t *testing.T) {
	invHome(t)
	setSecret(t, "held", "value-held-here")
	mustRun(t, "import", "env", writeTemp(t, ".env", "NATS_URL=tls://192.0.2.40:4222\n"))
	file := writeTemp(t, ".env", "NATS_URL=tls://192.0.2.33:4222?creds=credential:held\n")
	d := mustRun(t, "import", "env", file)
	notes := asJSON(d["not_imported"])
	if w := `nats-2: dropped URL option creds \"credential:held\"`; !strings.Contains(notes, w) {
		t.Errorf("notes lack %s: %s", w, notes)
	}
	if strings.Contains(notes, `"nats: dropped`) {
		t.Errorf("a note names the other conn: %s", notes)
	}
	if u := connURL(t, "nats-2"); u == "" || strings.Contains(u, "held") {
		t.Errorf("nats-2 URL %q, want the conn without the reference", u)
	}
	if u := connURL(t, "nats"); !strings.Contains(u, "192.0.2.40") {
		t.Errorf("nats URL %q, want the first conn as it was", u)
	}
}

// The same file imported again, after the person set a secret it names,
// is the same database: the conn is skipped, not added again as q1-2
// without its setting. The stored conn keeps the person's reference. pg1
// was stored with the TLS default komando adds (sslmode=verify-full).
func TestImportConnRefsSameFileAgain(t *testing.T) {
	invHome(t)
	file := writeTemp(t, "exp.json", `{"format":"komando-export/1","conns":[`+
		`{"name":"q1","kind":"nats","url":"tls://192.0.2.30:4222?creds=credential:later"},`+
		`{"name":"pg1","kind":"postgres","url":"postgres://app@192.0.2.32/app?ca=credential:later"}]}`)
	mustRun(t, "import", "komando", file)
	setSecret(t, "later", "value-set-later")
	d := mustRun(t, "import", "komando", file)
	if c := asJSON(d["conns"]); c != "[]" {
		t.Errorf("conns %s, want none added", c)
	}
	for _, n := range []string{"q1-2", "pg1-2"} {
		if u := connURL(t, n); u != "" {
			t.Errorf("%s was added: %s", n, u)
		}
	}
	if u := connURL(t, "q1"); !strings.Contains(u, "creds=credential:later") {
		t.Errorf("q1 URL %q, want it as stored", u)
	}
}
