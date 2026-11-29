package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/sealfile"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// testdata/export_v0_17_5.json was written by the last format 2 release's own
// `export --to` (in a temp home, with throwaway secrets): two servers, one
// with password, sudo and env references in the old spelling, a database
// conn and a VPN with one each. export_v0_17_5_no_refs.json is the same
// release's export of the server without a reference.

// wantNothingImported checks that the home is as it was: no server, conn
// or VPN, and no secret.
func wantNothingImported(t *testing.T) {
	t.Helper()
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Hosts)+len(st.Conns)+len(st.Vpns) != 0 {
		t.Errorf("an entry was imported: %d servers, %d conns, %d VPNs", len(st.Hosts), len(st.Conns), len(st.Vpns))
	}
	if names, _ := vault.List(); len(names) != 0 {
		t.Errorf("a secret was imported: %v", names)
	}
}

// An export file from v0.17 with references in the old spelling is
// refused whole, also as a dry run: the import cannot link them, and
// clearing them would leave the servers without their passwords.
func TestImportOldExportRefused(t *testing.T) {
	invHome(t)
	file := filepath.Join("testdata", "export_v0_17_5.json")
	for _, args := range [][]string{{"import", "komando", file}, {"import", "komando", file, "--dry-run"}} {
		e := wantCode(t, "REFERENCE_UNSUPPORTED", args...)
		for _, w := range []string{file, "before v0.18.0", "host web1 password_ref", "nothing was imported"} {
			if !strings.Contains(e.Message, w) {
				t.Errorf("%v: message lacks %q: %s", args, w, e.Message)
			}
		}
		for _, w := range []string{"komando " + store.LastFormat2Release, "komando doctor"} {
			if !strings.Contains(e.Hint, w) {
				t.Errorf("%v: hint lacks %q: %s", args, w, e.Hint)
			}
		}
		if strings.Contains(e.Message+e.Hint, "throwaway") {
			t.Errorf("%v: the error holds a value", args)
		}
	}
	wantNothingImported(t)
}

// The same release's export with no reference imports: it loses nothing.
func TestImportOldExportWithoutReferences(t *testing.T) {
	invHome(t)
	d := mustRun(t, "import", "komando", filepath.Join("testdata", "export_v0_17_5_no_refs.json"))
	if asJSON(d["hosts"]) != `["web2"]` {
		t.Fatalf("%v", d)
	}
	if h := mustState(t).Hosts["web2"]; h == nil || h.Address != "192.0.2.11" {
		t.Errorf("web2 %+v", h)
	}
}

// A file of this release, references in the new spelling, imports with
// them: a secret that is not here yet keeps its reference, to be set after.
func TestImportNewExportKeepsReferences(t *testing.T) {
	sealLab(t)
	file := filepath.Join(t.TempDir(), "backup.json")
	mustRun(t, "export", "--to", file)
	if b, _ := os.ReadFile(file); !strings.Contains(string(b), `"format": "komando-export/1"`) || !strings.Contains(string(b), "credential:web1-pass") {
		t.Fatalf("the export: %s", b)
	}
	invHome(t)
	d := mustRun(t, "import", "komando", file)
	if asJSON(d["hosts"]) != `["web1","web2"]` {
		t.Fatalf("%v", d)
	}
	st := mustState(t)
	if st.Hosts["web1"].SudoRef != "credential:web1-pass" || st.Conns["shop"].PasswordRef != "credential:shop-pass" {
		t.Errorf("web1 %+v, shop %+v", st.Hosts["web1"], st.Conns["shop"])
	}
}

// A value of this release that only starts with "secret:" and holds no
// name v0.17 could save is plain text: it exports and imports again.
func TestImportNewExportPlainSecretText(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web9", "deploy@192.0.2.19", "--env", "MODE=secret:a b")
	file := filepath.Join(t.TempDir(), "backup.json")
	mustRun(t, "export", "--to", file)
	invHome(t)
	d := mustRun(t, "import", "komando", file)
	if asJSON(d["hosts"]) != `["web9"]` {
		t.Fatalf("%v", d)
	}
	if h := mustState(t).Hosts["web9"]; h == nil || h.Env["MODE"] != "secret:a b" {
		t.Errorf("web9 %+v", h)
	}
}

// One old reference among new ones refuses the whole file, wherever it
// is: nothing is written.
func TestImportMixedExportRefused(t *testing.T) {
	web1 := `{"name":"web1","address":"192.0.2.10","password_ref":"credential:web1-pw"}`
	for field, doc := range map[string]string{
		"vpn ts psk_ref":           `"hosts":[` + web1 + `],"vpns":[{"name":"ts","kind":"wireguard","key_ref":"credential:wg-key","psk_ref":"secret:wg-psk"}]`,
		"conn pg1 url ca":          `"hosts":[` + web1 + `],"conns":[{"name":"pg1","kind":"postgres","url":"postgres://app@192.0.2.20/app?ca=secret:db-ca","password_ref":"credential:db-pass"}]`,
		"conn pg1 option password": `"hosts":[` + web1 + `],"conns":[{"name":"pg1","kind":"postgres","url":"postgres://app@192.0.2.20/app","options":{"password":"secret:pg"}}]`,
		"host web3 env API_TOKEN":  `"hosts":[` + web1 + `,{"name":"web3","address":"192.0.2.12","env":{"API_TOKEN":"secret:api-token"}}]`,
		"host web3 winrm.ca":       `"hosts":[` + web1 + `,{"name":"web3","address":"192.0.2.12","transport":"winrm","winrm":{"ca":"secret:win-ca"}}]`,
	} {
		t.Run(field, func(t *testing.T) {
			invHome(t)
			file := writeTemp(t, "mixed.json", `{"format":"komando-export/1",`+doc+`}`)
			e := wantCode(t, "REFERENCE_UNSUPPORTED", "import", "komando", file, "--overwrite")
			if !strings.Contains(e.Message, field) || strings.Contains(e.Message, "web1") {
				t.Errorf("message names %q only: %s", field, e.Message)
			}
			wantNothingImported(t)
		})
	}
}

// A sealed backup from v0.17 holds the same document with its secrets:
// it is refused once open, before any secret is stored.
func TestImportOldSealedExportRefused(t *testing.T) {
	invHome(t)
	doc, err := os.ReadFile(filepath.Join("testdata", "export_v0_17_5.json"))
	if err != nil {
		t.Fatal(err)
	}
	// the secrets part of a v0.17 sealed file (export_sealed.go of the last format 2 release)
	content := strings.Replace(string(doc), `"format": "komando-export/1",`,
		`"format": "komando-export/1", "secrets": {"web1-pw": "throwaway-one", "db-pass": "throwaway-two"},`, 1)
	sealed, err := sealfile.SealPassphrase([]byte(content), sealPass, sealfile.Made{By: "komando " + store.LastFormat2Release})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "old.kmdseal")
	if err := os.WriteFile(file, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	sealPerson(t, sealPass)
	e := wantCode(t, "REFERENCE_UNSUPPORTED", "import", "komando", file)
	if !strings.Contains(e.Message, "before v0.18.0") || strings.Contains(e.Message+e.Hint, "throwaway") {
		t.Errorf("%+v", e)
	}
	wantNothingImported(t)
}

// A dropped reference says why: a secret of that name is here already, or
// the file named it another way than credential:NAME.
func TestImportDropNoteSaysWhy(t *testing.T) {
	invHome(t)
	setSecret(t, "web1-pw", "mine")
	file := writeTemp(t, "exp.json", `{"format":"komando-export/1","conns":[`+
		`{"name":"pg1","kind":"postgres","url":"postgres://app@192.0.2.20/app","password_ref":"credential:web1-pw"},`+
		`{"name":"pg2","kind":"postgres","url":"postgres://app@192.0.2.21/app","password_ref":"env:HOME"}]}`)
	d := mustRun(t, "import", "komando", file)
	notes := asJSON(d["not_imported"])
	for _, w := range []string{
		`pg1: dropped password_ref \"credential:web1-pw\" (a secret with this name is here already`,
		`pg2: dropped password_ref \"env:HOME\" (a file may name a secret only as credential:NAME`,
	} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %s: %s", w, notes)
		}
	}
}

// The export's format string stays komando-export/1: the iPhone app reads
// a --for-phone file only with it (komando-apps PhoneInventory.swift,
// ExportDocument.format), so an old file is told by its references, not
// by a new format.
func TestExportFormatUnchanged(t *testing.T) {
	if exportFormat != "komando-export/1" {
		t.Errorf("exportFormat is %q: the phone app reads komando-export/1 only", exportFormat)
	}
}
