package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// nullEntryLists is every list an export file holds, with one valid entry of it.
var nullEntryLists = []struct{ list, valid string }{
	{"hosts", `{"name":"web","address":"10.0.0.5","user":"u"}`},
	{"conns", `{"name":"shop","kind":"postgres","url":"postgres://app@db.example.com/shop"}`},
	{"vpns", `{"name":"office","kind":"ikev2","server":"vpn.example.com","user":"alice"}`},
	{"recipes", `{"name":"my-df","command":"df -h"}`},
	{"secrets_needed", `"web-pass"`},
	{"keys_needed", `"deploy"`},
	{"deny_rules", `"rm -rf /srv"`},
}

// nullEntryRun is `import komando FILE` that reports a panic as a failure
// of the test, not a crash of the whole run.
func nullEntryRun(t *testing.T, file string) (d map[string]any, e *out.Error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("import komando panicked: %v", r)
		}
	}()
	return invRun(t, "import", "komando", file)
}

// nullEntryStored is how many servers, conns, VPNs and recipes the store holds.
func nullEntryStored(t *testing.T) int {
	t.Helper()
	closeStoreAtEnd(t)
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	return len(st.Hosts) + len(st.Conns) + len(st.Vpns) + len(st.Snippets)
}

// An export file with a null entry in any of its lists (a file komando
// never writes) is refused whole with USAGE naming the list and the
// position, from a plain file, from one inside the `data` envelope and
// from a sealed one, and nothing comes in.
func TestImportKomandoRefusesNullListEntry(t *testing.T) {
	for _, form := range []string{"plain", "envelope", "sealed"} {
		for _, c := range nullEntryLists {
			for _, at := range []int{0, 1} {
				t.Run(fmt.Sprintf("%s %s[%d]", form, c.list, at), func(t *testing.T) {
					invHome(t)
					noAgent(t)
					entries := "null"
					if at == 1 {
						entries = c.valid + ",null," + c.valid
					}
					doc := `{"format":"komando-export/1","` + c.list + `":[` + entries + `]}`
					file := writeTemp(t, "exp.json", doc)
					switch form {
					case "envelope":
						file = writeTemp(t, "exp.json", `{"data":`+doc+`}`)
					case "sealed":
						file = sealedExport(t, doc)
						sealPerson(t, sealPass)
					}
					_, e := nullEntryRun(t, file)
					if want := fmt.Sprintf("%s[%d] is null", c.list, at); e == nil || e.Code != "USAGE" || !strings.Contains(e.Message, want) {
						t.Fatalf("want USAGE naming %q, got %+v", want, e)
					}
					if n := nullEntryStored(t); n != 0 {
						t.Errorf("%d entries came in", n)
					}
				})
			}
		}
	}
}

// A list that is null as a whole, or an entry that is only empty, is not
// a null entry: komando writes `null` for a list with nothing in it. The
// paired case of TestImportKomandoRefusesNullListEntry, so its check can
// be told to fail only on an entry.
func TestImportKomandoAcceptsNullList(t *testing.T) {
	for _, form := range []string{"plain", "sealed"} {
		t.Run(form, func(t *testing.T) {
			invHome(t)
			noAgent(t)
			doc := `{"format":"komando-export/1","hosts":null,"conns":null,"vpns":null,"recipes":null,"secrets_needed":null,"keys_needed":null,"deny_rules":null}`
			file := writeTemp(t, "exp.json", doc)
			if form == "sealed" {
				file = sealedExport(t, doc)
				sealPerson(t, sealPass)
			}
			if _, e := nullEntryRun(t, file); e != nil {
				t.Fatalf("%+v", e)
			}
		})
	}
}

// The shape the fuzz target checks: a file that passes refuseNullEntries
// has no nil entry in any list once decoded, and planFromExport takes it.
func nullEntryProperty(t testing.TB, raw []byte) {
	var f exportFile
	if json.Unmarshal(raw, &f) != nil {
		return
	}
	if refuseNullEntries("fuzz.json", raw) != nil {
		return
	}
	for i, h := range f.Hosts {
		if h == nil {
			t.Fatalf("hosts[%d] is nil after the check passed: %q", i, raw)
		}
	}
	for i, c := range f.Conns {
		if c == nil {
			t.Fatalf("conns[%d] is nil after the check passed: %q", i, raw)
		}
	}
	for i, v := range f.Vpns {
		if v == nil {
			t.Fatalf("vpns[%d] is nil after the check passed: %q", i, raw)
		}
	}
	for i, r := range f.Recipes {
		if r == nil {
			t.Fatalf("recipes[%d] is nil after the check passed: %q", i, raw)
		}
	}
	_ = store.RefuseOldExport("fuzz.json", f.Hosts, f.Conns, f.Vpns, nil)
	planFromExport(tcl, f)
}

// FuzzImportExportShape feeds the decoded shape of an export file (any
// JSON the format could hold, null entries and null lists among them)
// to the check and to the plan. The seeds run with every `go test`.
func FuzzImportExportShape(f *testing.F) {
	f.Setenv("KOMANDO_HOME", f.TempDir())
	f.Setenv("KOMANDO_VAULT_PASS", "test-passphrase-long-enough")
	f.Cleanup(store.Close)
	for _, s := range []string{
		`{"format":"komando-export/1"}`,
		`{"format":"komando-export/1","hosts":[null]}`,
		`{"format":"komando-export/1","hosts":[{"name":"w","address":"10.0.0.5"},null]}`,
		`{"format":"komando-export/1","conns":[null],"vpns":[null],"recipes":[null]}`,
		`{"format":"komando-export/1","hosts":null,"conns":null,"vpns":null,"recipes":null}`,
		`{"format":"komando-export/1","hosts":[{"name":"w","address":"10.0.0.5","winrm":null,"env":null,"labels":null}]}`,
		`{"format":"komando-export/1","secrets_needed":[null],"keys_needed":[null],"deny_rules":[null]}`,
		`{"format":"komando-export/1","hosts":[{"name":"w","address":"10.0.0.5","proxy_command":"nc %h"}],"settings":{"audit":null}}`,
		`{"format":"komando-export/1","hosts":{}}`,
		`{"format":"komando-export/1","hosts":[[null]]}`,
		`[null]`,
		`null`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) { nullEntryProperty(t, raw) })
}
