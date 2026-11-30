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
func nullEntryRun(t *testing.T, file string) (map[string]any, *out.Error) {
	t.Helper()
	return nullEntryRunSource(t, "komando", file)
}

// nullEntryRunSource is `import SOURCE FILE --dry-run` for a source other
// than komando (a dry run reads the file and plans, which is where an
// entry that is null or empty is met).
func nullEntryRunSource(t *testing.T, source, file string, flags ...string) (d map[string]any, e *out.Error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("import %s panicked: %v", source, r)
		}
	}()
	return invRun(t, append([]string{"import", source, file}, flags...)...)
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

// A list key in another case ("Hosts", "HOSTS") fills the same list when
// the file is read, so its null entry is refused the same way, also when a
// key in the usual case comes first with an empty list.
func TestImportKomandoRefusesNullEntryAnyKeyCase(t *testing.T) {
	for _, form := range []string{"plain", "envelope", "sealed"} {
		for _, lists := range []string{`"Hosts":[null]`, `"hosts":[],"HOSTS":[null]`, `"Recipes":[{"name":"my-df","command":"df -h"},null]`} {
			t.Run(form+" "+lists, func(t *testing.T) {
				invHome(t)
				noAgent(t)
				doc := `{"format":"komando-export/1",` + lists + `}`
				file := writeTemp(t, "exp.json", doc)
				switch form {
				case "envelope":
					file = writeTemp(t, "exp.json", `{"data":`+doc+`}`)
				case "sealed":
					file = sealedExport(t, doc)
					sealPerson(t, sealPass)
				}
				_, e := nullEntryRun(t, file)
				if e == nil || e.Code != "USAGE" || !strings.Contains(e.Message, "] is null") {
					t.Fatalf("want USAGE naming the null entry, got %+v", e)
				}
				if n := nullEntryStored(t); n != 0 {
					t.Errorf("%d entries came in", n)
				}
			})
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

// Every other importer meets a null, empty or half-written entry in its
// file (a kubeconfig list entry that is null, a registry or connection
// that is null, an empty row, a section with nothing in it) without a
// crash: it takes what it can and leaves the rest, or refuses the file
// with USAGE. Each case says which. These pin what was probed; none of
// them found a defect.
func TestImportOtherSourcesTakeNullAndEmptyEntries(t *testing.T) {
	for _, c := range []struct{ src, name, body, usage string }{
		{"kubeconfig", "kubeconfig", "apiVersion: v1\nkind: Config\nclusters: [null]\nusers: [null]\ncontexts: [null]\ncurrent-context: a\n", "no contexts"},
		{"kubeconfig", "kubeconfig", "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster: null\nusers:\n- name: u\n  user: null\ncontexts:\n- name: a\n  context: null\n", ""},
		{"kubeconfig", "kubeconfig", "clusters:\n- null\nusers:\n- {}\ncontexts:\n- {}\n", ""},
		{"kubeconfig", "kubeconfig", "null\n", "no contexts"},
		{"docker", "config.json", `{"auths":{"r.example.com":null},"credHelpers":{"x.example.com":null}}`, ""},
		{"docker", "config.json", `{"auths":null,"credHelpers":null,"credsStore":null}`, ""},
		{"docker", "config.json", `{"auths":{"":{}}}`, ""},
		{"dbeaver", "data-sources.json", `{"connections":{"a":null,"b":{"name":"B","provider":"postgresql","configuration":null}}}`, ""},
		{"dbeaver", "data-sources.json", `{"connections":null}`, ""},
		{"dbeaver", "data-sources.json", `{"connections":{"a":{}}}`, ""},
		{"filezilla", "sitemanager.xml", `<FileZilla3><Servers><Server/><Folder/><Folder><Server/></Folder></Servers></FileZilla3>`, ""},
		{"filezilla", "sitemanager.xml", `<FileZilla3><Servers><Server><Host/><Port/><Protocol/></Server></Servers></FileZilla3>`, ""},
		{"securecrt", "export.xml", `<?xml version="1.0"?><VanDyke><key name="Sessions"><key name="a"/><key/></key></VanDyke>`, ""},
		{"securecrt", "export.xml", `<?xml version="1.0"?><VanDyke><key name="Sessions"><key name="a"><dword name="[SSH2] Port"/><string name="Hostname"/></key></key></VanDyke>`, ""},
		{"csv", "servers.csv", "name,address\n,\n", "no name"},
		{"csv", "servers.csv", "name\n", "needs a name and an address column"},
		{"csv", "servers.csv", "", "the file is empty"},
		{"mobaxterm", "s.mxtsessions", "[Bookmarks]\nSubRep=\nImgNum=42\nx=\n", ""},
		{"mobaxterm", "s.mxtsessions", "", ""},
		{"putty", "putty.reg", "Windows Registry Editor Version 5.00\n\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\a]\n\"HostName\"=\"\"\n\"PortNumber\"=dword:\n", ""},
		{"ssh-config", "config", "Host\n", ""},
		{"ssh-config", "config", "Host *\nHost a\n  HostName\n  ProxyCommand\n  ProxyJump\n  Include\n", ""},
		{"pgpass", ".pgpass", ":::::\n::::\n\\:\\:\\:\\:\\:\n", ""},
		{"mycnf", ".my.cnf", "[client]\nhost=\nuser=\nport=x\npassword=\n[mysql]\n[", ""},
		{"env", ".env", "DATABASE_URL=\nREDIS_URL=\n=x\nX\n", ""},
		{"rclone", "rclone.conf", "[a]\ntype = sftp\n[b]\n[c]\ntype=sftp\nhost=\n", ""},
		{"aws", "config", "[profile]\n[profile a]\n[default]\n", ""},
	} {
		t.Run(fmt.Sprintf("%s %.30q", c.src, c.body), func(t *testing.T) {
			invHome(t)
			_, e := nullEntryRunSource(t, c.src, writeTemp(t, c.name, c.body), "--dry-run")
			switch {
			case c.usage == "" && e != nil:
				t.Fatalf("want the file taken, got %s: %s", e.Code, e.Message)
			case c.usage != "" && (e == nil || e.Code != "USAGE" || !strings.Contains(e.Message, c.usage)):
				t.Fatalf("want USAGE with %q, got %+v", c.usage, e)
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
		`{"format":"komando-export/1","Hosts":[null]}`,
		`{"format":"komando-export/1","hosts":[],"HOSTS":[null]}`,
		`{"format":"komando-export/1","Recipes":[{"name":"r","command":"df"},null]}`,
		`[null]`,
		`null`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) { nullEntryProperty(t, raw) })
}
