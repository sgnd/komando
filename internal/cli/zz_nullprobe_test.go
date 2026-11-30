package cli

import (
	"fmt"
	"testing"
)

// TestZZNullProbe (probe only, never committed): each importer of a file
// gets a file with null or empty entries; a panic is printed, never thrown.
func TestZZNullProbe(t *testing.T) {
	for _, c := range []struct{ src, name, body string }{
		{"kubeconfig", "kubeconfig", "apiVersion: v1\nkind: Config\nclusters: [null]\nusers: [null]\ncontexts: [null]\ncurrent-context: a\n"},
		{"kubeconfig", "kubeconfig", "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster: null\nusers:\n- name: u\n  user: null\ncontexts:\n- name: a\n  context: null\n"},
		{"docker", "config.json", `{"auths":{"r.example.com":null},"credHelpers":{"x.example.com":null}}`},
		{"dbeaver", "data-sources.json", `{"connections":{"a":null,"b":{"name":"B","provider":"postgresql","configuration":null}}}`},
		{"dbeaver", "data-sources.json", `{"connections":null}`},
		{"filezilla", "sitemanager.xml", `<FileZilla3><Servers><Server/><Folder/><Folder><Server/></Folder></Servers></FileZilla3>`},
		{"securecrt", "export.xml", `<?xml version="1.0"?><VanDyke><key name="Sessions"><key name="a"/><key/></key></VanDyke>`},
		{"csv", "servers.csv", "name,address\n,\n"},
		{"mobaxterm", "s.mxtsessions", "[Bookmarks]\nSubRep=\nImgNum=42\nx=\n"},
		{"putty", "putty.reg", "Windows Registry Editor Version 5.00\n\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\a]\n"},
		{"komando", "exp.json", `{"format":"komando-export/1","hosts":[null]}`},
		{"komando", "exp.json", `{"format":"komando-export/1","conns":[null]}`},
		{"komando", "exp.json", `{"format":"komando-export/1","vpns":[null]}`},
		{"komando", "exp.json", `{"format":"komando-export/1","recipes":[null]}`},
		{"komando", "exp.json", `{"format":"komando-export/1","hosts":[{"name":"w","address":"10.0.0.5","winrm":null,"env":null,"labels":null}],"secrets_needed":[null],"keys_needed":[null],"deny_rules":[null],"settings":{"audit":null}}`},
		{"komando", "exp.json", `{"format":"komando-export/1","hosts":null,"conns":null,"vpns":null,"recipes":null}`},
	} {
		invHome(t)
		file := writeTemp(t, c.name, c.body)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Logf("PROBE %s %.60q: PANIC %v", c.src, c.body, r)
				}
			}()
			_, e := invRun(t, "import", c.src, file, "--dry-run")
			res := "ok"
			if e != nil {
				res = e.Code + ": " + e.Message
			}
			t.Logf("PROBE %s %.60q: %s", c.src, c.body, fmt.Sprintf("%.160s", res))
		}()
	}
}
