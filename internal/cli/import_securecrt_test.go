package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// shaped like SecureCRT 9's File > Export Settings
const crtXMLExport = `<?xml version="1.0" encoding="UTF-8"?>
<VanDyke version="3.0">
  <key name="Sessions">
    <key name="Default">
      <dword name="[SSH2] Port">22</dword>
    </key>
    <key name="web1">
      <string name="Hostname">web.example</string>
      <string name="Username">deploy</string>
      <string name="Protocol Name">SSH2</string>
      <dword name="[SSH2] Port">22</dword>
      <string name="Password V2">02:9f3cTOPSECRETCIPHER</string>
      <string name="Identity Filename V2">C:\keys\web.ppk::rawkey</string>
    </key>
    <key name="Prod">
      <key name="DB">
        <key name="db1">
          <string name="Hostname">10.0.0.9</string>
          <string name="Username">ops</string>
          <string name="Protocol Name">SSH2</string>
          <dword name="[SSH2] Port">2222</dword>
          <string name="Firewall Name">bastion</string>
          <string name="Identity Filename V2">/home/me/.ssh/id_ed25519</string>
        </key>
      </key>
    </key>
    <key name="switch">
      <string name="Hostname">192.168.1.2</string>
      <string name="Protocol Name">Telnet</string>
    </key>
  </key>
</VanDyke>
`

// SSH2 sessions become servers with their folder as a group; a telnet
// session, a firewall and a .ppk key are listed; the stored password is
// never read.
func TestImportSecureCRTXML(t *testing.T) {
	p, err := importSecureCRT(tcl, writeTemp(t, "securecrt.xml", crtXMLExport))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Hosts) != 2 {
		t.Fatalf("hosts %+v notes %v", p.Hosts, p.Notes)
	}
	web, db := p.Hosts[0], p.Hosts[1]
	if web.Name != "web1" || web.Address != "web.example" || web.User != "deploy" || web.Port != 0 || web.Identity != "" || len(web.Groups) != 0 {
		t.Errorf("web %+v", web)
	}
	if db.Address != "10.0.0.9" || db.User != "ops" || db.Port != 2222 || db.Identity != "/home/me/.ssh/id_ed25519" || len(db.Groups) != 1 || db.Groups[0] != "prod-db" {
		t.Errorf("db %+v", db)
	}
	notes := strings.Join(p.Notes, "\n")
	for _, want := range []string{"switch: a Telnet session", "web1: its key C:\\keys\\web.ppk is in PuTTY's format", "db1: SecureCRT reaches it through the firewall or jump host bastion"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q: %v", want, p.Notes)
		}
	}
	if seen := fmt.Sprintf("%+v %v", p.Hosts, p.Notes); strings.Contains(seen, "TOPSECRET") {
		t.Errorf("the stored password was read: %s", seen)
	}
	if v := crtXML([]byte(crtXMLExport)); strings.Contains(strings.Join(func() []string {
		var s []string
		for _, x := range v {
			for k, val := range x.vals {
				s = append(s, k+"="+val)
			}
		}
		return s
	}(), " "), "password") {
		t.Error("a password setting was kept")
	}
}

// SecureCRT's Sessions folder: one .ini file a session, dwords in hex,
// subfolders as groups; its own files are skipped.
func TestImportSecureCRTFolder(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("Default.ini", "S:\"Protocol Name\"=SSH2\r\nS:\"Hostname\"=\r\n")
	write("__FolderData__.ini", "S:\"Folder List\"=Prod\r\n")
	write("web1.ini", "S:\"Hostname\"=web.example\r\nS:\"Username\"=deploy\r\nS:\"Protocol Name\"=SSH2\r\nD:\"[SSH2] Port\"=00000016\r\nS:\"Password V2\"=02:TOPSECRET\r\nZ:\"Port Forward Table V2\"=00000000\r\n")
	write("Prod/db1.ini", "S:\"Hostname\"=10.0.0.9\r\nS:\"Username\"=ops\r\nS:\"Protocol Name\"=SSH2\r\nD:\"[SSH2] Port\"=000008ae\r\nS:\"Firewall Name\"=None\r\n")
	write("Prod/serial1.ini", "S:\"Protocol Name\"=Serial\r\n")
	p, err := importSecureCRT(tcl, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Hosts) != 2 {
		t.Fatalf("hosts %+v notes %v", p.Hosts, p.Notes)
	}
	db, web := p.Hosts[0], p.Hosts[1]
	if db.Address != "10.0.0.9" || db.Port != 2222 || len(db.Groups) != 1 || db.Groups[0] != "prod" {
		t.Errorf("db %+v", db)
	}
	if web.Address != "web.example" || web.User != "deploy" || web.Port != 0 {
		t.Errorf("web %+v", web)
	}
	notes := strings.Join(p.Notes, "\n")
	if !strings.Contains(notes, "Prod/serial1: a Serial session") || strings.Contains(notes, "firewall") {
		t.Errorf("notes %v", p.Notes)
	}
	if seen := fmt.Sprintf("%+v %v", p.Hosts, p.Notes); strings.Contains(seen, "TOPSECRET") {
		t.Errorf("the stored password was read: %s", seen)
	}
	// one session's file on its own
	one, err := importSecureCRT(tcl, filepath.Join(dir, "web1.ini"))
	if err != nil || len(one.Hosts) != 1 || one.Hosts[0].Name != "web1" {
		t.Errorf("one file: %v %+v", err, one)
	}
	// nothing to import says where sessions come from
	empty, err := importSecureCRT(tcl, writeTemp(t, "x.xml", "<VanDyke/>"))
	if err != nil || len(empty.Hosts) != 0 || !strings.Contains(strings.Join(empty.Notes, ""), "Export Settings") {
		t.Errorf("empty: %v %+v", err, empty)
	}
}

// The command: a dry run lists them, the real run adds them; FILE is needed.
func TestImportSecureCRTCommand(t *testing.T) {
	invHome(t)
	f := writeTemp(t, "securecrt.xml", crtXMLExport)
	d := mustRun(t, "--dry-run", "import", "securecrt", f)
	if !strings.Contains(strings.Join(strings.Fields(jsonText(d)), " "), "db1") {
		t.Errorf("dry run: %v", d)
	}
	if st := mustState(t); st.Hosts["db1"] != nil {
		t.Error("the dry run added a server")
	}
	mustRun(t, "import", "securecrt", f)
	st := mustState(t)
	if st.Hosts["db1"] == nil || st.Hosts["db1"].Port != 2222 || st.Hosts["web1"] == nil {
		t.Errorf("not imported: %v", st.Hosts)
	}
	wantCode(t, "USAGE", "import", "securecrt")
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// crtXMLFile wraps session keys in an export file shaped like SecureCRT's.
func crtXMLFile(t *testing.T, inner string) string {
	t.Helper()
	return writeTemp(t, "securecrt.xml", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<VanDyke version=\"3.0\">\n"+inner+"\n</VanDyke>\n")
}

const crtSSH = `<string name="Hostname">h.example</string><string name="Protocol Name">SSH2</string>`

// What import securecrt makes of the corners of a file: a key with only
// settings (Default) is not a session; a note is named by the session (and
// its folder, "Prod/DB/switch", never with a leading slash); a session with
// no protocol, or SSH2 and no host, is listed; the group of a folder made of
// punctuation is none; a file with sessions has no "no sessions" note.
func TestImportSecureCRTShapes(t *testing.T) {
	t.Run("notes", func(t *testing.T) {
		p, err := importSecureCRT(tcl, crtXMLFile(t, `<key name="Sessions">
<key name="Default"><dword name="[SSH2] Port">22</dword></key>
<key name="ok">`+crtSSH+`</key>
<key name="top"><string name="Hostname">t.example</string><string name="Protocol Name">Telnet</string></key>
<key name="noproto"><string name="Hostname">n.example</string></key>
<key name="nohost"><string name="Protocol Name">SSH2</string></key>
<key name="Prod"><key name="sw1"><string name="Hostname">s.example</string><string name="Protocol Name">Telnet</string></key>
<key name="DB"><key name="sw2"><string name="Hostname">s2.example</string><string name="Protocol Name">Telnet</string></key></key></key>
</key>`))
		if err != nil {
			t.Fatal(err)
		}
		want := []string{
			"top: a Telnet session; komando imports SSH2 sessions only",
			"noproto: a unnamed session; komando imports SSH2 sessions only",
			"nohost: no host in the session",
			"Prod/sw1: a Telnet session; komando imports SSH2 sessions only",
			"Prod/DB/sw2: a Telnet session; komando imports SSH2 sessions only",
		}
		if len(p.Hosts) != 1 || p.Hosts[0].Name != "ok" || !slices.Equal(p.Notes, want) {
			t.Errorf("hosts %+v\nnotes %q\nwant  %q", p.Hosts, p.Notes, want)
		}
	})
	t.Run("a folder with no letters has no group", func(t *testing.T) {
		p, err := importSecureCRT(tcl, crtXMLFile(t, `<key name="Sessions"><key name="-"><key name="s1">`+crtSSH+`</key></key></key>`))
		if err != nil || len(p.Hosts) != 1 || len(p.Hosts[0].Groups) != 0 {
			t.Errorf("%v %+v", err, p.Hosts)
		}
	})
	t.Run("sessions among other keys", func(t *testing.T) {
		// the Sessions key is found by its name, not as the first key; with
		// two, the first in the file counts
		p, err := importSecureCRT(tcl, crtXMLFile(t, `<key name="Global Options"><string name="Hostname">g.example</string><key name="Sessions"><key name="first">`+crtSSH+`</key></key></key>
<key name="Sessions"><key name="second">`+crtSSH+`</key></key>`))
		if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Name != "first" {
			t.Errorf("%v %+v", err, p.Hosts)
		}
		p, err = importSecureCRT(tcl, crtXMLFile(t, `<key name="Global Options"><string name="Language">en</string></key>
<key name="Sessions"><key name="s1">`+crtSSH+`</key></key>`))
		if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Name != "s1" {
			t.Errorf("%v %+v", err, p.Hosts)
		}
	})
	t.Run("sessions give no note about missing sessions", func(t *testing.T) {
		p, err := importSecureCRT(tcl, writeTemp(t, "securecrt.xml", crtXMLExport))
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range p.Notes {
			if strings.Contains(n, "no SecureCRT sessions") || strings.HasPrefix(n, "Default") {
				t.Errorf("note %q", n)
			}
		}
	})
	t.Run("key file", func(t *testing.T) {
		// only the old setting is set: the empty newer one does not end the search
		p, err := importSecureCRT(tcl, crtXMLFile(t, `<key name="Sessions"><key name="s1">`+crtSSH+`<string name="Identity Filename V2"></string><string name="Identity Filename">/keys/old::rawkey</string></key></key>`))
		if err != nil || len(p.Hosts) != 1 || p.Hosts[0].Identity != "/keys/old" {
			t.Errorf("%v %+v", err, p.Hosts)
		}
		if k := crtKeyFile("", "  ", "/keys/b", "/keys/c"); k != "/keys/b" {
			t.Errorf("crtKeyFile: %q", k)
		}
		if k := crtKeyFile("", " "); k != "" {
			t.Errorf("crtKeyFile with no key: %q", k)
		}
	})
	t.Run("a folder's own top level", func(t *testing.T) {
		// a Sessions folder: a session at the top has no folder in its note
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "serial0.ini"), []byte("S:\"Protocol Name\"=Serial\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := importSecureCRT(tcl, dir)
		if err != nil || len(p.Hosts) != 0 || len(p.Notes) != 1 || !strings.HasPrefix(p.Notes[0], "serial0: a Serial session") {
			t.Errorf("%v %+v", err, p)
		}
	})
}

// A value holds the text inside it, markup included, and a nested element
// does not start a setting of its own; a name is the element's name
// attribute whatever else it carries.
func TestImportSecureCRTXMLValues(t *testing.T) {
	got := crtXML([]byte(`<VanDyke><key name="Sessions"><key name="s1">` +
		`<string name="Hostname" type="x">h.example<b name="Z">y</b></string>` +
		`<string type="t" name="Username">u</string>` +
		`</key></key></VanDyke>`))
	if len(got) != 1 {
		t.Fatalf("sessions %+v", got)
	}
	v := got[0].vals
	if v["hostname"] != "h.exampley" || v["username"] != "u" {
		t.Errorf("values %v", v)
	}
	if _, ok := v["z"]; ok || len(v) != 2 {
		t.Errorf("values %v", v)
	}
}

// The .ini reader leaves out the stored password and the key's passphrase,
// as the XML reader does (they never reach a map the importer could use).
func TestImportSecureCRTINIDropsSecrets(t *testing.T) {
	vals := crtINI("S:\"Hostname\"=web.example\r\nS:\"Password V2\"=02:TOPSECRET\r\nS:\"Password\"=TOPSECRET2\r\nS:\"Key Passphrase\"=TOPSECRET3\r\nD:\"[SSH2] Port\"=00000016\r\nZ:\"Table\"=00000000\r\n")
	if len(vals) != 2 || vals["hostname"] != "web.example" || vals["[ssh2] port"] != "00000016" {
		t.Errorf("values %v", vals)
	}
	for k, v := range vals {
		if strings.Contains(strings.ToLower(k), "password") || strings.Contains(strings.ToLower(k), "passphrase") || strings.Contains(v, "TOPSECRET") {
			t.Errorf("a secret was kept: %s=%s", k, v)
		}
	}
}

// A Sessions folder that cannot be read is an error, not "no sessions": an
// entry that cannot be listed, a link to nothing, a file in komando's own
// folder for an AI agent.
func TestImportSecureCRTFolderErrors(t *testing.T) {
	ini := "S:\"Hostname\"=web.example\r\nS:\"Protocol Name\"=SSH2\r\n"
	t.Run("unreadable folder", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("permission bits do not stop a read on Windows")
		}
		if os.Geteuid() == 0 {
			t.Skip("root reads every folder")
		}
		dir := t.TempDir()
		locked := filepath.Join(dir, "Locked")
		if err := os.Mkdir(locked, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "web1.ini"), []byte(ini), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(locked, 0o700) })
		if _, err := os.ReadDir(locked); err == nil {
			t.Skip("this system reads a folder with no permission")
		}
		p, err := importSecureCRT(tcl, dir)
		if err == nil || p != nil {
			t.Fatalf("an unreadable folder gave a plan: %+v %v", p, err)
		}
		if e := toErr(err); e.Code != "FILE_NOT_FOUND" || !strings.Contains(e.Message, "Locked") {
			t.Errorf("error: %+v", e)
		}
	})
	t.Run("unreadable root", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("permission bits do not stop a read on Windows")
		}
		if os.Geteuid() == 0 {
			t.Skip("root reads every folder")
		}
		dir := filepath.Join(t.TempDir(), "Sessions")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
		if _, err := os.ReadDir(dir); err == nil {
			t.Skip("this system reads a folder with no permission")
		}
		if p, err := importSecureCRT(tcl, dir); err == nil || p != nil {
			t.Fatalf("an unreadable folder gave a plan: %+v %v", p, err)
		}
	})
	t.Run("link to nothing", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "dead.ini")); err != nil {
			t.Skipf("this system makes no links: %v", err)
		}
		p, err := importSecureCRT(tcl, dir)
		if err == nil || p != nil {
			t.Fatalf("a dead link gave a plan: %+v %v", p, err)
		}
		if e := toErr(err); e.Code != "FILE_NOT_FOUND" {
			t.Errorf("error: %+v", e)
		}
	})
	t.Run("agent in komando's folder", func(t *testing.T) {
		invHome(t)
		folder := filepath.Join(os.Getenv("KOMANDO_HOME"), "Sessions")
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, "web1.ini"), []byte(ini), 0o600); err != nil {
			t.Fatal(err)
		}
		setCallerEnv(t, "CLAUDECODE", "1")
		p, err := importSecureCRT(tcl, folder)
		if err == nil || p != nil {
			t.Fatalf("an agent's import of komando's folder gave a plan: %+v %v", p, err)
		}
		if e := toErr(err); e.Code != "SENSITIVE_FILE" {
			t.Errorf("error: %+v", e)
		}
	})
}
