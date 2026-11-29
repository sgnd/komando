package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// windowText records what komando's approval window would show an AI
// agent, and answers allow.
func windowText(t *testing.T, allow bool) *[]string {
	t.Helper()
	setCallerEnv(t, "CLAUDECODE", "1")
	var texts []string
	saved := askOnScreen
	askOnScreen = func(_ *call, text string) (bool, bool) {
		texts = append(texts, text)
		return allow, true
	}
	t.Cleanup(func() { askOnScreen = saved; resetApproval() })
	resetApproval()
	return &texts
}

func TestHostMv(t *testing.T) {
	invHome(t)
	saveSecrets(t, "j")
	mustRun(t, "host", "ssh", "add", "jump", "u@10.0.0.1", "-g", "edge", "-t", "prod", "--sudo-credential", "j")
	mustRun(t, "host", "ssh", "add", "web", "u@10.0.0.2", "--via", "jump")
	mustRun(t, "database", "postgres", "add", "db", "postgres://a@10.0.0.5/app", "--via", "jump")
	if err := store.Update(store.Save(), func(s *store.State) error {
		s.ExecSessions["x1"] = &store.ExecSession{ID: "x1", Host: "jump", Command: "sleep 1"}
		s.Tunnels["t1"] = &store.Tunnel{ID: "t1", Host: "jump", Via: "jump", Kind: "local"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	d := mustRun(t, "host", "ssh", "rename", "jump", "bastion", "--dry-run")
	if d["action"] != "would_rename" || len(d["updated"].([]any)) != 5 {
		t.Errorf("dry run: %v", d)
	}
	st, _ := store.Load()
	if st.Hosts["jump"] == nil || st.Hosts["web"].Via != "jump" {
		t.Fatal("a dry run changed the inventory")
	}

	d = mustRun(t, "host", "ssh", "rename", "jump", "bastion")
	if d["action"] != "renamed" || d["from"] != "jump" || d["to"] != "bastion" {
		t.Errorf("mv: %v", d)
	}
	st, _ = store.Load()
	b := st.Hosts["bastion"]
	if st.Hosts["jump"] != nil || b == nil || b.Name != "bastion" || b.SudoRef != "credential:j" || len(b.Groups) != 1 || len(b.Tags) != 1 {
		t.Fatalf("the entry keeps everything: %+v", b)
	}
	if st.Hosts["web"].Via != "bastion" || st.Conns["db"].Via != "bastion" || st.ExecSessions["x1"].Host != "bastion" ||
		st.Tunnels["t1"].Host != "bastion" || st.Tunnels["t1"].Via != "bastion" {
		t.Errorf("references follow the new name: %+v %+v %+v %+v", st.Hosts["web"], st.Conns["db"], st.ExecSessions["x1"], st.Tunnels["t1"])
	}

	wantCode(t, "NAME_TAKEN", "host", "ssh", "rename", "bastion", "db")
	wantCode(t, "TARGET_NOT_FOUND", "host", "ssh", "rename", "nosuch", "x")
	wantCode(t, "USAGE", "host", "ssh", "rename", "web", "bad name")
	wantCode(t, "USAGE", "host", "ssh", "rename", "web", "all")
	if d := mustRun(t, "host", "ssh", "rename", "web", "web"); d["action"] != "unchanged" {
		t.Errorf("same name: %v", d)
	}
	mustRun(t, "host", "ssh", "rename", "web", "WEB") // only the case changes

	// protected: a person's yes, once
	mustRun(t, "host", "ssh", "add", "prod", "u@10.0.0.9", "--protected")
	wantCode(t, "PROTECTED_TARGET", "host", "ssh", "rename", "prod", "prod1")
	if d := mustRun(t, "host", "ssh", "rename", "prod", "prod1", "--dry-run"); d["_meta"].(map[string]any)["would_be_blocked"] == nil {
		t.Errorf("dry run shows the stop: %v", d)
	}
	texts := windowText(t, true)
	mustRun(t, "host", "ssh", "rename", "prod", "prod1", "--yes")
	if len(*texts) != 1 || !strings.Contains((*texts)[0], "renaming protected host: prod") {
		t.Errorf("one window that says why: %q", *texts)
	}
	st, _ = store.Load()
	if !st.Hosts["prod1"].Protected {
		t.Error("the protected mark stays")
	}
}

func TestConnMv(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "postgres", "add", "db", "postgres://a@10.0.0.5/app", "--protected", "--tag", "x")
	if err := store.Update(store.Save(), func(s *store.State) error {
		s.Tunnels["t1"] = &store.Tunnel{ID: "t1", Host: "h", Conn: "db", Kind: "local"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "PROTECTED_TARGET", "database", "postgres", "rename", "db", "main-db")
	mustRun(t, "database", "postgres", "rename", "db", "main-db", "--yes")
	st, _ := store.Load()
	c := st.Conns["main-db"]
	if c == nil || !c.Protected || len(c.Tags) != 1 || st.Tunnels["t1"].Conn != "main-db" {
		t.Errorf("rename: %+v %+v", c, st.Tunnels["t1"])
	}
}

func TestVpnMv(t *testing.T) {
	invHome(t)
	mustRun(t, "vpn", "socks", "add", "lab", "--proxy-address", "127.0.0.1:1080")
	mustRun(t, "host", "ssh", "add", "h1", "u@10.0.0.1", "--via", "lab")
	mustRun(t, "host", "ssh", "add", "h2", "u@10.0.0.2", "--via", "lab,h1")
	d := mustRun(t, "vpn", "socks", "rename", "lab", "office")
	if d["action"] != "renamed" || len(d["updated"].([]any)) != 2 {
		t.Errorf("vpn mv: %v", d)
	}
	st, _ := store.Load()
	if st.Vpns["office"] == nil || st.Vpns["lab"] != nil || st.Hosts["h1"].Via != "office" || st.Hosts["h2"].Via != "office,h1" {
		t.Errorf("vpn references: %+v %+v", st.Hosts["h1"], st.Hosts["h2"])
	}
	wantCode(t, "TARGET_NOT_FOUND", "vpn", "socks", "rename", "lab", "x")
	wantCode(t, "NAME_TAKEN", "vpn", "socks", "rename", "office", "h1")
	if err := store.Update(store.Save(), func(s *store.State) error {
		s.Sessions["office"] = &store.VpnSession{Vpn: "office", PID: os.Getpid(), StartedAt: time.Now(), LastUsed: time.Now()}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "VPN_IN_USE", "vpn", "socks", "rename", "office", "lab")
}

func TestHostEditMany(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "a", "u@10.0.0.1", "-g", "ubuntu")
	mustRun(t, "host", "ssh", "add", "b", "u@10.0.0.2", "-g", "ubuntu", "--protected")
	mustRun(t, "host", "ssh", "add", "c", "u@10.0.0.3", "-g", "ubuntu", "--protected")
	mustRun(t, "host", "ssh", "add", "d", "u@10.0.0.4")

	saveSecrets(t, "ubuntu-sudo")
	wantCode(t, "PROTECTED_TARGET", "host", "ssh", "edit", "@ubuntu", "--sudo-credential", "ubuntu-sudo")
	d := mustRun(t, "host", "ssh", "edit", "@ubuntu", "--sudo-credential", "ubuntu-sudo", "--dry-run")
	if len(d["changed"].([]any)) != 3 || len(d["protected"].([]any)) != 2 || d["_meta"].(map[string]any)["would_be_blocked"] == nil {
		t.Errorf("dry run lists every server and the stop: %v", d)
	}
	st, _ := store.Load()
	if st.Hosts["a"].SudoRef != "" {
		t.Fatal("a dry run changed the inventory")
	}

	// an AI agent: one window that names every server
	texts := windowText(t, true)
	mustRun(t, "host", "ssh", "edit", "@ubuntu", "--sudo-credential", "ubuntu-sudo", "--yes")
	if len(*texts) != 1 {
		t.Fatalf("one window for the whole command, got %d", len(*texts))
	}
	if w := (*texts)[0]; !strings.Contains(w, "changes 3 servers: a, b, c (protected: b, c)") {
		t.Errorf("window text: %q", w)
	}
	st, _ = store.Load()
	for _, n := range []string{"a", "b", "c"} {
		if st.Hosts[n].SudoRef != "credential:ubuntu-sudo" {
			t.Errorf("%s not changed", n)
		}
	}
	if st.Hosts["d"].SudoRef != "" {
		t.Error("d is not in the group")
	}
	noAgent(t)
	resetApproval()

	// names and selectors together, each server once; the same again changes nothing
	d = mustRun(t, "host", "ssh", "edit", "a", "d", "@ubuntu", "--add-tag", "lab")
	if len(d["changed"].([]any)) != 4 {
		t.Errorf("a, d, b, c: %v", d)
	}
	d = mustRun(t, "host", "ssh", "edit", "a", "d", "--add-tag", "lab")
	if len(d["changed"].([]any)) != 0 || len(d["unchanged"].([]any)) != 2 {
		t.Errorf("nothing to change: %v", d)
	}
	// one server's value only
	wantCode(t, "USAGE", "host", "ssh", "edit", "a", "d", "--address", "10.9.9.9")
	wantCode(t, "TARGET_NOT_FOUND", "host", "ssh", "edit", "a", "nosuch", "--add-tag", "x")
	wantCode(t, "TARGET_EMPTY", "host", "ssh", "edit", "@nosuch", "--add-tag", "x")
	// all or nothing: a bad value for one server stops every change
	wantCode(t, "SSH_KEY_NOT_FOUND", "host", "ssh", "edit", "a", "d", "--key", "nokey")
	// one name keeps its old output
	d = mustRun(t, "host", "ssh", "edit", "a", "--add-tag", "one")
	if d["name"] != "a" || d["changed"] != true {
		t.Errorf("single edit output: %v", d)
	}
}

func writeCSV(t *testing.T, text string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "hosts.csv")
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestImportCSV(t *testing.T) {
	invHome(t)
	if err := vault.Set(store.Save(), "ubuntu-sudo", "pw"); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "host", "ssh", "add", "old", "u@10.0.0.99")
	f := writeCSV(t, "\xef\xbb\xbfName,IP,User,Port,Role,Tags,Sudo_Credential,Protected,Via,Notes\n"+
		"# a comment\n"+
		"bastion,10.0.0.1,ubuntu,,edge,prod,credential:ubuntu-sudo,no,,\n"+
		"web1,10.0.0.11,ubuntu,2222,\"web,ubuntu\",prod,credential:ubuntu-sudo,yes,bastion,front end\n"+
		"old,10.0.0.98,ubuntu,,,,,,,\n")
	d := mustRun(t, "import", "csv", f, "--dry-run")
	if d["action"] != "would_add" || len(d["hosts"].([]any)) != 2 || len(d["skipped"].([]any)) != 1 {
		t.Errorf("dry run: %v", d)
	}
	if st, _ := store.Load(); st.Hosts["web1"] != nil {
		t.Fatal("a dry run imported")
	}
	mustRun(t, "import", "csv", f, "-g", "fleet")
	st, _ := store.Load()
	w := st.Hosts["web1"]
	if w == nil || w.Port != 2222 || w.User != "ubuntu" || !w.Protected || w.Via != "bastion" || w.SudoRef != "credential:ubuntu-sudo" ||
		strings.Join(w.Groups, ",") != "fleet,ubuntu,web" || w.Notes != "front end" {
		t.Errorf("web1: %+v", w)
	}
	if st.Hosts["old"].Address != "10.0.0.99" {
		t.Error("an existing server is skipped without --overwrite")
	}
	mustRun(t, "import", "csv", f, "--overwrite")
	if st, _ := store.Load(); st.Hosts["old"].Address != "10.0.0.98" {
		t.Error("--overwrite replaces it")
	}

	for _, c := range []struct{ text, want string }{
		{"name,address,colour\nx,10.0.0.1,red\n", `does not import: "colour"`},
		{"name,address,env\nx,10.0.0.1,prod\n", `does not import: "env"`},
		{"name,address,password-ref\nx,10.0.0.1,credential:a\n", `does not import: "password-ref"`},
		{"name,address,sudo-ref\nx,10.0.0.1,credential:a\n", `does not import: "sudo-ref"`},
		{"name,user\nx,u\n", "name and an address column"},
		{"name,address,address\n", "appears twice"},
		{"name,address\n", "only the header row"},
		{"name,address,port,protected\nok,10.0.0.1,22,no\nbad name,10.0.0.2,,\ny,10.0.0.3,99999,\nz,10.0.0.4,,maybe\nok,10.0.0.5,,\n",
			"4 rows cannot be imported"},
		{"name,address\nnew1,10.0.0.1\nnew2,10.0.0.2,extra\n", "wrong number of fields"},
	} {
		e := wantCode(t, "USAGE", "import", "csv", writeCSV(t, c.text))
		if !strings.Contains(e.Message, c.want) {
			t.Errorf("%q: %s", c.text, e.Message)
		}
	}
	// checks that need the inventory stop the whole file too
	e := wantCode(t, "USAGE", "import", "csv", writeCSV(t, "name,address,via\nnew1,10.0.0.1,\nnew2,10.0.0.2,nosuch\n"))
	if !strings.Contains(e.Message, "new2") {
		t.Errorf("via check: %s", e.Message)
	}
	if st, _ := store.Load(); st.Hosts["new1"] != nil {
		t.Error("one bad row: nothing is imported")
	}

	// an AI agent cannot point the import at komando's own folder
	setCallerEnv(t, "CLAUDECODE", "1")
	p := filepath.Join(os.Getenv("KOMANDO_HOME"), "x.csv")
	os.WriteFile(p, []byte("name,address\nx,10.0.0.1\n"), 0o600)
	wantCode(t, "SENSITIVE_FILE", "import", "csv", p)
}
