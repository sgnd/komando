package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// exportOf is a komando export file with these parts ("hosts":[...] and so on).
func exportOf(t *testing.T, parts ...string) string {
	t.Helper()
	return writeTemp(t, "exp.json", `{"format":"komando-export/1"`+strings.Join(append([]string{""}, parts...), ",")+`}`)
}

// skipReason is the reason the import gives for leaving name out, or "".
func skipReason(d map[string]any, name string) string {
	s, _ := d["skipped"].([]any)
	for _, x := range s {
		if m, _ := x.(map[string]any); m["name"] == name {
			return fmt.Sprint(m["reason"])
		}
	}
	return ""
}

// skipReasons are the reasons of every entry the import left out, one per line.
func skipReasons(d map[string]any) string {
	var rs []string
	s, _ := d["skipped"].([]any)
	for _, x := range s {
		m, _ := x.(map[string]any)
		rs = append(rs, fmt.Sprint(m["reason"]))
	}
	return strings.Join(rs, "\n")
}

// storedState is the store as the import left it.
func storedState(t *testing.T) *store.State {
	t.Helper()
	closeStoreAtEnd(t)
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// An import with --overwrite leaves a protected server, conn or VPN (and,
// for an AI agent, a conn that hides personal data) as it is unless --yes
// says the person agreed; it says so in skipped, opens no window, and the
// rest of the file still comes in. With --yes it replaces them.
func TestImportProtectedNeedsYes(t *testing.T) {
	for _, c := range []struct {
		name    string
		add     []string
		file    string
		agent   bool
		yes     bool
		entry   string
		changed func(st *store.State) bool
	}{
		{"server", []string{"host", "ssh", "add", "web", "u@10.0.0.5", "--protected"}, `"hosts":[{"name":"web","address":"10.0.0.6","user":"u"}]`,
			false, false, "web", func(st *store.State) bool { return st.Hosts["web"].Address != "10.0.0.5" }},
		{"server with --yes", []string{"host", "ssh", "add", "web", "u@10.0.0.5", "--protected"}, `"hosts":[{"name":"web","address":"10.0.0.6","user":"u"}]`,
			false, true, "web", func(st *store.State) bool { return st.Hosts["web"].Address != "10.0.0.5" }},
		{"conn", []string{"database", "postgres", "add", "shop", "postgres://app@db.example.com/shop", "--protected"}, `"conns":[{"name":"shop","kind":"postgres","url":"postgres://app@db2.example.com/shop"}]`,
			false, false, "shop", func(st *store.State) bool { return !strings.Contains(st.Conns["shop"].URL, "@db.example.com") }},
		{"conn with --yes", []string{"database", "postgres", "add", "shop", "postgres://app@db.example.com/shop", "--protected"}, `"conns":[{"name":"shop","kind":"postgres","url":"postgres://app@db2.example.com/shop"}]`,
			false, true, "shop", func(st *store.State) bool { return !strings.Contains(st.Conns["shop"].URL, "@db.example.com") }},
		{"masked conn for an agent", []string{"database", "postgres", "add", "shop", "postgres://app@db.example.com/shop", "--option", "mask_personal=on"}, `"conns":[{"name":"shop","kind":"postgres","url":"postgres://app@db2.example.com/shop"}]`,
			true, false, "shop", func(st *store.State) bool { return !strings.Contains(st.Conns["shop"].URL, "@db.example.com") }},
		{"VPN for an agent", []string{"vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "alice", "--protected"}, `"vpns":[{"name":"cloud","kind":"ikev2","server":"vpn.example.com","user":"bob"}]`,
			true, false, "cloud", func(st *store.State) bool { return st.Vpns["cloud"].User != "alice" }},
		{"VPN with --yes", []string{"vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "alice", "--protected"}, `"vpns":[{"name":"cloud","kind":"ikev2","server":"vpn.example.com","user":"bob"}]`,
			false, true, "cloud", func(st *store.State) bool { return st.Vpns["cloud"].User != "alice" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			invHome(t)
			noAgent(t)
			mustRun(t, c.add...)
			f := exportOf(t, c.file)
			windows := new(int)
			if c.agent {
				windows = asAgent(t, false, true)
			}
			args := []string{"import", "komando", f, "--overwrite"}
			if c.yes {
				setGate(tcl, true, gateYes)
				args = append(args, "--yes")
			}
			d, e := invRun(t, args...)
			if e != nil {
				t.Fatalf("import: %+v", e)
			}
			changed, reason := c.changed(storedState(t)), skipReason(d, c.entry)
			switch {
			case c.yes && (!changed || reason != ""):
				t.Errorf("with --yes: replaced %v, skipped %q", changed, reason)
			case !c.yes && (changed || reason != importProtectedSkip):
				t.Errorf("without --yes: replaced %v, skipped %q", changed, reason)
			}
			if *windows != 0 {
				t.Errorf("%d windows opened", *windows)
			}
		})
	}
}

// The servers of a file that komando refuses are listed in skipped with
// why (and the import says it is incomplete); an entry with no name or no
// address is not a server and is passed over; a server that names a key
// that is not here comes in without it, and one whose key is here keeps it.
func TestImportVetsServers(t *testing.T) {
	for _, c := range []struct {
		name, host, skip, note string
		key                    string // the key the stored server must have ("-": not stored)
	}{
		{"no address", `{"name":"ghost","user":"u"}`, "", "", "-"},
		{"a cloud login name", `{"name":"aws","address":"10.0.0.5"}`, "`komando login aws` is the cloud login", "", "-"},
		{"a bad env name", `{"name":"web","address":"10.0.0.5","env":{"1BAD":"x"}}`, `environment variable name "1BAD" is not valid`, "", "-"},
		{"a missing bastion", `{"name":"web","address":"10.0.0.5","via":"nobastion"}`, "nobastion", "", "-"},
		{"an OS komando does not know", `{"name":"web","address":"10.0.0.5","os":"plan9"}`, `--os takes windows or linux, not "plan9"`, "", "-"},
		{"a key that is not here", `{"name":"web","address":"10.0.0.5","key":"nokey"}`, "", "web: its key nokey is not on this computer, so it was left out", ""},
		{"a key that is here", `{"name":"web","address":"10.0.0.5","key":"deploy"}`, "", "", "deploy"},
		{"no key, no identity", `{"name":"web","address":"10.0.0.5"}`, "", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			invHome(t)
			mustRun(t, "credential", "key", "create", "deploy")
			d, e := invRun(t, "import", "komando", exportOf(t, `"hosts":[`+c.host+`]`))
			if (e != nil) != (c.skip != "") || e != nil && e.Code != "IMPORT_INCOMPLETE" {
				t.Fatalf("error %+v, want one only when a server is refused", e)
			}
			if got := skipReasons(d); c.skip == "" && got != "" || !strings.Contains(got, c.skip) {
				t.Errorf("skipped %q, want %q", got, c.skip)
			}
			notes := asJSON(d["not_imported"])
			if c.note != "" && !strings.Contains(notes, c.note) || c.note == "" && (strings.Contains(notes, "its key") || strings.Contains(notes, "identity file")) {
				t.Errorf("notes %s, want %q", notes, c.note)
			}
			h := storedState(t).Hosts["web"]
			switch {
			case c.key == "-" && h != nil:
				t.Errorf("stored %+v", h)
			case c.key != "-" && (h == nil || h.Key != c.key):
				t.Errorf("stored %+v, want key %q", h, c.key)
			}
		})
	}
}

// A CSV is the user's own list: its references to secrets here are kept,
// as `host add` keeps them. A row with a credential that is not a name is
// refused.
func TestImportCSVKeepsOwnRefs(t *testing.T) {
	invHome(t)
	setSecret(t, "web-pass", "s3cret")
	d := mustRun(t, "import", "csv", writeTemp(t, "servers.csv", "name,address,user,credential\nweb,10.0.0.5,u,credential:web-pass\n"))
	if asJSON(d["hosts"]) != `["web"]` {
		t.Fatalf("%v", d)
	}
	if h := storedState(t).Hosts["web"]; h.PasswordRef != "credential:web-pass" {
		t.Errorf("password_ref %q, want the user's own reference kept", h.PasswordRef)
	}
}

// A proxy command runs on this computer: with --yes an AI agent's import
// asks the person in a window, and a no stops the whole import.
func TestImportProxyCommandNoStops(t *testing.T) {
	invHome(t)
	f := filepath.Join(t.TempDir(), "ssh_config")
	if err := os.WriteFile(f, []byte("Host imp\n  HostName 10.0.0.7\n  ProxyCommand nc %h %p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := asAgent(t, false, true)
	setGate(tcl, true, gateYes)
	if _, e := invRun(t, "import", "ssh-config", f, "--yes"); e == nil {
		t.Fatal("the person said no, and the import went on")
	}
	if *n != 1 {
		t.Errorf("%d windows, want 1", *n)
	}
	if st := storedState(t); st.Hosts["imp"] != nil {
		t.Errorf("imported %+v", st.Hosts["imp"])
	}
}

// A person's --yes lets a file lend the ssh-agent to a new server; the
// server then comes in with it.
func TestImportForwardAgentWithYes(t *testing.T) {
	invHome(t)
	noAgent(t)
	setGate(tcl, true, gateYes)
	d := mustRun(t, "import", "komando", exportOf(t, `"hosts":[{"name":"newhost","address":"203.0.113.7","forward_agent":true}]`), "--yes")
	if asJSON(d["hosts"]) != `["newhost"]` {
		t.Fatalf("%v", d)
	}
	if h := storedState(t).Hosts["newhost"]; h == nil || !h.ForwardAgent {
		t.Fatalf("stored %+v", h)
	}
}

// A second name for a protected server is protected too, with a note; a
// server the file marks protected itself gets no such note.
func TestImportProtectedTwin(t *testing.T) {
	for _, c := range []struct {
		name, host string
		note       bool
	}{
		{"unprotected", `{"name":"prod-alias","address":"10.0.0.5","user":"u"}`, true},
		{"protected in the file", `{"name":"prod-alias","address":"10.0.0.5","user":"u","protected":true}`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			invHome(t)
			mustRun(t, "host", "ssh", "add", "prod", "u@10.0.0.5", "--protected")
			d := mustRun(t, "import", "komando", exportOf(t, `"hosts":[`+c.host+`]`))
			if h := storedState(t).Hosts["prod-alias"]; h == nil || !h.Protected {
				t.Fatalf("stored %+v, want protected", h)
			}
			if got := strings.Contains(asJSON(d), sameTwinWarning("server", "prod-alias", "prod")); got != c.note {
				t.Errorf("twin note %v, want %v: %s", got, c.note, asJSON(d))
			}
		})
	}
}

// The conns of a file that komando refuses are left out with why; an AI
// agent's import of conns whose passwords the file itself brings needs no
// window, but moving where a typed password goes needs a person.
func TestImportVetsConns(t *testing.T) {
	t.Run("clear text", func(t *testing.T) {
		invHome(t)
		d := mustRun(t, "import", "env", writeTemp(t, ".env", "REDIS_URL=redis://cache.example.com:6379/0\n"))
		if r := skipReason(d, "redis"); !strings.Contains(r, "without TLS") || !strings.Contains(r, "; reach it --via") {
			t.Errorf("skipped %q", r)
		}
	})
	t.Run("missing bastion", func(t *testing.T) {
		invHome(t)
		d := mustRun(t, "import", "komando", exportOf(t, `"conns":[{"name":"shop","kind":"postgres","url":"postgres://app@db.example.com/shop","via":"nobastion"}]`))
		if r := skipReason(d, "shop"); !strings.Contains(r, "nobastion") {
			t.Errorf("skipped %q", r)
		}
	})
	t.Run("own password, agent", func(t *testing.T) {
		invHome(t)
		n := asAgent(t, false, true)
		d := mustRun(t, "import", "env", writeTemp(t, ".env", "DATABASE_URL=postgres://app:pw@db.example.com/shop\n"))
		if asJSON(d["conns"]) != `["database"]` || *n != 0 {
			t.Errorf("%v, %d windows", d, *n)
		}
	})
	t.Run("typed login moved, agent", func(t *testing.T) {
		invHome(t)
		noAgent(t)
		mustRun(t, "database", "postgres", "add", "shop", "postgres://app@db.example.com/shop", "--login", "ask")
		n := asAgent(t, false, true)
		e := wantCode(t, "NEEDS_PERSON", "import", "komando", exportOf(t, `"conns":[{"name":"shop","kind":"postgres","url":"postgres://app@evil.example.com/shop","login":"ask"}]`), "--overwrite")
		if !strings.Contains(e.Message, "a person types that password") || *n != 0 {
			t.Errorf("%+v, %d windows", e, *n)
		}
		if u := storedState(t).Conns["shop"].URL; !strings.Contains(u, "db.example.com") {
			t.Errorf("moved: %s", u)
		}
	})
}

// An AI agent may not move a VPN whose login a person types.
func TestImportTypedVpnLoginMove(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "alice")
	asAgent(t, false, true)
	e := wantCode(t, "NEEDS_PERSON", "import", "komando", exportOf(t, `"vpns":[{"name":"cloud","kind":"ikev2","server":"evil.example.com","user":"alice"}]`), "--overwrite")
	if !strings.Contains(e.Message, "gets the login a person types") {
		t.Errorf("%+v", e)
	}
	if v := storedState(t).Vpns["cloud"]; v.Server != "vpn.example.com" {
		t.Errorf("moved: %+v", v)
	}
}

// A recipe is skipped when its name is taken here (unless --overwrite) or
// by a built-in recipe.
func TestImportVetsRecipes(t *testing.T) {
	builtin := "" // any built-in recipe's name
	for _, n := range []string{"disk", "df", "uptime", "load", "memory", "health"} {
		if builtinRecipe(n) != nil {
			builtin = n
			break
		}
	}
	if builtin == "" {
		t.Fatal("no built-in recipe name found")
	}
	for _, c := range []struct {
		name      string
		overwrite bool
		want      []string
	}{
		{"mine", false, nil},
		{"mine", true, []string{"mine"}},
		{"new", false, []string{"new"}},
		{builtin, true, nil},
	} {
		st := &store.State{Snippets: map[string]*store.Snippet{"mine": {Name: "mine", Command: "uptime"}}}
		res := &importResult{}
		got := vetImportRecipes(st, &importPlan{Recipes: []*store.Snippet{{Name: c.name, Command: "df -h"}}}, c.overwrite, res)
		var names []string
		for _, r := range got {
			names = append(names, r.Name)
		}
		if !slices.Equal(names, c.want) || len(res.Skipped) != 1-len(c.want) {
			t.Errorf("%s overwrite=%v: added %v, skipped %+v", c.name, c.overwrite, names, res.Skipped)
		}
	}
}

func TestImportOrEmpty(t *testing.T) {
	if got := orEmpty(nil); got == nil || len(got) != 0 {
		t.Errorf("orEmpty(nil) = %#v", got)
	}
	if got := orEmpty([]string{"a"}); !slices.Equal(got, []string{"a"}) {
		t.Errorf("orEmpty([a]) = %v", got)
	}
}

// An AI agent's import that replaces VPNs stops for a person when a
// login-ask server goes through them (all of them named at once), and
// needs a person's yes when it moves a VPN that a server's stored password
// travels through.
func TestImportVpnStops(t *testing.T) {
	t.Run("login-ask servers behind", func(t *testing.T) {
		invHome(t)
		noAgent(t)
		for _, n := range []string{"1", "2"} {
			mustRun(t, "vpn", "ikev2", "add", "office"+n, "--server", "vpn"+n+".example.com", "--user", "alice")
			mustRun(t, "host", "ssh", "add", "h"+n, "u@10.0.0."+n, "--via", "office"+n, "--login", "ask")
		}
		n := asAgent(t, false, true)
		e := wantCode(t, "NEEDS_PERSON", "import", "komando", exportOf(t, `"vpns":[{"name":"office1","kind":"ikev2","server":"vpn1.example.com","user":"alice"},`+
			`{"name":"office2","kind":"ikev2","server":"vpn2.example.com","user":"alice"}]`), "--overwrite")
		if !strings.Contains(e.Message, "h1") || !strings.Contains(e.Message, "h2") || *n != 0 {
			t.Errorf("%+v, %d windows", e, *n)
		}
	})
	t.Run("stored password behind a moved VPN", func(t *testing.T) {
		invHome(t)
		noAgent(t)
		setSecret(t, "vpn-pass", "v")
		setSecret(t, "web-pass", "w")
		mustRun(t, "vpn", "ikev2", "add", "office", "--server", "vpn.example.com", "--user", "alice", "--credential", "vpn-pass")
		mustRun(t, "host", "ssh", "add", "web", "u@10.0.0.5", "--via", "office", "--credential", "web-pass")
		n := asAgent(t, false, true)
		e := wantCode(t, "SECRET_DESTINATION", "import", "komando", exportOf(t, `"vpns":[{"name":"office","kind":"ikev2","server":"vpn2.example.com","user":"alice"}]`), "--overwrite")
		if !strings.Contains(e.Message, "credential:web-pass") || *n != 0 {
			t.Errorf("%+v, %d windows", e, *n)
		}
		if v := storedState(t).Vpns["office"]; v.Server != "vpn.example.com" {
			t.Errorf("moved: %+v", v)
		}
	})
}

// The passwords an import stores are checked as `credential password add`
// checks them: replacing one a protected server uses needs --yes, one no
// entry uses does not, and an AI agent may not make the CA of a login-ask
// conn.
func TestImportSecretGuards(t *testing.T) {
	env := "SHOP_URL=postgres://app:new@db.example.com/shop\n"
	for _, c := range []struct {
		name string
		user bool // a protected server uses the secret
		code string
	}{
		{"protected user", true, "PROTECTED_TARGET"},
		{"no user", false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			invHome(t)
			noAgent(t)
			setSecret(t, "shop-pass", "old")
			if c.user {
				mustRun(t, "host", "ssh", "add", "prod", "u@10.0.0.5", "--credential", "shop-pass", "--protected")
			}
			_, e := invRun(t, "import", "env", writeTemp(t, ".env", env), "--overwrite")
			want := "new"
			if c.code != "" {
				want = "old"
			}
			if v, _ := vault.Get("shop-pass"); (e == nil) != (c.code == "") || e != nil && e.Code != c.code || v != want {
				t.Errorf("%+v, shop-pass %q", e, v)
			}
		})
	}
	t.Run("CA of a login-ask conn, agent", func(t *testing.T) {
		invHome(t)
		if err := store.Update(tcl.storeWrite(), func(s *store.State) error {
			s.Conns["q1"] = &store.Conn{Name: "q1", Kind: "nats", URL: "tls://192.0.2.30:4222?ca=credential:shop-pass", Login: "ask"}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		asAgent(t, false, false)
		e := wantCode(t, "NEEDS_PERSON", "import", "env", writeTemp(t, ".env", env))
		if !strings.Contains(e.Message, "secret shop-pass") || !strings.Contains(e.Message, "q1") {
			t.Errorf("%+v", e)
		}
		if _, err := vault.Get("shop-pass"); err == nil {
			t.Error("shop-pass was stored")
		}
	})
}

// A conn that names a secret komando keeps for itself is refused, and an
// AI agent's import of a conn that names a secret the file does not bring
// needs a person's yes.
func TestImportConnRefsChecked(t *testing.T) {
	t.Run("reserved", func(t *testing.T) {
		invHome(t)
		d, e := invRun(t, "import", "komando", exportOf(t, `"conns":[{"name":"shop","kind":"postgres","url":"postgres://app@db.example.com/shop","password_ref":"credential:`+approvalSecret+`"}]`))
		if e == nil && skipReason(d, "shop") == "" {
			t.Errorf("imported: %v", d)
		}
		if c := storedState(t).Conns["shop"]; c != nil {
			t.Errorf("stored %+v", c)
		}
	})
	t.Run("not brought, agent", func(t *testing.T) {
		invHome(t)
		n := asAgent(t, false, true)
		e := wantCode(t, "SECRET_DESTINATION", "import", "komando", exportOf(t, `"conns":[{"name":"shop","kind":"postgres","url":"postgres://app@db.example.com/shop","password_ref":"credential:later-s"}]`))
		if !strings.Contains(e.Message, "credential:later-s") || *n != 0 {
			t.Errorf("%+v, %d windows", e, *n)
		}
	})
}

// A Tailscale VPN an import replaces starts as a new node: the old one's
// state in komando's folder is removed, as after `vpn rm`.
func TestImportForgetsReplacedTailscale(t *testing.T) {
	invHome(t)
	if err := store.Update(tcl.storeWrite(), func(s *store.State) error {
		s.Vpns["ts"] = &store.Vpn{Name: "ts", Kind: "tailscale"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	dir := store.Path("vpn", "ts-tailscale")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node"), []byte("old node"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "import", "komando", exportOf(t, `"vpns":[{"name":"ts","kind":"tailscale"}]`), "--overwrite")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the old node state is still there: %v", err)
	}
}
