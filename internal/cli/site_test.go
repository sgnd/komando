package cli

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
)

// rowOf is the row called name in the data of `komando list`.
func rowOf(t *testing.T, d map[string]any, name string) map[string]any {
	t.Helper()
	rows, _ := d["targets"].([]any)
	for _, r := range rows {
		if m, _ := r.(map[string]any); m["name"] == name {
			return m
		}
	}
	t.Fatalf("no row %q in %v", name, d)
	return nil
}

// A site is saved, shown, listed, changed, renamed and removed like any
// entry, and its origin is the reduced form of its address.
func TestSiteSaveShowListChange(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "bastion", "u@10.0.0.1")
	d := mustRun(t, "site", "web", "add", "grafana", "https://Grafana.Corp.Example:443/d/overview?x=1", "--via", "bastion", "--tag", "dash")
	if d["kind"] != "web" || d["origin"] != "https://grafana.corp.example" || d["via"] != "bastion" || d["action"] != "added" {
		t.Errorf("add: %v", d)
	}
	if u, _ := d["url"].(string); !strings.HasSuffix(u, "/d/overview?x=1") {
		t.Errorf("the page it starts on is kept: %v", d["url"])
	}
	if d["password_ref"] != nil || d["login"] != "none" {
		t.Errorf("a site holds no password: %v", d)
	}
	if s := mustRun(t, "site", "web", "show", "grafana"); s["origin"] != "https://grafana.corp.example" || s["name"] != "grafana" {
		t.Errorf("show: %v", s)
	}
	// a private address and no route is saved: this slice refuses nothing about it; the step that
	// hands a login to a page is the one that will refuse such a site
	if n := mustRun(t, "site", "web", "add", "nas", "http://192.168.1.10:5000/"); n["origin"] != "http://192.168.1.10:5000" || n["via"] != nil {
		t.Errorf("a site with no route: %v", n)
	}
	l := mustRun(t, "list")
	if r := rowOf(t, l, "grafana"); r["kind"] != "web" || r["origin"] != "https://grafana.corp.example" || r["where"] != "grafana.corp.example:443" || r["via"] != "bastion" {
		t.Errorf("list row: %v", r)
	}
	if r := rowOf(t, mustRun(t, "list", "kind:web"), "grafana"); r["origin"] != "https://grafana.corp.example" {
		t.Errorf("list kind:web: %v", r)
	}
	if r := rowOf(t, mustRun(t, "site", "web", "list"), "nas"); r["origin"] != "http://192.168.1.10:5000" {
		t.Errorf("site web list: %v", r)
	}
	if rowOf(t, mustRun(t, "list"), "bastion")["origin"] != nil {
		t.Error("a server has no origin")
	}
	if e := wantCode(t, "HOST_IN_USE", "host", "ssh", "remove", "bastion"); e.Exit != 8 {
		t.Errorf("the route of a site: %+v", e)
	}
	if e := mustRun(t, "site", "web", "edit", "grafana", "--url", "https://grafana2.corp.example:8443/"); e["origin"] != "https://grafana2.corp.example:8443" || e["via"] != "bastion" {
		t.Errorf("edit the address: %v", e)
	}
	mustRun(t, "site", "web", "edit", "nas", "--via", "bastion", "--add-tag", "lan", "--notes", "the NAS")
	mustRun(t, "site", "web", "edit", "grafana", "--unset", "via")
	if s := mustRun(t, "site", "web", "show", "nas"); s["via"] != "bastion" || s["notes"] != "the NAS" {
		t.Errorf("edit the route: %v", s)
	}
	mustRun(t, "site", "web", "rename", "nas", "nas-1")
	if s := mustRun(t, "site", "web", "show", "nas-1"); s["via"] != "bastion" || s["origin"] != "http://192.168.1.10:5000" {
		t.Errorf("rename keeps the route: %v", s)
	}
	mustRun(t, "site", "web", "remove", "nas-1")
	mustRun(t, "host", "ssh", "remove", "bastion")
	wantCode(t, "TARGET_NOT_FOUND", "site", "web", "show", "nas-1")
}

// An address a site cannot hold is refused, and nothing that was typed in it
// reaches an answer or the audit log.
func TestSiteRefusesAUserInItsAddress(t *testing.T) {
	invHome(t)
	for _, raw := range []string{
		"https://alice@h.example/",
		"https://alice:MARKERPW@h.example/d?token=MARKERPW",
		"https://h.example:MARKERPW/",
		"https://MARKERPW@h.example/",
	} {
		_, e := invRun(t, "site", "web", "add", "bad", raw)
		if e == nil {
			t.Errorf("%s was saved", raw)
			continue
		}
		if all := e.Code + e.Message + e.Hint; strings.Contains(all, "MARKERPW") {
			t.Errorf("%s: the refusal repeats a typed word: %s", raw, all)
		}
		// a user or a password gets the site's own code, and a hint that fits `site web add`
		if raw != "https://h.example:MARKERPW/" && (e.Code != "SITE_URL_INVALID" || strings.Contains(e.Hint, "--credential")) {
			t.Errorf("%s: %s, hint %q", raw, e.Code, e.Hint)
		}
	}
	mustRun(t, "site", "web", "add", "edit-me", "https://edit-me.example/")
	for _, raw := range []string{"https://u:MARKERPW@h.example/", "https://h.example/?password=MARKERPW", "https://h.example/?a=1;pwd=MARKERPW"} {
		for _, args := range [][]string{{"site", "web", "add", "bad", raw}, {"site", "web", "edit", "edit-me", "--url", raw}} {
			if e := wantCode(t, "SITE_URL_INVALID", args...); strings.Contains(e.Message+e.Hint, "MARKERPW") || strings.Contains(e.Hint, "--credential") {
				t.Errorf("%v: %q %q", args, e.Message, e.Hint)
			}
		}
	}
	if e := wantCode(t, "SITE_URL_INVALID", "site", "web", "add", "bad", "https://alice@h.example/"); e.Exit != 2 {
		t.Errorf("exit %d", e.Exit)
	}
	mustRun(t, "site", "web", "add", "ok", "https://h.example/")
	wantCode(t, "SITE_URL_INVALID", "site", "web", "edit", "ok", "--url", "https://bob@h.example/")
	wantCode(t, "SITE_URL_INVALID", "site", "web", "edit", "ok", "--url", "https://bob:MARKERPW@h.example/")
	if strings.Contains(auditText(t), "MARKERPW") {
		t.Error("the audit log holds a typed word")
	}
	if s := mustRun(t, "site", "web", "show", "ok"); s["origin"] != "https://h.example" {
		t.Errorf("the refused edit changed the site: %v", s)
	}
}

// A site takes no password or provider flags, and a URL of another type is
// WRONG_KIND both ways.
func TestSiteTakesNoPasswordFlags(t *testing.T) {
	invHome(t)
	for _, flag := range [][]string{{"--login", "password"}, {"--ask-password"}, {"--option", "a=b"}, {"--credential", "x"}} {
		args := append([]string{"site", "web", "add", "w", "https://h.example/"}, flag...)
		if _, e := invRun(t, args...); e == nil || e.Code != "USAGE" {
			t.Errorf("%v: %+v", flag, e)
		}
	}
	wantCode(t, "WRONG_KIND", "site", "web", "add", "w", "postgres://u@10.0.0.5/app")
	wantCode(t, "WRONG_KIND", "database", "postgres", "add", "w", "https://h.example/")
	mustRun(t, "site", "web", "add", "w", "https://h.example/")
	mustRun(t, "database", "postgres", "add", "pg", "postgres://u@10.0.0.5/app")
	// the provider may not change: a page does not become a database, nor the other way round
	wantCode(t, "WRONG_KIND", "site", "web", "edit", "w", "--url", "postgres://u@10.0.0.5/app")
	wantCode(t, "WRONG_KIND", "database", "postgres", "edit", "pg", "--url", "https://h.example/")
	if s := mustRun(t, "site", "web", "show", "w"); s["kind"] != "web" {
		t.Errorf("a refused edit changed the kind: %v", s)
	}
	wantCode(t, "WRONG_KIND", "registry", "oci", "show", "w")
	if d := mustRun(t, "--dry-run", "site", "web", "add", "w2", "https://h2.example/"); d["action"] != "would_add" {
		t.Errorf("dry run: %v", d)
	}
	wantCode(t, "TARGET_NOT_FOUND", "site", "web", "show", "w2")
}

// `site web test` checks the route and the port and sends no request: a page
// that nothing listens on is unreachable, and a listener that is reached sees
// a connection and no byte.
func TestSiteTestSendsNoRequest(t *testing.T) {
	invHome(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- -1
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		b := make([]byte, 512)
		n, _ := c.Read(b)
		got <- n
	}()
	mustRun(t, "site", "web", "add", "live", "http://"+ln.Addr().String()+"/admin")
	d := mustRun(t, "site", "web", "test", "live")
	rows, _ := d["results"].([]any)
	var r, detail map[string]any
	if len(rows) == 1 {
		r, _ = rows[0].(map[string]any)
		detail, _ = r["detail"].(map[string]any)
	}
	if r["ok"] != true || detail["check"] != "tcp" || detail["kind"] != "web" {
		t.Errorf("test: %v", d)
	}
	if n := <-got; n != 0 {
		t.Errorf("the test sent %d bytes to the page", n)
	}
	mustRun(t, "site", "web", "add", "dead", "http://"+closedAddr(t)+"/")
	if d, e := invRun(t, "site", "web", "test", "dead"); e == nil {
		if sum, _ := d["summary"].(map[string]any); sum["failed"] != float64(1) {
			t.Errorf("a closed port tested ok: %v", d)
		}
	}
}

// A site named where a server is wanted is said to be a web conn, with the
// command that fits it.
func TestSiteIsNotAServer(t *testing.T) {
	invHome(t)
	mustRun(t, "site", "web", "add", "grafana", "https://grafana.corp.example/")
	e := out.Errf(out.ExitNotFound, "TARGET_NOT_FOUND", "h", "%s", `host "grafana" not found`).ForKind("host")
	notFoundSay(tcl, e, sayCmd(t, "host", "ssh", "remove"))
	if e.TextMessage() != "grafana is a web conn, not a server." || !strings.HasPrefix(e.TextHint(), "Use `komando site web remove grafana`") {
		t.Errorf("%q / %q", e.TextMessage(), e.TextHint())
	}
	wantCode(t, "TARGET_NOT_FOUND", "host", "ssh", "show", "grafana")
}

// The login a site names is its own: opening a site for a test reads no
// password, even when the site names a login that holds one (a stand-in
// reference here; how a real one is made is not this test's business).
func TestSiteAccessReadsNoPassword(t *testing.T) {
	invHome(t)
	t.Setenv("SITE_TEST_VALUE", "stand-in-value")
	mustRun(t, "credential", "password", "add", "stand-in", "--from-env", "SITE_TEST_VALUE")
	mustRun(t, "site", "web", "add", "live", "https://h.example/")
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	c := st.Conns["live"]
	c.PasswordRef = "credential:stand-in"
	a, err := openAccess(tcl, context.Background(), st, c)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.Password != "" {
		t.Error("opening a site read the password of the login it names")
	}
	if d := mustRun(t, "list"); rowOf(t, d, "live")["login"] != "none" {
		t.Errorf("a site with no login lists as %v", rowOf(t, d, "live")["login"])
	}
}

// A site names the servers and VPN it goes through: they cannot be removed
// while it does, in a chain too, and a rename of the route keeps the site on it.
func TestSiteBlocksRemovingItsRoute(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "bastion", "u@10.0.0.1")
	mustRun(t, "host", "ssh", "add", "jump", "u@10.0.0.2")
	mustRun(t, "vpn", "socks", "add", "corp", "--proxy-address", "127.0.0.1:1080")
	mustRun(t, "site", "web", "add", "wiki", "https://wiki.corp.example/", "--via", "corp,bastion")
	mustRun(t, "site", "web", "add", "ops", "https://ops.corp.example/", "--via", "jump")
	for _, c := range []struct {
		code string
		args []string
	}{
		{"VPN_IN_USE", []string{"vpn", "socks", "remove", "corp"}},
		{"HOST_IN_USE", []string{"host", "ssh", "remove", "bastion"}},
		{"HOST_IN_USE", []string{"host", "ssh", "remove", "jump"}},
	} {
		if e := wantCode(t, c.code, c.args...); e.Exit != 8 {
			t.Errorf("%v: exit %d", c.args, e.Exit)
		}
	}
	mustRun(t, "host", "ssh", "rename", "bastion", "bastion2")
	mustRun(t, "vpn", "socks", "rename", "corp", "corp2")
	mustRun(t, "host", "ssh", "rename", "jump", "jump2")
	if s := mustRun(t, "site", "web", "show", "wiki"); s["via"] != "corp2,bastion2" {
		t.Errorf("a rename of the route: via %v", s["via"])
	}
	if s := mustRun(t, "site", "web", "show", "ops"); s["via"] != "jump2" {
		t.Errorf("a rename of the route: via %v", s["via"])
	}
	wantCode(t, "VPN_IN_USE", "vpn", "socks", "remove", "corp2")
	mustRun(t, "site", "web", "remove", "wiki", "ops")
	mustRun(t, "vpn", "socks", "remove", "corp2")
	mustRun(t, "host", "ssh", "remove", "bastion2")
	mustRun(t, "host", "ssh", "remove", "jump2")
}

// A command stopped for a person's yes is recorded with its words as typed:
// a page address in them is written as its origin, so a query that holds a
// token is not kept. A page address that cannot be read is hidden.
func TestSiteBlockedEditKeepsItsQueryOutOfTheAudit(t *testing.T) {
	invHome(t)
	mustRun(t, "site", "web", "add", "grafana", "https://g.example/", "--protected")
	for _, args := range [][]string{
		{"site", "web", "edit", "grafana", "--url", "https://g.example/p?id=MARKERTOK"},
		{"site", "web", "edit", "grafana", "--url=https://g.example/q?id=MARKERTOK"},
	} {
		if code, _ := runMain(t, args...); code != out.ExitPolicy {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
	d := mustRun(t, "audit", "list", "--failed", "-n", "0")
	entries, _ := d["entries"].([]any)
	if len(entries) != 2 {
		t.Fatalf("two stopped edits are two lines: %v", d)
	}
	for _, e := range entries {
		args, _ := e.(map[string]any)["args"].(string)
		if strings.Contains(args, "MARKERTOK") || !strings.Contains(args, "https://g.example") {
			t.Errorf("the audit line of a stopped edit: %q", args)
		}
	}
	if strings.Contains(auditText(t), "MARKERTOK") {
		t.Error("a page's query is in the audit log")
	}
}
