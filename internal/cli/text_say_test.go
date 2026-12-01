package cli

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// sayCmd is the command named by path, as Execute hands it to notFoundSay.
func sayCmd(t *testing.T, path ...string) *cobra.Command {
	t.Helper()
	c, _, err := newRoot(tcl).Find(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNotFoundSayScopedWithNearMatch(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.1")
	e := out.Errf(out.ExitNotFound, "TARGET_NOT_FOUND", "h", "host %q not found", "wbe1").ForKind("host")
	notFoundSay(tcl, e, sayCmd(t, "host", "ssh", "exec"))
	if got := e.TextMessage(); got != `No server named "wbe1". Did you mean web1?` {
		t.Errorf("message: %q", got)
	}
	if !strings.Contains(e.TextHint(), "Your servers: web1.") {
		t.Errorf("hint: %q", e.TextHint())
	}
	if e.Message != `host "wbe1" not found` {
		t.Errorf("JSON message changed: %q", e.Message)
	}
	e = out.Errf(out.ExitNotFound, "TARGET_NOT_FOUND", "h", "target %q picked no conns", "nosuch").ForKind("conn")
	notFoundSay(tcl, e, sayCmd(t, "database", "postgres", "query"))
	if e.TextMessage() != `No database named "nosuch".` || !strings.Contains(e.TextHint(), "no database yet") {
		t.Errorf("no databases: %q / %q", e.TextMessage(), e.TextHint())
	}
}

// A name of another kind is named as such, never offered back as "did you
// mean" itself; a lookup of every kind suggests from every kind.
func TestNotFoundSayOtherKind(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.1")
	mustRun(t, "database", "postgres", "add", "pg2", "postgres://u@127.0.0.1:5/db")
	for _, c := range []struct {
		path      []string
		kind, msg string
		say, hint string
	}{
		{[]string{"database", "postgres", "edit"}, "conn", `conn "web1" not found`,
			"web1 is a server, not a database.", "Use `komando host ssh edit web1`."},
		{[]string{"host", "ssh", "remove"}, "host", `host "pg2" not found`,
			"pg2 is a postgres conn, not a server.", "Use `komando database postgres remove pg2`."},
		{[]string{"host", "ssh", "exec"}, "host", `host "pg2" not found`,
			"pg2 is a postgres conn, not a server.", "Use it with `komando database postgres`."},
		{[]string{"list"}, "", `no server, conn or VPN named "pgg"`,
			`No server, conn or VPN named "pgg". Did you mean pg2?`, "Your servers, conns and VPNs: pg2, web1."},
		{[]string{"vpn", "socks", "list"}, "", `no server, conn or VPN named "nosuch"`,
			`No VPN named "nosuch".`, "You have no VPN yet: add one with `komando vpn KIND add NAME`"},
	} {
		e := out.Errf(out.ExitNotFound, "TARGET_NOT_FOUND", "h", "%s", c.msg).ForKind(c.kind)
		notFoundSay(tcl, e, sayCmd(t, c.path...))
		if e.TextMessage() != c.say || !strings.HasPrefix(e.TextHint(), c.hint) {
			t.Errorf("%v: %q / %q", c.path, e.TextMessage(), e.TextHint())
		}
	}
}

// An agent or script cannot use the menu, so the hint is a command line;
// a command's own words for a person (a hint it set itself) stay.
func TestNotFoundSayNoMenuForScripts(t *testing.T) {
	invHome(t)
	e := out.Errf(out.ExitNotFound, "TARGET_NOT_FOUND", "h", "host %q not found", "bastion").ForKind("host")
	notFoundSay(tcl, e, sayCmd(t, "host", "ssh", "show"))
	if h := e.TextHint(); strings.Contains(h, "pick Add") || !strings.Contains(h, "komando host ssh add NAME user@address") {
		t.Errorf("hint: %q", h)
	}
	// a person at a terminal gets the add command to type alone (it asks
	// step by step): there is no menu to pick Add in
	saved := tcl.terminal
	tcl.terminal = true
	t.Cleanup(func() { tcl.terminal = saved })
	for _, c := range [][2]string{{"host", "`komando host ssh add`"}, {"conn", "`komando database postgres add`"}, {"vpn", "`komando vpn KIND add`"}} {
		e = out.Errf(out.ExitNotFound, "TARGET_NOT_FOUND", "h", "%q not found", "nosuch").ForKind(c[0])
		cmd := map[string][]string{"host": {"host", "ssh", "show"}, "conn": {"database", "postgres", "show"}, "vpn": {"vpn", "socks", "start"}}[c[0]]
		notFoundSay(tcl, e, sayCmd(t, cmd...))
		if h := e.TextHint(); strings.Contains(h, "pick Add") || strings.Contains(h, "menu") || !strings.Contains(h, c[1]) {
			t.Errorf("%s at a terminal: %q", c[0], h)
		}
	}
	e = out.Errf(out.ExitNotFound, "TARGET_NOT_FOUND", "for a website write https://shop.example.com", "no server, conn or VPN named %q", "shop.example.com")
	e.Say("Nothing named \"shop.example.com\" in your list to check.", e.Hint)
	notFoundSay(tcl, e, sayCmd(t, "host", "show"))
	if !strings.Contains(e.TextHint(), "https://shop.example.com") {
		t.Errorf("the command's own hint lost: %q", e.TextHint())
	}
}

func TestProtectedSayNamesTheKind(t *testing.T) {
	conns := []*store.Conn{{Name: "db-main", Kind: "postgres"}}
	if got := protectedSay([]string{"db-main"}, connWord(conns, []string{"db-main"})); !strings.HasPrefix(got, "db-main is a protected database") {
		t.Errorf("got %q", got)
	}
	if got := cancelledTextFor([]string{"a", "b", "c"}); got != "Cancelled. Nothing was changed on a, b and c." {
		t.Errorf("got %q", got)
	}
}

func cancelledTextFor(names []string) string {
	saved := tcl.askedAbout
	defer func() { tcl.askedAbout = saved }()
	tcl.askedAbout = names
	return cancelledText(tcl)
}

// A hint written with a placeholder names the target the command was
// given, so the next step can be copied.
func TestFillHint(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "postgres", "add", "pg", "postgres://u@127.0.0.1:5/db")
	e := out.Errf(out.ExitConnect, "DB_CONNECT", "run `komando test NAME` to check reachability", "x")
	fillHint(e, "pg")
	if e.Hint != "run `komando test pg` to check reachability" {
		t.Errorf("got %q", e.Hint)
	}
	e = out.Errf(out.ExitRemote, "TOOL_FAILED", "read stderr; `komando database PROVIDER show NAME` shows more; `komando credential password add NAME`", "x")
	fillHint(e, "pg")
	if e.Hint != "read stderr; `komando database postgres show pg` shows more; `komando credential password add NAME`" {
		t.Errorf("got %q", e.Hint)
	}
	// a VPN fills neither TARGET nor CONN, a server fills TARGET but not CONN
	mustRun(t, "vpn", "socks", "add", "corp", "--proxy-address", "127.0.0.1:1080")
	mustRun(t, "host", "ssh", "add", "web1", "u@192.0.2.10")
	e = out.Errf(out.ExitConnect, "VPN_DOWN", "run `komando host ssh exec TARGET -- true` or `komando test NAME`", "x")
	fillHint(e, "corp")
	if e.Hint != "run `komando host ssh exec TARGET -- true` or `komando test corp`" {
		t.Errorf("vpn: got %q", e.Hint)
	}
	e = out.Errf(out.ExitConnect, "X", "`komando host ssh exec TARGET -- true`; `komando database KIND query NAME \"select 1\"`", "x")
	fillHint(e, "web1")
	if e.Hint != "`komando host ssh exec web1 -- true`; `komando database KIND query NAME \"select 1\"`" {
		t.Errorf("server: got %q", e.Hint)
	}
	// S-8.7: SERVER only with a server, NAME only in a command of the
	// target's own noun, CONN in `komando test CONN`
	e = out.Errf(out.ExitConnect, "X", "`komando host ssh exec SERVER --read-only -- stat ~/.ssh`; `komando host ssh edit NAME --key K`; `komando database PROVIDER edit NAME --via HOST`", "x")
	fillHint(e, "web1")
	if e.Hint != "`komando host ssh exec web1 --read-only -- stat ~/.ssh`; `komando host ssh edit web1 --key K`; `komando database PROVIDER edit NAME --via HOST`" {
		t.Errorf("server: got %q", e.Hint)
	}
	e = out.Errf(out.ExitConnect, "X", "`komando test CONN`; `komando host ssh exec SERVER --read-only -- stat ~/.ssh`; `komando database PROVIDER edit NAME --via HOST`", "x")
	fillHint(e, "pg")
	if e.Hint != "`komando test pg`; `komando host ssh exec SERVER --read-only -- stat ~/.ssh`; `komando database postgres edit pg --via HOST`" {
		t.Errorf("conn: got %q", e.Hint)
	}
	e = out.Errf(out.ExitConnect, "DB_CONNECT", "run `komando test NAME`", "x")
	fillHint(e, "nosuch") // not a name komando knows: only the spelling changes
	if e.Hint != "run `komando test NAME`" {
		t.Errorf("got %q", e.Hint)
	}
}
