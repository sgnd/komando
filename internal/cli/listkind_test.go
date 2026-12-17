package cli

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// `host list appdb` for a conn is NO_MATCHING_TARGETS, as `host test
// appdb` is: a selector that picks nothing never succeeds with no rows.
func TestKindListPicksNothing(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.1")
	mustRun(t, "database", "postgres", "add", "appdb", "postgres://u@127.0.0.1:5/db")
	for _, args := range [][]string{{"host", "ssh", "list", "appdb"}, {"database", "postgres", "list", "web1"}, {"vpn", "wireguard", "list", "web1"}} {
		if e := wantCode(t, "NO_MATCHING_TARGETS", args...); e.Exit != 3 {
			t.Errorf("%v: exit %d", args, e.Exit)
		}
	}
	if d := mustRun(t, "host", "ssh", "list", "web1"); d["count"] != float64(1) {
		t.Errorf("host ls web1: %v", d)
	}
	if d := mustRun(t, "host", "ssh", "list"); d["count"] != float64(1) {
		t.Errorf("host list: %v", d)
	}
}

func TestVpnWhereShowsPortal(t *testing.T) {
	if w := vpnWhere(&store.Vpn{Kind: "globalprotect", Portal: "vpn.example.com"}); w != "vpn.example.com" {
		t.Errorf("got %q", w)
	}
}

// One failed target: its hint comes once, with the error; several keep a
// hint under each row.
func TestTestTextHintOnce(t *testing.T) {
	fail := func(name string) targetTest {
		return targetTest{Host: name, Kind: "host", Error: &out.Error{Code: "NO_AUTH", Message: "no login", Hint: "run komando login " + name}}
	}
	if s := (testData{Results: []targetTest{fail("local1")}}).Text(); strings.Contains(s, "komando login") {
		t.Errorf("one target:\n%s", s)
	}
	if s := (testData{Results: []targetTest{fail("a"), fail("b")}}).Text(); strings.Count(s, "komando login") != 2 {
		t.Errorf("two targets:\n%s", s)
	}
}

// A change says what happened first, in words, not a dump of fields.
func TestChangeSay(t *testing.T) {
	for _, c := range []struct {
		dry                    bool
		verb, what, where, say string
	}{
		{false, "add", "web1 and web2", "to @web", "added web1 and web2 to @web"},
		{true, "add", "web1", "to @web", "would add web1 to @web (dry run)"},
		{false, "add", "", "to @web", "nothing to add"},
		{false, "remove", "snippet up", "", "removed snippet up"},
		{false, "save", "snippet up", "", "saved snippet up"},
	} {
		setGate(tcl, c.dry, gateDryRun)
		if got := changeSay(tcl, c.verb, c.what, c.where); got != c.say {
			t.Errorf("got %q, want %q", got, c.say)
		}
	}
	setGate(tcl, false, gateDryRun)
}

// The error says what the selector did pick, as other commands do.
func TestKindListSaysWhatItPicked(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.1")
	if e := wantCode(t, "NO_MATCHING_TARGETS", "vpn", "wireguard", "list", "web1"); e.Message != `target "web1" picked no VPNs, only: web1 (server)` {
		t.Errorf("vpn list: %q", e.Message)
	}
	if e := wantCode(t, "NO_MATCHING_TARGETS", "database", "postgres", "test", "web1"); e.Message != `target "web1" picked no conns, only: web1 (server)` {
		t.Errorf("test: %q", e.Message)
	}
}

// Every list row carries the entry's tags and labels, as show has them, and
// a server's row says how komando reaches it (ssh or winrm): an app filters
// the list by them without a show per entry.
func TestListRowsCarryTagsLabelsAndTransport(t *testing.T) {
	invHome(t)
	for _, args := range [][]string{
		{"host", "ssh", "add", "web1", "deploy@10.0.0.5", "--tag", "prod", "--label", "team=shop"},
		{"host", "winrm", "add", "win1", "winrm://admin@10.0.0.9", "--tag", "win"},
		{"database", "postgres", "add", "db1", "postgres://app@10.0.0.6/app", "--tag", "prod", "--label", "tier=data"},
	} {
		mustRun(t, args...)
	}
	d := mustRun(t, "list")
	rows := map[string]map[string]any{}
	for _, r := range d["targets"].([]any) {
		m := r.(map[string]any)
		rows[m["name"].(string)] = m
	}
	for name, want := range map[string]string{
		"web1": `tags:[prod] labels:map[team:shop] transport:ssh`,
		"win1": `tags:[win] labels:<nil> transport:winrm`,
		"db1":  `tags:[prod] labels:map[tier:data] transport:<nil>`,
	} {
		r := rows[name]
		if got := fmt.Sprintf("tags:%v labels:%v transport:%v", r["tags"], r["labels"], r["transport"]); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
		// when it was added, for a "newest first" sort: RFC 3339 in UTC
		at, _ := r["created_at"].(string)
		if ts, err := time.Parse(time.RFC3339, at); err != nil || !strings.HasSuffix(at, "Z") || time.Since(ts) > time.Hour {
			t.Errorf("%s: created_at %q", name, at)
		}
	}
}
