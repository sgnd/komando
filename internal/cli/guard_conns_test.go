package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/store"
)

// GuardConns and the protected-target helpers (guard_protected.go) with the guard's own tests: a
// write on a protected conn needs --yes, a destructive one needs --allow-dangerous, and a
// conn that shares a protected server counts as protected.
func TestGuardConnsStopsWritesOnProtectedConns(t *testing.T) {
	st := testConnState()
	prod, shop := st.Conns["prod-db"], st.Conns["shop-db"]
	alias := &store.Conn{Name: "scratch", Kind: "postgres", URL: "postgres://other@10.0.0.5/otherdb"}
	destructive := driver.Verdict{Risk: driver.RiskDestructive, RuleIDs: []string{"sql-drop"}, Reasons: []string{"drops a table"}}
	write := driver.Verdict{Risk: driver.RiskWrite}
	for _, c := range []struct {
		name       string
		conns      []*store.Conn
		v          driver.Verdict
		yes, allow bool
		want       string
	}{
		{"read on protected", []*store.Conn{prod}, driver.Verdict{Risk: driver.RiskRead}, false, false, ""},
		{"write on plain", []*store.Conn{shop}, write, false, false, ""},
		{"write on protected", []*store.Conn{shop, prod}, write, false, false, "PROTECTED_TARGET"},
		{"write on an alias of a protected server", []*store.Conn{alias}, write, false, false, "PROTECTED_TARGET"},
		{"write on protected --yes", []*store.Conn{prod}, write, true, false, ""},
		{"destructive on plain", []*store.Conn{shop}, destructive, false, false, "POLICY_BLOCKED"},
		{"destructive on plain --yes only", []*store.Conn{shop}, destructive, true, false, "POLICY_BLOCKED"},
		{"destructive on plain --allow-dangerous", []*store.Conn{shop}, destructive, false, true, ""},
		{"destructive on protected, only --allow-dangerous", []*store.Conn{prod}, destructive, false, true, "PROTECTED_TARGET"},
		{"destructive on protected, only --yes", []*store.Conn{prod}, destructive, true, false, "POLICY_BLOCKED"},
		{"destructive on protected, both flags", []*store.Conn{prod}, destructive, true, true, ""},
	} {
		saved := saveFlags(tcl)
		setGate(tcl, false, gateYes, gateAllowDangerous)
		setGate(tcl, c.yes, gateYes)
		setGate(tcl, c.allow, gateAllowDangerous)
		err := GuardConns(tcl, st, c.conns, c.v)
		saved.restore()
		got := ""
		if err != nil {
			got = toErr(err).Code
			if toErr(err).Exit != 6 {
				t.Errorf("%s: exit %d, want 6", c.name, toErr(err).Exit)
			}
		}
		if got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

// A person at the terminal types the name of what a destructive step deletes (a wrong name stops
// it) and answers yes or no to a change on a protected conn.
func TestGuardConnsAsksAPerson(t *testing.T) {
	st := testConnState()
	prod, shop := st.Conns["prod-db"], st.Conns["shop-db"]
	destructive := driver.Verdict{Risk: driver.RiskDestructive, RuleIDs: []string{"sql-drop"}, Reasons: []string{"drops a table"}}
	for _, c := range []struct {
		name  string
		conns []*store.Conn
		v     driver.Verdict
		typed string
		want  string
	}{
		{"destructive on plain, right name", []*store.Conn{shop}, destructive, "shop-db", ""},
		{"destructive on plain, wrong name", []*store.Conn{shop}, destructive, "prod-db", "POLICY_BLOCKED"},
		{"write on protected, yes", []*store.Conn{prod}, driver.Verdict{Risk: driver.RiskWrite}, "yes", ""},
		{"write on protected, no", []*store.Conn{prod}, driver.Verdict{Risk: driver.RiskWrite}, "no", "PROTECTED_TARGET"},
	} {
		t.Run(c.name, func(t *testing.T) {
			saved := saveFlags(tcl)
			defer saved.restore()
			setGate(tcl, false, gateYes, gateAllowDangerous)
			personTypes(t, c.typed)
			err := GuardConns(tcl, st, c.conns, c.v)
			got := ""
			if err != nil {
				got = toErr(err).Code
			}
			if got != c.want {
				t.Errorf("got %q want %q", got, c.want)
			}
		})
	}
}

// protectedHost: a host marked protected, a host at a protected host's address and port, and a
// host that is the SSH server of a protected sftp:// conn; another port or a plain conn is not.
func TestProtectedHostReadsEveryKindOfMark(t *testing.T) {
	st := testConnState()
	st.Hosts["web-1"].Protected = true
	st.Conns["files"] = &store.Conn{Name: "files", Kind: "sftp", URL: "sftp://u@10.0.0.7:2222/srv", Protected: true}
	st.Conns["open"] = &store.Conn{Name: "open", Kind: "sftp", URL: "sftp://u@10.0.0.8:2222/srv"}
	for _, c := range []struct {
		name string
		h    *store.Host
		want bool
	}{
		{"marked itself, not in the inventory", &store.Host{Name: "x", Address: "10.9.9.9", Protected: true}, true},
		{"same address and port as a protected host", &store.Host{Name: "y", Address: "web-1.lan"}, true},
		{"same address, other port", &store.Host{Name: "z", Address: "web-1.lan", Port: 2222}, false},
		{"the server of a protected sftp conn", &store.Host{Name: "s", Address: "10.0.0.7", Port: 2222}, true},
		{"the same address, other port than the sftp conn", &store.Host{Name: "s", Address: "10.0.0.7", Port: 22}, false},
		{"the server of a plain sftp conn", &store.Host{Name: "o", Address: "10.0.0.8", Port: 2222}, false},
		{"nothing protected", &store.Host{Name: "n", Address: "10.0.0.99"}, false},
	} {
		if got := protectedHost(st, c.h); got != c.want {
			t.Errorf("%s: protectedHost = %v, want %v", c.name, got, c.want)
		}
	}
}

// The approval window's line for what a command changes names each protected host or conn, and
// is empty when none is protected.
func TestProtectedWhyLines(t *testing.T) {
	for _, c := range []struct {
		name string
		got  string
		want string
	}{
		{"hosts none", protWhy(nil), ""},
		{"one host", protWhy([]string{"web-1"}), "a change on protected host web-1"},
		{"two hosts", protWhy([]string{"web-1", "web-2"}), "a change on protected hosts web-1, web-2"},
		{"conns none", connProtWhy(nil), ""},
		{"one conn", connProtWhy([]string{"prod-db"}), "a change on protected conn prod-db"},
		{"two conns", connProtWhy([]string{"prod-db", "b"}), "a change on protected conns prod-db, b"},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.name, c.got, c.want)
		}
	}
}

// A dry run of a destructive step on a protected conn records both stops, not only the first: the
// preview says it needs --allow-dangerous and --yes.
func TestGuardConnsDryRunRecordsBothStops(t *testing.T) {
	st := testConnState()
	destructive := driver.Verdict{Risk: driver.RiskDestructive, RuleIDs: []string{"sql-drop"}, Reasons: []string{"drops a table"}}
	for _, c := range []struct {
		name  string
		conn  string
		needs string
	}{
		{"protected", "prod-db", `"would_need":["--allow-dangerous","--yes"]`},
		{"plain", "shop-db", `"would_need":["--allow-dangerous"]`},
	} {
		t.Run(c.name, func(t *testing.T) {
			saved := saveFlags(tcl)
			defer saved.restore()
			var buf bytes.Buffer
			w, f := tcl.out.W, tcl.out.Format
			tcl.out.W, tcl.out.Format = &buf, "json"
			defer func() { tcl.out.W, tcl.out.Format = w, f }()
			tcl.out.Reset()
			setGate(tcl, false, gateYes, gateAllowDangerous)
			setGate(tcl, true, gateDryRun)
			defer tcl.out.Reset()
			if err := GuardConns(tcl, st, []*store.Conn{st.Conns[c.conn]}, destructive); err != nil {
				t.Fatalf("a dry run stopped: %v", err)
			}
			tcl.out.Print("guard.conns", map[string]any{"checked": true}, nil)
			if !strings.Contains(buf.String(), c.needs) {
				t.Errorf("want %s in %s", c.needs, buf.String())
			}
		})
	}
}
