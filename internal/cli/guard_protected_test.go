package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// guardErr is the code and the words of err, a stop of komando's guard,
// or "" for none.
func guardErr(err error) (code, text string) {
	var e *out.Error
	switch {
	case err == nil:
		return "", ""
	case errors.As(err, &e):
		return e.Code, e.Message + " | " + e.Hint
	}
	return "?", err.Error()
}

// A change to a protected conn needs --yes, a destructive operation needs
// --allow-dangerous, and a destructive one on a protected conn both; a
// read needs neither. The caller is a script: nobody can answer a question.
func TestGuardProtectedConns(t *testing.T) {
	invHome(t)
	prot := &store.Conn{Name: "pdb", URL: "postgres://a@192.0.2.10/app", Protected: true}
	plain := &store.Conn{Name: "db", URL: "postgres://a@192.0.2.11/app"}
	st := &store.State{Conns: map[string]*store.Conn{"pdb": prot, "db": plain}}
	write := driver.Verdict{Risk: driver.RiskWrite, RuleIDs: []string{"w"}, Reasons: []string{"writes"}}
	destr := driver.Verdict{Risk: driver.RiskDestructive, RuleIDs: []string{"drop", "trunc"}, Reasons: []string{"drops a table", "empties it"}}
	read := driver.Verdict{Risk: driver.RiskRead}
	for _, c := range []struct {
		rule        string
		conns       []*store.Conn
		v           driver.Verdict
		yes, danger bool
		code, words string
	}{
		{"a read of a protected conn needs nothing", []*store.Conn{prot}, read, false, false, "", ""},
		{"a write to a protected conn needs --yes", []*store.Conn{prot}, write, false, false, "PROTECTED_TARGET", "a write action on protected conn: pdb"},
		{"--yes lets a write to a protected conn through", []*store.Conn{prot}, write, true, false, "", ""},
		{"a write to a plain conn needs nothing", []*store.Conn{plain}, write, false, false, "", ""},
		{"a protected conn among others", []*store.Conn{plain, prot}, write, false, false, "PROTECTED_TARGET", "conn: pdb"},
		{"destructive on a protected conn, no flag", []*store.Conn{prot}, destr, false, false, "POLICY_BLOCKED", "the operation matches destructive rules [drop,trunc]: drops a table; empties it"},
		{"destructive on a protected conn, --yes alone", []*store.Conn{prot}, destr, true, false, "POLICY_BLOCKED", "destructive rules"},
		{"destructive on a protected conn, --allow-dangerous alone", []*store.Conn{prot}, destr, false, true, "PROTECTED_TARGET", "conn: pdb"},
		{"destructive on a protected conn, both flags", []*store.Conn{prot}, destr, true, true, "", ""},
		{"destructive on a plain conn, no flag", []*store.Conn{plain}, destr, false, false, "POLICY_BLOCKED", "destructive rules [drop,trunc]"},
		{"destructive on a plain conn, --allow-dangerous", []*store.Conn{plain}, destr, false, true, "", ""},
	} {
		setGate(tcl, c.yes, gateYes)
		setGate(tcl, c.danger, gateAllowDangerous)
		resetApproval()
		err := GuardConns(tcl, st, c.conns, c.v)
		setGate(tcl, false, gateYes, gateAllowDangerous)
		code, text := guardErr(err)
		if code != c.code || !strings.Contains(text, c.words) {
			t.Errorf("%s: got %q %q, want %q with %q", c.rule, code, text, c.code, c.words)
		}
	}
}

// A host is protected when it is marked so, or when a protected host or
// a protected sftp conn has its address and port; a conn that is not
// protected protects nothing.
func TestGuardProtectedHost(t *testing.T) {
	h := &store.Host{Name: "web", Address: "192.0.2.10"}
	sftp := func(protected bool) map[string]*store.Conn {
		return map[string]*store.Conn{"f": {Name: "f", URL: "sftp://u@192.0.2.10:22/srv", Protected: protected}}
	}
	for _, c := range []struct {
		rule string
		h    *store.Host
		st   *store.State
		want bool
	}{
		{"marked protected", &store.Host{Name: "p", Address: "192.0.2.99", Protected: true}, &store.State{}, true},
		{"a protected sftp conn on its address", h, &store.State{Conns: sftp(true)}, true},
		{"a plain sftp conn on its address", h, &store.State{Conns: sftp(false)}, false},
		{"nothing protected", h, &store.State{}, false},
	} {
		if got := protectedHost(c.st, c.h); got != c.want {
			t.Errorf("%s: protectedHost = %v, want %v", c.rule, got, c.want)
		}
	}
}

// The approval window's line for the protected targets of a change, and
// none without one.
func TestGuardProtectedWhy(t *testing.T) {
	for _, c := range []struct{ rule, got, want string }{
		{"no protected host", protWhy(nil), ""},
		{"one protected host", protWhy([]string{"web"}), "a change on protected host web"},
		{"two protected hosts", protWhy([]string{"a", "b"}), "a change on protected hosts a, b"},
		{"no protected conn", connProtWhy(nil), ""},
		{"one protected conn", connProtWhy([]string{"db"}), "a change on protected conn db"},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.rule, c.got, c.want)
		}
	}
}

// fs rm deletes for good: without --allow-dangerous it stops, in the words
// of its kind (a folder, a top-level path, a file), and the hint of a
// protected server names --yes as well. It does not run on Windows; a
// target komando does not know is left to the command's own lookup.
func TestGuardProtectedFsRm(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "prod", "u@192.0.2.10", "--protected")
	mustRun(t, "host", "ssh", "add", "web", "u@192.0.2.11")
	mustRun(t, "host", "ssh", "add", "win", "u@192.0.2.12")
	if err := store.Update(store.Save(), func(s *store.State) error {
		s.Hosts["win"].OS = store.OSWindows
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		rule, target string
		paths        []string
		recursive    bool
		danger, yes  bool
		code, words  string
	}{
		{"a protected server names --yes", "prod", []string{"/srv/a"}, false, false, false, "POLICY_BLOCKED", "add --allow-dangerous and --yes (a protected server; try --dry-run first)"},
		{"a protected server under --yes", "prod", []string{"/srv/a"}, false, false, true, "POLICY_BLOCKED", "add --allow-dangerous (try --dry-run first)"},
		{"a file goes for good", "web", []string{"/srv/a"}, false, false, false, "POLICY_BLOCKED", "fs rm deletes /srv/a on web for good"},
		{"a folder with --recursive", "web", []string{"/srv/a"}, true, false, false, "POLICY_BLOCKED", "rm --recursive deletes whole folders"},
		{"a top-level path", "web", []string{"/etc"}, false, false, false, "POLICY_BLOCKED", `"/etc" is a top-level path`},
		{"--allow-dangerous lets it through", "web", []string{"/srv/a"}, false, true, false, "", ""},
		{"not on Windows", "win", []string{"/srv/a"}, false, false, false, "NOT_SUPPORTED", "fs rm does not work on Windows servers yet: win"},
		{"a target komando does not know", "nosuch", []string{"/srv/a"}, false, false, false, "POLICY_BLOCKED", "fs rm deletes /srv/a on nosuch"},
	} {
		setGate(tcl, c.danger, gateAllowDangerous)
		setGate(tcl, c.yes, gateYes)
		resetApproval()
		err := guardFsRm(tcl, c.target, c.paths, c.recursive)
		setGate(tcl, false, gateAllowDangerous, gateYes)
		code, text := guardErr(err)
		if code != c.code || !strings.Contains(text, c.words) {
			t.Errorf("%s: got %q %q, want %q with %q", c.rule, code, text, c.code, c.words)
		}
		if tcl.typed == nil || strings.Join(tcl.typed.items, ",") != strings.Join(c.paths, ",") || tcl.typed.of != "paths on "+c.target {
			t.Errorf("%s: the typed question names %+v, want the paths on %s", c.rule, tcl.typed, c.target)
		}
	}
}

// Deleting komando's own things here (a secret, a key file) stops without
// --allow-dangerous, and the typed question names what goes.
func TestGuardProtectedLocalDelete(t *testing.T) {
	invHome(t)
	for _, c := range []struct {
		rule   string
		danger bool
		code   string
	}{
		{"no flag stops", false, "POLICY_BLOCKED"},
		{"--allow-dangerous lets it through", true, ""},
	} {
		setGate(tcl, c.danger, gateAllowDangerous)
		resetApproval()
		err := guardLocalDelete(tcl, []string{"s1"}, "secrets", "deletes the saved secret s1 for good")
		setGate(tcl, false, gateAllowDangerous)
		code, text := guardErr(err)
		if code != c.code || c.code != "" && !strings.Contains(text, "deletes the saved secret s1 for good") {
			t.Errorf("%s: got %q %q, want %q", c.rule, code, text, c.code)
		}
		if tcl.typed == nil || strings.Join(tcl.typed.items, ",") != "s1" || tcl.typed.of != "secrets" {
			t.Errorf("%s: the typed question names %+v, want s1 of secrets", c.rule, tcl.typed)
		}
	}
}
