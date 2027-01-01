package cli

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/snippet"
	"github.com/sgnd/komando/internal/store"
)

// clientSnippet is a client built-in of one type, at one tier, whose call
// is fn (nil: it only answers). Its one variable is a plain word.
func clientSnippet(typ string, tier capability.Tier, fn func(c snippet.Client, v snippet.Values) (any, error)) snippet.Builtin {
	name := map[string]string{"host": "host-read", "database": "db-info", "cache": "cache-info", "cluster": "cluster-status"}[typ]
	if fn == nil {
		fn = func(snippet.Client, snippet.Values) (any, error) { return map[string]any{"ok": true}, nil }
	}
	return snippet.Builtin{
		Name: name, Type: typ, Replaces: "test", Reader: "a test", Tier: tier, Shape: name + "/1",
		Vars: []snippet.Var{{Name: "word", Channel: snippet.Text, Pattern: regexp.MustCompile(`^[a-z]+$`), MaxLen: 4, Longest: "abcd"}},
		Run:  func(_ context.Context, c snippet.Client, v snippet.Values) (any, error) { return fn(c, v) },
	}
}

// fakeEntry is an entry that opens a fake client, and counts how often it
// was opened and closed.
func fakeEntry(e snippetEntry, client snippet.Client, opened, closed *int) snippetEntry {
	e.with = func(ctx context.Context, use snippetUse) error {
		*opened++
		defer func() { *closed++ }()
		return use(ctx, client)
	}
	return e
}

// clientRun runs b against the entry named target, whose client is the fake,
// as `snippet exec NAME TARGET` does after it chose the entry.
func clientRun(t *testing.T, b snippet.Builtin, target string, client snippet.Client, kv map[string]string) (opened, closed int, printed string, err error) {
	t.Helper()
	closeStoreAtEnd(t)
	resetApproval()
	st, lerr := loadState()
	if lerr != nil {
		t.Fatal(lerr)
	}
	e, rerr := resolveSnippetEntry(tcl, st, b, target)
	if rerr != nil {
		return 0, 0, "", rerr
	}
	e = fakeEntry(e, client, &opened, &closed)
	var buf bytes.Buffer
	saved := tcl.out.W
	tcl.out.W = &buf
	defer func() { tcl.out.W = saved }()
	err = runSnippetEntry(tcl, context.Background(), st, b, e, kv)
	return opened, closed, buf.String(), err
}

func clientCode(err error) string {
	var e *out.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// A client snippet runs against the one entry of its type, and a target of
// another type, a Windows host, a Swarm cluster or a selector of many are
// refused before anything is opened.
func TestResolveSnippetEntry(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "u@127.0.0.1:1")
	mustRun(t, "host", "ssh", "add", "web2", "u@127.0.0.1:2")
	mustRun(t, "host", "ssh", "add", "win1", "u@127.0.0.1:3", "--os", "windows")
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite://"+filepath.Join(t.TempDir(), "app.db"))
	mustRun(t, "cache", "redis", "add", "cash", "redis://127.0.0.1:1")
	for _, tc := range []struct {
		name, typ, target, want string
	}{
		{"a host", "host", "web1", ""},
		{"a database", "database", "lite", ""},
		{"a cache", "cache", "cash", ""},
		{"a conn for a host snippet", "host", "lite", "SNIPPET_TYPE_UNSUPPORTED"},
		{"a host for a database snippet", "database", "web1", "SNIPPET_TYPE_UNSUPPORTED"},
		{"a Windows host", "host", "win1", "SNIPPET_OS_UNSUPPORTED"},
		{"a Swarm manager (a host) for a cluster snippet", "cluster", "web1", "SNIPPET_OS_UNSUPPORTED"},
		{"a database conn for a cluster snippet", "cluster", "lite", "NO_MATCHING_TARGETS"},
		{"a selector of many hosts", "host", "web1,web2", "USAGE"},
		{"a name nothing has", "host", "nobody", "TARGET_NOT_FOUND"},
	} {
		b := clientSnippet(tc.typ, capability.Read, nil)
		closeStoreAtEnd(t)
		st, err := loadState()
		if err != nil {
			t.Fatal(err)
		}
		_, err = resolveSnippetEntry(tcl, st, b, tc.target)
		if clientCode(err) != tc.want {
			t.Errorf("%s: code %q (%v), want %q", tc.name, clientCode(err), err, tc.want)
		}
	}
}

// A bad variable stops the run before any connection is opened.
func TestClientSnippetChecksVariablesFirst(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite://"+filepath.Join(t.TempDir(), "app.db"))
	b := clientSnippet("database", capability.Read, nil)
	for _, kv := range []map[string]string{{"word": "TOO LONG; drop"}, {"other": "x"}} {
		opened, _, _, err := clientRun(t, b, "lite", struct{}{}, kv)
		if err == nil || opened != 0 {
			t.Errorf("--var %v: error %v after %d connections, want it refused before any", kv, err, opened)
		}
	}
}

// A read snippet runs, prints the snippet's JSON contract and closes its
// client; a change on a protected entry asks first; dangerous needs
// --allow-dangerous; a person-only snippet refuses a script.
func TestClientSnippetTiers(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite://"+filepath.Join(t.TempDir(), "app.db"))
	mustRun(t, "database", "sqlite", "add", "prod", "sqlite://"+filepath.Join(t.TempDir(), "prod.db"), "--protected")

	read := clientSnippet("database", capability.Read, nil)
	opened, closed, printed, err := clientRun(t, read, "prod", struct{}{}, nil)
	if err != nil || opened != 1 || closed != 1 {
		t.Fatalf("a read on a protected conn: %v, opened %d, closed %d; want it to run and close", err, opened, closed)
	}
	for _, want := range []string{`"snippet":"db-info"`, `"shape":"db-info/1"`, `"target":"prod"`, `"ok":true`} {
		if !strings.Contains(printed, want) {
			t.Errorf("the answer lacks %s:\n%s", want, printed)
		}
	}

	change := clientSnippet("database", capability.Change, nil)
	if opened, _, _, err := clientRun(t, change, "prod", struct{}{}, nil); clientCode(err) != "PROTECTED_TARGET" || opened != 0 {
		t.Errorf("a change on a protected conn without --yes: %v, opened %d; want PROTECTED_TARGET and nothing opened", err, opened)
	}
	if opened, _, _, err := clientRun(t, change, "lite", struct{}{}, nil); err != nil || opened != 1 {
		t.Errorf("a change on a plain conn: %v, opened %d; want it to run", err, opened)
	}
	setGate(tcl, true, gateYes)
	if opened, _, _, err := clientRun(t, change, "prod", struct{}{}, nil); err != nil || opened != 1 {
		t.Errorf("a change on a protected conn with --yes: %v, opened %d; want it to run", err, opened)
	}
	setGate(tcl, false, gateYes)

	danger := clientSnippet("database", capability.Dangerous, nil)
	if opened, _, _, err := clientRun(t, danger, "lite", struct{}{}, nil); clientCode(err) != "POLICY_BLOCKED" || opened != 0 {
		t.Errorf("a dangerous snippet without --allow-dangerous: %v, opened %d; want POLICY_BLOCKED and nothing opened", err, opened)
	}
	setGate(tcl, true, gateAllowDangerous)
	defer setGate(tcl, false, gateAllowDangerous)
	// a protected conn asks for --yes as well: the entries are part of the stop
	if opened, _, _, err := clientRun(t, danger, "prod", struct{}{}, nil); clientCode(err) != "PROTECTED_TARGET" || opened != 0 {
		t.Errorf("a dangerous snippet on a protected conn with --allow-dangerous only: %v, opened %d; want PROTECTED_TARGET and nothing opened", err, opened)
	}
	if opened, _, _, err := clientRun(t, danger, "lite", struct{}{}, nil); err != nil || opened != 1 {
		t.Errorf("a dangerous snippet with --allow-dangerous: %v, opened %d; want it to run", err, opened)
	}

	person := clientSnippet("database", capability.Person, nil)
	if opened, _, _, err := clientRun(t, person, "lite", struct{}{}, nil); clientCode(err) != "NEEDS_PERSON" || opened != 0 {
		t.Errorf("a person-only snippet in a script: %v, opened %d; want NEEDS_PERSON and nothing opened", err, opened)
	}
}

// What stops a client snippet with no approval flag, for each entry type,
// tier, protection and caller: a protected entry stops every change, and an
// agent is stopped where a script is. A stopped snippet opens nothing.
func TestClientSnippetTierTable(t *testing.T) {
	invHome(t)
	dir := t.TempDir()
	mustRun(t, "database", "sqlite", "add", "database-open", "sqlite://"+filepath.Join(dir, "open.db"))
	mustRun(t, "database", "sqlite", "add", "database-prot", "sqlite://"+filepath.Join(dir, "prot.db"), "--protected")
	mustRun(t, "cache", "redis", "add", "cache-open", "redis://127.0.0.1:1")
	mustRun(t, "cache", "redis", "add", "cache-prot", "redis://127.0.0.1:3", "--protected")
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Conns["cluster-open"] = &store.Conn{Name: "cluster-open", Kind: "k8s", URL: "k8s://127.0.0.1:1"}
		st.Conns["cluster-prot"] = &store.Conn{Name: "cluster-prot", Kind: "k8s", URL: "k8s://127.0.0.1:3", Protected: true}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	tiers := []struct {
		name       string
		tier       capability.Tier
		open, prot string // the stop on an entry that is not protected, and on one that is
	}{
		{"read", capability.Read, "", ""},
		{"change", capability.Change, "", "PROTECTED_TARGET"},
		{"protected", capability.Protected, "", "PROTECTED_TARGET"},
		{"dangerous", capability.Dangerous, "POLICY_BLOCKED", "POLICY_BLOCKED"},
		{"person", capability.Person, "NEEDS_PERSON", "NEEDS_PERSON"},
	}
	for _, caller := range []string{"script", "agent"} {
		t.Run(caller, func(t *testing.T) {
			noAgent(t)
			if caller == "agent" {
				setCallerEnv(t, "CLAUDECODE", "1")
			}
			for _, typ := range []string{"database", "cache", "cluster"} {
				for _, c := range tiers {
					for target, want := range map[string]string{typ + "-open": c.open, typ + "-prot": c.prot} {
						opened, _, _, err := clientRun(t, clientSnippet(typ, c.tier, nil), target, struct{}{}, nil)
						if clientCode(err) != want || (err == nil) != (want == "") {
							t.Errorf("%s snippet on %s: %v, want the stop %q", c.name, target, err, want)
						}
						if (opened == 1) != (want == "") {
							t.Errorf("%s snippet on %s: opened %d clients with the stop %q", c.name, target, opened, want)
						}
					}
				}
			}
		})
	}
}

// The call gets the deadline of --timeout, not only the opening of its
// client: a body that hangs would otherwise never end.
func TestClientSnippetBodyHasTheDeadline(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite://"+filepath.Join(t.TempDir(), "app.db"))
	mustRun(t, "database", "sqlite", "query", "lite", "--write", "create table t (id int)")
	mustRun(t, "cache", "redis", "add", "cash", "redis://"+fakeCacheRead(t, true, "v"))
	mustRun(t, "import", "kubeconfig", kubeconfigAt(t, "https://127.0.0.1:1"))
	for typ, target := range map[string]string{"database": "lite", "cache": "cash", "cluster": "prod"} {
		closeStoreAtEnd(t)
		resetApproval()
		st, err := loadState()
		if err != nil {
			t.Fatal(err)
		}
		var left time.Duration
		ran := false
		b := clientSnippet(typ, capability.Read, nil)
		b.Run = func(ctx context.Context, _ snippet.Client, _ snippet.Values) (any, error) {
			ran = true
			if d, ok := ctx.Deadline(); ok {
				left = time.Until(d)
			}
			return map[string]any{"ok": true}, nil
		}
		e, err := resolveSnippetEntry(tcl, st, b, target)
		if err != nil {
			t.Fatal(err)
		}
		const limit = 40 * time.Second
		savedTimeout, savedW := tcl.flags.timeout, tcl.out.W
		tcl.flags.timeout, tcl.out.W = limit, &bytes.Buffer{}
		err = runSnippetEntry(tcl, context.Background(), st, b, e, nil)
		tcl.flags.timeout, tcl.out.W = savedTimeout, savedW
		if err != nil || !ran {
			t.Errorf("%s: ran %v, %v", typ, ran, err)
		} else if left <= 0 || left > limit {
			t.Errorf("%s: the call has %v left, want a deadline within %v", typ, left, limit)
		}
	}
}

// A change and a read each write an audit record with the snippet and the
// entry, as the commands they replace do (a cluster's read writes none), and
// a failing call still closes its client and says why in the record.
func TestClientSnippetAudit(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite://"+filepath.Join(t.TempDir(), "app.db"))

	change := clientSnippet("database", capability.Change, func(snippet.Client, snippet.Values) (any, error) {
		return nil, out.Errf(out.ExitConnect, "DB_CONNECT", "check it", "refused")
	})
	opened, closed, _, err := clientRun(t, change, "lite", struct{}{}, nil)
	if clientCode(err) != "DB_CONNECT" || opened != 1 || closed != 1 {
		t.Fatalf("a failing change: %v, opened %d, closed %d; want its error and a closed client", err, opened, closed)
	}
	a := lastAudit(t)
	conns, _ := a["conns"].([]any)
	if a["command"] != "snippet.exec" || a["remote"] != "snippet db-info" || a["ok"] != false || a["error"] != "DB_CONNECT" || a["risk"] != "write" || len(conns) != 1 || conns[0] != "lite" {
		t.Errorf("audit record %v: want snippet.exec, remote %q, conns [lite], risk write, failed with DB_CONNECT", a, "snippet db-info")
	}

	mustRun(t, "cache", "redis", "add", "cash", "redis://127.0.0.1:1")
	mustRun(t, "host", "ssh", "add", "web1", "u@127.0.0.1:1")
	for _, c := range []struct{ typ, target, field string }{{"database", "lite", "conns"}, {"cache", "cash", "conns"}, {"host", "web1", "hosts"}} {
		read := clientSnippet(c.typ, capability.Read, nil)
		if _, _, _, err := clientRun(t, read, c.target, struct{}{}, nil); err != nil {
			t.Fatal(err)
		}
		a := lastAudit(t)
		names, _ := a[c.field].([]any)
		if a["remote"] != "snippet "+read.Name || a["ok"] != true || a["risk"] != "read" || len(names) != 1 || names[0] != c.target {
			t.Errorf("a %s read: audit record %v, want remote %q, risk read and %s [%s]", c.typ, a, "snippet "+read.Name, c.field, c.target)
		}
	}
	if err := store.Update(store.Save(), func(st *store.State) error {
		st.Conns["kube"] = &store.Conn{Name: "kube", Kind: "k8s", URL: "k8s://127.0.0.1:1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := auditText(t)
	if _, _, _, err := clientRun(t, clientSnippet("cluster", capability.Read, nil), "kube", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	if auditText(t) != before {
		t.Errorf("a cluster read wrote the audit record %v", lastAudit(t))
	}
}

// The database client is read-only: a snippet that tries to write is
// refused by the database, not by a check of ours that a body could skip.
func TestDatabaseClientIsReadOnly(t *testing.T) {
	invHome(t)
	path := filepath.Join(t.TempDir(), "app.db")
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite://"+path)
	mustRun(t, "database", "sqlite", "query", "lite", "--write", "create table t (id int)")
	var wrote, read error
	b := clientSnippet("database", capability.Read, func(c snippet.Client, _ snippet.Values) (any, error) {
		db := c.(*dbClient).db
		_, wrote = db.Exec("insert into t values (1)")
		var n int
		read = db.QueryRow("select count(*) from t").Scan(&n)
		return map[string]any{"rows": n}, nil
	})
	closeStoreAtEnd(t)
	resetApproval()
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	e, err := resolveSnippetEntry(tcl, st, b, "lite")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	saved := tcl.out.W
	tcl.out.W = &buf
	defer func() { tcl.out.W = saved }()
	if err := runSnippetEntry(tcl, context.Background(), st, b, e, nil); err != nil {
		t.Fatal(err)
	}
	if wrote == nil {
		t.Error("an insert through the database client worked; it must be opened read-only")
	}
	if read != nil && !errors.Is(read, sql.ErrNoRows) {
		t.Errorf("a select through the database client failed: %v", read)
	}
}

// Nothing registers a client snippet that changes a host until a guard for
// it is wired (fs-write waits on the write rule, Audit Q1): the runner
// refuses it, so a later built-in cannot reach SFTP without one.
func TestHostClientChangeSnippetIsRefused(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "u@127.0.0.1:1")
	b := clientSnippet("host", capability.Change, nil)
	opened, _, _, err := clientRun(t, b, "web1", struct{}{}, nil)
	if err == nil || opened != 0 {
		t.Errorf("a host client snippet at change tier: %v, opened %d; want it refused with nothing opened", err, opened)
	}
}
