package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/store"
)

// userProviders are the providers whose users komando creates and whose
// passwords it sets from a saved credential.
var userProviders = []string{"postgres", "mysql", "sqlserver", "oracle", "clickhouse"}

// A database user's password comes from a saved credential, by its name,
// like every other credential option; --password-ref is gone everywhere.
func TestDatabaseUserLeaves(t *testing.T) {
	invHome(t)
	root := newRoot(tcl)
	for _, p := range userProviders {
		for _, verb := range []string{"add", "edit"} {
			c := findCmd(t, root, "database", p, "user", verb)
			if c.Flags().Lookup("credential") == nil || c.Flags().Lookup("password-ref") != nil {
				t.Errorf("database %s user %s: want --credential and no --password-ref", p, verb)
			}
			if (c.Flags().Lookup("from-host") != nil) != (p == "mysql") {
				t.Errorf("database %s user %s: --from-host is MySQL's alone", p, verb)
			}
		}
	}
	for _, p := range []string{"sqlite", "mongodb", "snowflake", "bigquery"} {
		if c, _, err := root.Find([]string{"database", p, "user", "add"}); err == nil && c.Name() == "add" && c.Parent().Name() == "user" {
			t.Errorf("database %s has user add: its users are not SQL komando writes", p)
		}
	}
	if findCmd(t, root, "database", "postgres", "query").Flags().Lookup("password-ref") != nil {
		t.Error("`database postgres query` takes --password-ref: a stored password would go to a server without the SECRET_DESTINATION guard")
	}
	for _, r := range capability.Replacements() {
		if r.Today == "db.user.add" || r.Today == "db.user.passwd" {
			t.Errorf("%s is still written as replaced by query", r.Today)
		}
	}
}

// The value of --credential is the name of a saved password, never a
// reference or the password itself, and it is never repeated.
func TestDatabaseUserNeedsACredentialName(t *testing.T) {
	secretHome(t)
	mustRun(t, "database", "postgres", "add", "db1", "postgres://app@127.0.0.1:1/app")
	wantCode(t, "USAGE", "database", "postgres", "user", "add", "db1", "app_ro", "--dry-run")
	for _, v := range []string{"credential:db-pass", "hunter22-typed"} {
		e := wantCode(t, "USAGE", "database", "postgres", "user", "edit", "db1", "app_ro", "--credential", v, "--dry-run")
		if strings.Contains(e.Message+e.Hint, v) {
			t.Errorf("the refusal repeats the value %q: %+v", v, e)
		}
	}
}

// A dry run shows the statement with the password hidden; PostgreSQL's is a
// SCRAM verifier komando computes, so nothing of the password is sent.
func TestDatabaseUserDryRunHidesThePassword(t *testing.T) {
	secretHome(t)
	noAgent(t)
	mustRun(t, "database", "postgres", "add", "db1", "postgres://app@127.0.0.1:1/app")
	for verb, want := range map[string]string{"add": `create role "app_ro" login password '[hidden]'`, "edit": `alter role "app_ro" password '[hidden]'`} {
		d := mustRun(t, "database", "postgres", "user", verb, "db1", "app_ro", "--credential", "db-pass", "--dry-run")
		b, _ := json.Marshal(d)
		if d["sql"] != want || strings.Contains(string(b), "pa$$1word") {
			t.Errorf("user %s: %s", verb, b)
		}
	}
}

// The password goes to the conn's server, which may be one the agent set up
// itself: after the dangerous-tier window, a person must agree that the
// saved password goes there (SECRET_DESTINATION), before any connection.
func TestDatabaseUserPasswordNeedsAPerson(t *testing.T) {
	secretHome(t)
	mustRun(t, "database", "postgres", "add", "db1", "postgres://app@127.0.0.1:1/app")
	texts := windowText(t, true)
	wantCode(t, "POLICY_BLOCKED", "database", "postgres", "user", "add", "db1", "app", "--credential", "db-pass")
	if len(*texts) != 0 {
		t.Errorf("no flag, no window: %q", *texts)
	}
	e := wantCode(t, "SECRET_DESTINATION", "database", "postgres", "user", "add", "db1", "app", "--credential", "db-pass", "--allow-dangerous")
	if !strings.Contains(e.Message, "database user app (conn db1)") {
		t.Errorf("message: %q", e.Message)
	}
	if len(*texts) != 1 {
		t.Errorf("one window, for the dangerous tier: %q", *texts)
	}
	// the test call has no typed command line: the conn and the reason name it
	if !slices.ContainsFunc(*texts, func(s string) bool { return strings.Contains(s, "change db1") && strings.Contains(s, "user add app") }) {
		t.Errorf("the window names the conn and the user: %q", *texts)
	}
}

// An AI agent's user edit that a person allows in every window: the saved
// password is in no window text and no answer (the command line holds the
// credential's name alone, and komando keeps no command history). Port 1
// refuses the connection after the stops; the audit has its own test.
func TestDatabaseUserPasswordInNoWindow(t *testing.T) {
	secretHome(t)
	mustRun(t, "database", "postgres", "add", "db1", "postgres://app@127.0.0.1:1/app")
	texts := windowText(t, true)
	d, e := invRun(t, "database", "postgres", "user", "edit", "db1", "app_ro", "--credential", "db-pass", "--allow-dangerous", "--yes")
	if e == nil || e.Code == "POLICY_BLOCKED" || e.Code == "SECRET_DESTINATION" {
		t.Fatalf("want past the stops to a refused connection: %v %+v", d, e)
	}
	if !slices.ContainsFunc(*texts, func(s string) bool { return strings.Contains(s, "credential:db-pass") }) {
		t.Errorf("a window names the secret by its reference: %q", *texts)
	}
	b, _ := json.Marshal(map[string]any{"windows": *texts, "data": d, "error": e})
	for _, part := range []string{"pa$$1word", "pa$$", "1word"} {
		if strings.Contains(string(b), part) {
			t.Errorf("%q shows up: %s", part, b)
		}
	}
}

// The audit log keeps the statement as shown (password hidden) when the
// server refuses it, and the error komando gives holds none of it either.
// The database here is SQLite, which refuses MySQL's ALTER USER.
func TestDatabaseUserAuditHoldsNoPassword(t *testing.T) {
	secretHome(t)
	mustRun(t, "database", "mysql", "add", "db1", "mysql://app@127.0.0.1:1/shop")
	windowText(t, true)
	saved := openUserDB
	t.Cleanup(func() { openUserDB = saved })
	openUserDB = func(*call, context.Context, *store.State, *store.Conn, bool) (*sql.DB, func(), error) {
		db, err := sql.Open("sqlite", ":memory:")
		return db, func() { db.Close() }, err
	}
	d, e := invRun(t, "database", "mysql", "user", "edit", "db1", "app_ro", "--credential", "db-pass", "--allow-dangerous", "--yes")
	if e == nil || e.Code != "DB_ERROR" {
		t.Fatalf("want the server's refusal: %v %+v", d, e)
	}
	audit := auditText(t)
	if !strings.Contains(audit, `identified by '[hidden]'`) {
		t.Errorf("the audit keeps the shown statement: %s", audit)
	}
	b, _ := json.Marshal(map[string]any{"data": d, "error": e, "audit": audit})
	for _, part := range []string{"pa$$1word", "pa$$", "1word"} {
		if strings.Contains(string(b), part) {
			t.Errorf("%q shows up: %s", part, b)
		}
	}
}
