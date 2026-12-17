package cli

import (
	"context"
	"database/sql"
	"strings"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/dbx"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// `database KIND user add|edit CONN USER --credential NAME`: a user whose
// password comes from a saved credential, so it is never typed on a command
// line or shown, and for PostgreSQL and ClickHouse never reaches the server
// (dbx.UserChange). Granting, removing and listing users are SQL (query).

// dbUserHandler is the handler of user add (action "add") and user edit.
func dbUserHandler(provider, action string) handler {
	return func(cl *call, ctx context.Context, in leafInput) error {
		st, err := loadState()
		if err != nil {
			return err
		}
		c, err := singleConn(cl, st, in.Args[0], "db")
		if err != nil {
			return err
		}
		if err := connHasUsers(c, provider, action); err != nil {
			return err
		}
		ref, err := credentialRef(capability.UserCredential, in.String(capability.UserCredential))
		if err != nil {
			return err
		}
		host := ""
		if _, ok := in.vals[capability.UserFromHost]; ok {
			host = in.String(capability.UserFromHost)
		}
		return dbUserChange(cl, ctx, st, c, in.ID, provider, action, in.Args[1], ref, host)
	}
}

// connHasUsers is connIsOf for the user leaves: a conn of a provider whose
// users komando does not write is told to use query.
func connHasUsers(c *store.Conn, provider, action string) error {
	t, err := driver.Parse(c.URL)
	if err != nil {
		return nil
	}
	if l, ok := capability.Find(capability.Key{Type: "database", Provider: providerWord(t.Kind), Area: capability.UserArea, Verb: action}); !ok || l.State != capability.Built {
		return out.Errf(out.ExitUsage, "WRONG_KIND", "send the database's own statement with `"+entryPath(t.Kind)+" query "+c.Name+" --write`",
			"%s is a %s database: komando does not set its users' passwords", c.Name, providerWord(t.Kind))
	}
	return connIsOf(c, "database", provider, capability.UserArea+" "+action)
}

// openUserDB opens the conn for user add and edit; a test gives a database
// that refuses the statement, to read what the audit log keeps.
var openUserDB = openDB

// dbUserChange creates the user or sets its password. The stops come
// before anything is read or sent: the dangerous tier, then a person's yes
// for an AI agent before the saved password goes to the conn's server
// (which could be the agent's own).
func dbUserChange(cl *call, ctx context.Context, st *store.State, c *store.Conn, name, provider, action, user, ref, host string) error {
	v := driver.Verdict{Risk: driver.RiskDestructive, RuleIDs: []string{"sql-privileges"},
		Reasons: []string{"user " + action + " " + user + ": " + driver.RuleReason("sql-privileges")}}
	askTypes(cl, []string{user}, "users") // a person at the terminal types the user's name
	if err := GuardConns(cl, st, []*store.Conn{c}, v); err != nil && !cl.dryRun() {
		audit(cl, st, name, nil, "", false, map[string]any{"conns": []string{c.Name}, "user": user, "blocked": toErr(err).Code})
		return err
	}
	if err := guardSecretUse(cl, []string{ref}, connPlace(c).text()+" as the password of database user "+user+" (conn "+c.Name+")"); err != nil {
		return err
	}
	pw, err := vault.Resolve(ref)
	if err != nil {
		return out.Errf(out.ExitNotFound, "SECRET_NOT_FOUND", "save it with `komando credential password add NAME`", "--"+capability.UserCredential+": %v", err)
	}
	var db *sql.DB
	if !cl.dryRun() { // a dry run only shows the statement: it connects to nothing
		var closeDB func()
		if db, closeDB, err = openUserDB(cl, ctx, st, c, false); err != nil {
			return err
		}
		defer closeDB()
	}
	// dbx names the two actions add and edit; the leaves' words may differ
	act := map[string]string{capability.UserAdd: "add", capability.UserEdit: "edit"}[action]
	hint := func(a string) string {
		return strings.TrimPrefix(capability.UserLine(provider, map[string]string{"add": capability.UserAdd, "edit": capability.UserEdit}[a], "CONN", user), "komando ")
	}
	shown, err := dbx.UserChange(ctx, db, c.Kind, act, dbx.UserSpec{Name: user, Host: host, Password: pw}, cl.dryRun(), hint)
	res := map[string]any{"conn": c.Name, "user": user, "sql": shown}
	if cl.dryRun() {
		res["dry_run"] = true
	} else {
		audit(cl, st, name, nil, "", err == nil, map[string]any{"conns": []string{c.Name}, "risk": v.Risk.String(), "user": user, "sql": shown})
	}
	if err != nil {
		return err
	}
	if !cl.dryRun() {
		res["done"] = action
	}
	cl.out.Print(name, res, nil)
	return nil
}
