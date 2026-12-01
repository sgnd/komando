package cli

import (
	"maps"
	"slices"

	"github.com/sgnd/komando/internal/capability"
)

// The questions for the Databases area: queries, the shell, backups and
// restores.

func init() {
	addFormHints(databaseHints())
}

// What a provider calls things in a sentence: a person under `database
// postgres` reads about PostgreSQL only.
var (
	// dbPlaceholder is how the SQL of a provider marks a value that is passed apart.
	dbPlaceholder = map[string]string{"postgres": "$1", "mysql": "?", "sqlite": "?", "snowflake": "?", "bigquery": "?",
		"sqlserver": "@p1", "oracle": ":1", "clickhouse": "{p1:UInt64}"}
	// dbDumpTool is the program a backup runs on a server.
	dbDumpTool = map[string]string{"postgres": "pg_dump", "mysql": "mysqldump"}
	// dbReadSQL is a first query to try.
	dbReadSQL = map[string]string{"mongodb": `{"find": "users", "limit": 10}`}
)

const dbReadSQLDefault = "select id, email from users order by id desc limit 10"

// databaseVerbHints are the questions of `database PROVIDER query`, shell,
// backup and restore, by verb, worded for one provider.
func databaseVerbHints(p string) map[string]formHint {
	conn := formArg{ask: "Which database?", pick: "db",
		help: "A database from your list (`komando list kind:db`). Add one with `komando database " + p + " add`."}
	sqlHelp := "One or more statements, ending with ; when there are several."
	example := dbReadSQLDefault
	what := "SQL"
	if p == "mongodb" {
		sqlHelp, what = "A JSON command, like {\"find\": \"users\"}.", "command"
	}
	if e := dbReadSQL[p]; e != "" {
		example = e
	}
	write := formFlag{name: "write", ask: "May it change data?",
		help: "No runs it read-only, so nothing can change. Say yes only for insert, update, delete or create."}
	arg := formFlag{name: "arg", ask: "A value for a placeholder in the " + what + "?",
		help: "When the " + what + " has a placeholder (" + dbPlaceholder[p] + "), its value goes here, so you never paste it into the " + what +
			". Leave empty when there is none.",
		example: "bob@example.com"}
	limit := formFlag{name: "limit", ask: "Show at most how many rows?",
		help: "0 shows every row. Big results are cut anyway, so keep it small for a first look.", example: "100"}
	tool := dbDumpTool[p]
	on := formFlag{name: "run-on", ask: "Which server should run the backup tool?", pick: "server",
		help: "A server that has the backup tool and can reach the database. Leave empty to use the server the database is reached through."}
	if tool != "" {
		on.help = "A server that has " + tool + " and can reach the database. Leave empty to use the server the database is reached through."
	}
	tableHelp := "Leave empty for the whole database."
	if p == "postgres" {
		tableHelp += " Write schema.table."
	}
	queryFlags := []formFlag{write,
		{name: "file", ask: "Or read the " + what + " from which file on this computer?", example: "./migration.sql", local: true,
			help: "Only when you left the " + what + " empty. A file on this computer."}}
	var queryHide []string
	if dbPlaceholder[p] != "" { // MongoDB's commands have none: --arg is not asked
		queryFlags = append(queryFlags, arg)
	} else {
		queryHide = []string{"arg"}
	}
	return map[string]formHint{
		"query": {
			args: []formArg{conn, {ask: "Which " + what + " should it run? (leave empty to read it from a file)",
				example: example, help: sqlHelp, need: func(a formAnswers) bool { return a["flag:file"] == "" }}},
			flags: append(queryFlags, limit),
			hide:  queryHide,
		},
		"shell": {
			args: []formArg{{ask: "Which database?", pick: "db",
				help: "You type " + what + " in it and see the rows. \\q leaves, \\? lists what else it knows."}},
			flags: []formFlag{{name: "write", ask: "May the statements you type change data?",
				help: "No keeps the whole session read-only. Say yes only when you plan to insert, update or delete."}},
		},
		"backup": {
			args: []formArg{{ask: "Which database should it back up?", pick: "db",
				help: "A database you added to komando."}},
			flags: []formFlag{
				{name: "to", ask: "Save the backup to which file on this computer?", local: true,
					example: "./prod-2026-11-10.sql.gz",
					help:    "A new file; it never overwrites one. Ending in .gz makes it smaller. Only you can read it. Left out: NAME-<date>.sql.gz in this folder."},
				{name: "format", ask: "Which kind of backup?", choices: []string{"plain", "custom"},
					help: "plain is SQL any database tool reads. custom is PostgreSQL's own archive (needs pg_dump on a server; no .gz then)."},
				{name: "schema-only", ask: "Only the tables' shape, without the rows?",
					help: "Yes saves tables, indexes and functions but no data."},
				{name: "table", ask: "Only one table?", example: "public.orders",
					help: tableHelp},
				on},
		},
		"restore": {
			args: []formArg{{ask: "Which database should it load the backup into?", pick: "db",
				help: "What is in it now is replaced. Back it up first with `komando database " + p + " backup`, or pick a test copy when you only want to try."}},
			flags: []formFlag{
				{name: "from", ask: "Which backup file on this computer?", required: true, local: true, example: "./prod-2026-11-10.sql.gz",
					help: "A file from `komando database " + p + " backup`. A .gz file is read as it is."},
				{name: "run-on", ask: "Which server should run pg_restore?", pick: "server",
					help: "Only for a PostgreSQL custom archive. Leave empty to use the server the database is reached through."}},
		},
	}
}

// databaseHints are the questions of `komando database KIND ...`: the
// inventory verbs of each provider, and query, shell, backup and restore
// where the table builds them (one pass over the table). A flag the
// provider's leaf does not have is left out; the Next: lines name the
// provider's own words.
func databaseHints() map[string]formHint {
	hints := map[string]formHint{}
	for p, label := range databaseFormLabels {
		maps.Copy(hints, inventoryHints("database", p, "database", "Databases", label))
	}
	for _, l := range allLeaves {
		if l.Type == "database" && l.Area == capability.UserArea && l.State == capability.Built {
			hints["database "+l.Provider+" "+capability.UserArea+" "+l.Verb] = databaseUserHint(l)
			continue
		}
		h, ok := databaseVerbHints(l.Provider)[l.Verb]
		if l.Type != "database" || l.State != capability.Built || !ok {
			continue
		}
		h.flags = slices.DeleteFunc(slices.Clone(h.flags), func(f formFlag) bool {
			return !slices.ContainsFunc(l.Options, func(o capability.Option) bool { return o.Name == f.name })
		})
		db := "database " + l.Provider + " "
		switch l.Verb {
		case "query":
			h.next = []string{db + "query {} --write --dry-run \"update ...\""}
		case "backup":
			if r, ok := capability.Find(capability.Key{Type: "database", Provider: l.Provider, Verb: "restore"}); ok && r.State == capability.Built {
				h.next = []string{db + "restore {} --from FILE --dry-run"}
			}
		case "restore":
			h.next = []string{db + "query {} \"select count(*) from TABLE\""}
		}
		hints[db+l.Verb] = h
	}
	return hints
}

// databaseUsersSQL lists a provider's users: the Next: line after user add
// or user edit, so the person sees the user is there.
var databaseUsersSQL = map[string]string{
	"postgres":   "select rolname, rolcanlogin from pg_roles",
	"mysql":      "select user, host from mysql.user",
	"sqlserver":  "select name from sys.server_principals where type = 'S'",
	"oracle":     "select username from all_users",
	"clickhouse": "show users",
}

// databaseUserAsk is the user question of user add and of user edit.
var databaseUserAsk = map[string]formArg{
	capability.UserAdd: {ask: "Which user should it create?", example: "app_ro",
		help: "A new user's name on the database server. It can log in once it exists; grant its rights with query --write."},
	capability.UserEdit: {ask: "Whose password should it set?", example: "app_ro",
		help: "A user that exists on the database server. Its old password stops working."},
}

// databaseUserHint asks for the database, the user and the saved password
// of `database KIND user add|edit`; MySQL also asks where the user may
// connect from.
func databaseUserHint(l capability.Leaf) formHint {
	h := formHint{
		args: []formArg{{ask: "Which database?", pick: "db",
			help: "A database from your list (`komando list kind:db`). Add one with `komando database " + l.Provider + " add`."}, databaseUserAsk[l.Verb]},
		flags: []formFlag{{name: capability.UserCredential, ask: "Which saved password should the user get?", required: true,
			pick: "secret", example: "app-ro-pass",
			help: "A password saved with `komando credential password add NAME`. komando reads it from the vault, so it is never typed or shown."}},
	}
	if slices.ContainsFunc(l.Options, func(o capability.Option) bool { return o.Name == capability.UserFromHost }) {
		h.flags = append(h.flags, formFlag{name: capability.UserFromHost, ask: "Where may the user connect from?", example: "10.0.0.%",
			help: "The MySQL account host: a name, an address, or a pattern with %. Leave empty for anywhere (%)."})
	}
	if sql := databaseUsersSQL[l.Provider]; sql != "" {
		h.next = []string{"database " + l.Provider + " query {} \"" + sql + "\""}
	}
	return h
}

// databaseFormLabels are the Add form's kind of each database provider,
// so `database postgres add` asks the PostgreSQL questions only.
var databaseFormLabels = map[string]string{
	"postgres": "PostgreSQL", "mysql": "MySQL or MariaDB", "sqlserver": "SQL Server", "oracle": "Oracle Database",
	"mongodb": "MongoDB", "clickhouse": "ClickHouse", "snowflake": "Snowflake", "bigquery": "Google BigQuery", "sqlite": "SQLite",
}
