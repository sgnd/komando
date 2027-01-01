package cli

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/dbx"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// Database commands. Safety, in order:
//  1. the SQL is classified before anything is sent (driver.ClassifySQL);
//  2. without --write it runs in a read-only transaction, so the database
//     itself refuses changes the classifier missed;
//  3. --write on a protected conn needs --yes, destructive SQL needs
//     --allow-dangerous (GuardConns);
//  4. --dry-run runs the SQL and rolls it back.

const dbDefaultTimeout = 30 * time.Second

// queryTimeout is the --timeout line of a command that runs queries.
const queryTimeout = "time limit for each query (default 30s, or the conn's statement_timeout option)"

// connHints makes the hints of a db command name the conn it was given:
// `komando database snowflake edit CONN --url ...` becomes `komando
// database snowflake edit prod-db --url ...`, so a hint is the exact next
// command for a person and an agent (fillHint fills NAME and KIND of
// `komando database KIND query NAME`).
func connHints(c *cobra.Command) {
	if f := strings.Fields(c.Use); c.RunE == nil || len(f) < 2 || f[1] != "CONN" {
		return
	}
	run := c.RunE
	c.RunE = func(cmd *cobra.Command, args []string) error {
		err := run(cmd, args)
		var e *out.Error
		if len(args) > 0 && errors.As(err, &e) {
			e.Hint = connInHint.ReplaceAllStringFunc(e.Hint, func(m string) string {
				return strings.TrimSuffix(m, "CONN") + argQ(args[0])
			})
		}
		return err
	}
}

// connInHint is CONN inside a komando database command in a hint.
var connInHint = regexp.MustCompile("`komando database [A-Za-z]+ [a-z ]*?CONN\\b")

// connKindWord is the provider word of the saved conn called name, or ""
// when there is none: a hint then keeps KIND.
func connKindWord(name string) string {
	st, err := loadState()
	if err != nil {
		return ""
	}
	c, ok := st.Conns[name]
	if !ok {
		return ""
	}
	t, err := driver.Parse(c.URL)
	if err != nil {
		return ""
	}
	return providerWord(t.Kind)
}

type dbFlags struct {
	write bool
	limit int
	args  []string
	// table is csv or tsv: -o csv/-o tsv
	table string
	// maxBytes: --max-bytes, the most a BigQuery query may read ("" is the default)
	maxBytes string
	// sqlArg: the SQL as typed on the command line, "" for a file (noteWindowSQL)
	sqlArg string
	// db is --db: another database on the conn's server ("" is the URL's own)
	db string
}

// queryNotes is the longer help of `database KIND query`.
const queryNotes = `More about query:
A run stops after 30s unless --timeout (or the statement_timeout option in
the database URL) allows more. Placeholders take their values from
--arg, in order. -o csv and -o tsv print every row (up to --limit, if
given) for spreadsheets and scripts. --db NAME runs it on another
database of the same server (PostgreSQL, MySQL, SQL Server, ClickHouse).
SQL that starts with a -- comment: pass it after -- or with -f -.

SQL Server has no read-only transaction: without --write komando rolls the
SQL back, and a statement it does not know as a read (a bare procedure
name, EXEC) needs --write. Its placeholders are @p1, @p2, ...

Oracle: placeholders are :1, :2, ... A PL/SQL block (BEGIN ... END;) runs
to the end of the text or to a line with only /, and needs --write and
--allow-dangerous. DDL (CREATE, ALTER, DROP, GRANT) commits on its own in
Oracle, so it needs --write, goes on its own, and a dry run only reports it.

ClickHouse has no transactions: without --write every request carries the
server's own readonly=1, and a statement that is not a read (INSERT, ALTER,
CREATE, ...) needs --write, goes on its own, and a dry run only reports it.
Placeholders are {p1:String}, {p2:UInt64}, ... (named p1, p2, with a type).

Snowflake has no read-only mode komando can switch on, and each statement
is a session of its own: without --write komando sends only what it rates
as a read, and a statement that is not a read needs --write, goes on its
own, and a dry run only reports it. Log in with a role that may only
read. Placeholders are ?.

BigQuery: each statement first goes as a dry run, which runs nothing and
says what BigQuery sees and how many bytes it would read (which is what
BigQuery bills). Without --write only a SELECT runs. A query that would
read more than --max-bytes (default 10GB) does not run, and the job
carries that cap too. A write needs --write, goes on its own, and
--write --dry-run shows BigQuery's dry run. Placeholders are ?; the values
go as STRING, so write CAST(? AS INT64) for a number.

On MongoDB the text is a command document in JSON, its first key
naming it ({"find": ...}, {"aggregate": ...}, {"update": ...}). komando rates
it as it rates SQL: what it does not know as a read needs --write. "$db"
picks another database than the URL's.`

// dbQueryCmd is the body of `database KIND query` (runBody).
func dbQueryCmd() *cobra.Command {
	var f dbFlags
	var file string
	c := &cobra.Command{
		Use:   "query CONN [SQL]",
		Short: "Run SQL (read only by default)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			var q string
			switch {
			case len(args) == 2 && file == "":
				q, f.sqlArg = args[1], args[1]
			case len(args) == 1 && file != "":
				b, err := readFileOrStdin(cl, file)
				if err != nil {
					return localFileErr("FILE_NOT_FOUND", err, "")
				}
				secretInBody(cl, file, b)
				noteApprovalSQL(cl, scriptLabel("the SQL", file), b)
				q = string(b)
			case len(args) == 1:
				return out.Usage("no SQL: give it as an argument, or with -f FILE (-f - reads stdin)")
			default:
				return out.Usage("give the SQL as an argument or with --file, not both")
			}
			if err := checkDBFlag(cmd, f.db); err != nil {
				return err
			}
			f.pickTable(cmd)
			if st, c, ok := mongoConn(cl, args[0]); ok {
				return runMongoQuery(cl, cmd.Context(), "db.query", st, c, q, f)
			}
			return runSQL(cl, cmd.Context(), "db.query", args[0], q, f)
		}),
	}
	f.bind(c)
	bindDB(c, &f.db)
	c.Flags().StringVarP(&file, "file", "f", "", "read SQL from a file ('-' for stdin)")
	return c
}

// bindDB adds --db to a body.
func bindDB(c *cobra.Command, db *string) {
	c.Flags().StringVar(db, "db", "", "another database on the same server (default: the one the saved URL names)")
}

// checkDBFlag refuses an empty --db: a script whose variable is empty must
// not get the conn's own database instead.
func checkDBFlag(cmd *cobra.Command, db string) error {
	if cmd.Flags().Changed("db") && db == "" {
		return out.Usage("--db takes a database name; leave it out for the one the saved URL names")
	}
	return nil
}

// withDB is a conn's name as a hint's command line needs it, with --db when
// one was given.
func withDB(name, db string) string {
	if db == "" {
		return name
	}
	return name + " --db " + argQ(db)
}

// noteDB adds --db to an audit record.
func noteDB(rec map[string]any, db string) {
	if db != "" {
		rec["database"] = db
	}
}

// connOn is the one database conn expr picks, or with db a copy of it that
// opens database db on the same server. The copy keeps the conn's name,
// password and marks; what other conns to db hide from AI agents is hidden
// here too.
func connOn(cl *call, st *store.State, expr, db string) (*store.Conn, error) {
	c, err := singleConn(cl, st, expr, "db")
	if err != nil || db == "" {
		return c, err
	}
	cl.onDB = db
	on := *c
	if on.URL, err = urlOn(c.URL, db); err != nil {
		return nil, err
	}
	notePersonal(cl, st, nil, []*store.Conn{&on})
	return &on, nil
}

// urlOn is a conn URL with db as its database: the path, and no option
// that names another one.
func urlOn(raw, db string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", out.Usage("komando cannot read the conn URL, so --db cannot change its database")
	}
	u.Path, u.RawPath = "/"+db, ""
	q := u.Query()
	n := len(q)
	for key := range q {
		if strings.EqualFold(key, "database") || strings.EqualFold(key, "dbname") {
			delete(q, key)
		}
	}
	if len(q) != n {
		u.RawQuery = q.Encode()
	}
	t, err := driver.Parse(u.String())
	if err != nil {
		return "", err
	}
	if t.Database != db {
		return "", out.Usage("--db %q is not a database name", db)
	}
	return u.String(), nil
}

// pickTable sets f.table from -o csv/tsv. Without --limit an export has
// every row.
func (f *dbFlags) pickTable(cmd *cobra.Command) {
	cl := callOf(cmd)
	f.table = cl.flags.table
	if f.table != "" && !cmd.Flags().Changed("limit") {
		f.limit = 0
	}
}

// sqlFlagError explains the usual cause of an unknown flag here: SQL that
// starts with a -- comment, which reads as a flag.
func sqlFlagError(cmd *cobra.Command, err error) error {
	if holdsKeyText(err.Error()) { // a private key read as a flag is never repeated
		return keyTextFlagError(cmd, err)
	}
	if rest, ok := strings.CutPrefix(err.Error(), "unknown flag: --"); ok && (rest == "" || strings.ContainsAny(rest, " \t\n")) {
		return out.Errf(out.ExitUsage, "USAGE", "put -- before the SQL (komando database KIND query NAME -- \"-- note ...\"), or read it with -f FILE or -f - (stdin)",
			"the SQL starts with a -- comment, which reads as a flag")
	}
	return err
}

func (f *dbFlags) bind(c *cobra.Command) {
	c.Flags().BoolVar(&f.write, "write", false, "allow changes (runs in a normal transaction; combine with --dry-run to roll back)")
	c.Flags().IntVarP(&f.limit, "limit", "n", 500, "the most rows to return per statement (0 = no limit; --max-output caps the size too)")
	c.Flags().StringArrayVar(&f.args, "arg", nil, "value for a placeholder ($1 in postgres, ? in mysql/sqlite, @p1 in sqlserver, :1 in oracle, {p1:String} in clickhouse, ? in snowflake and bigquery); repeat in order")
	c.Flags().Var(&bytesFlag{text: &f.maxBytes}, "max-bytes", "BigQuery: the most a query may read, which BigQuery bills by, like 50GB (default 10GB; 0 = no cap)")
}

// dbTimeout is --timeout, or 30s without it.
func dbTimeout(cl *call) time.Duration {
	if cl.flags.timeout > 0 {
		return cl.flags.timeout
	}
	return dbDefaultTimeout
}

// connTimeout is dbTimeout with the conn's own statement_timeout option
// (`database PROVIDER edit NAME --option statement_timeout=10s`); --timeout still wins.
func connTimeout(cl *call, c *store.Conn) time.Duration {
	if cl.flags.timeout > 0 {
		return cl.flags.timeout
	}
	if v := c.Options["statement_timeout"]; v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
		if ms, err := strconv.Atoi(v); err == nil && ms > 0 { // Postgres style: milliseconds
			return time.Duration(ms) * time.Millisecond
		}
	}
	return dbDefaultTimeout
}

// openDB connects to c, through its --via host when set. The returned
// function closes the database and the SSH connection.
func openDB(cl *call, ctx context.Context, st *store.State, c *store.Conn, readOnly bool) (*sql.DB, func(), error) {
	a, err := openAccess(cl, ctx, st, c)
	if err != nil {
		return nil, nil, err
	}
	if a.Target.Kind.Name == "sqlite" && !readOnly && cl.dryRun() {
		// a --write run creates a missing file; a dry run must not
		if _, err := os.Stat(dbx.SQLitePath(a.Target)); errors.Is(err, fs.ErrNotExist) {
			a.Close()
			return nil, nil, out.Errf(out.ExitConnect, "DB_CONNECT",
				"check the path in the conn URL (`"+entryCmd(entryWords(c), "show", c.Name)+"`); without --dry-run, --write creates a new, empty database there",
				"cannot open %s: the file does not exist, and a dry run does not create it", a.Target.Path)
		}
	}
	cctx, cancel := context.WithTimeout(ctx, sshOpts(cl, st).ConnectTimeout)
	defer cancel()
	db, err := dbx.Open(cctx, c.URL, a.Target, a.Password, a.Dial, readOnly, "komando/"+actor(cl))
	if err != nil {
		a.Close()
		return nil, nil, viaTimeout(c, err)
	}
	return db, func() { db.Close(); a.Close() }, nil
}

type queryData struct {
	Conn     string `json:"conn"`
	Database string `json:"database,omitempty"` // --db: the other database it ran on
	Risk     string `json:"risk"`
	Write    bool   `json:"write"`
	DryRun   bool   `json:"dry_run,omitempty"`
	*dbx.Result
}

// runSQL classifies, guards, runs and audits one SQL text on one conn.
func runSQL(cl *call, ctx context.Context, name, connExpr, query string, f dbFlags) error {
	st, err := loadState()
	if err != nil {
		return err
	}
	c, err := connOn(cl, st, connExpr, f.db)
	if err != nil {
		return err
	}
	plan, err := classifyConnQuery(cl, c, query, f)
	if err != nil {
		return err
	}
	noteWindowSQL(cl, c.Kind, f.sqlArg)
	rec := map[string]any{"conns": []string{c.Name}, "risk": plan.Risk.String(), "write": f.write}
	noteDB(rec, f.db)
	switch st.Settings.AuditSQL {
	case "hash":
		sum := sha256.Sum256([]byte(query))
		rec["sql_sha256"] = hex.EncodeToString(sum[:])
	case "off":
	default:
		recordSQL(rec, c.Kind, query)
	}
	if len(f.args) > 0 {
		rec["args"] = len(f.args) // values may be personal data; record only how many
	}
	fail := func(err error) error {
		rec["error"] = toErr(err).Code
		audit(cl, st, name, nil, "", false, rec)
		return err
	}
	if err := cmp.Or(refuseHiddenSQL(f.write, query, f.args), hiddenColumnUse(cl, c, query)); err != nil {
		return fail(err)
	}
	if !f.write && plan.NeedsWrite() {
		e := out.Errf(out.ExitPolicy, "WRITE_REQUIRES_FLAG",
			"this SQL changes data; run it again with --write (try --write --dry-run first)",
			"%s statement needs --write", plan.Risk)
		if len(plan.RuleIDs) > 0 {
			// say what the matched rule found, not a generic "changes data"
			e.Message += fmt.Sprintf(" (and --allow-dangerous: %s)", strings.Join(plan.Reasons, "; "))
			e.Hint = "this SQL " + strings.Join(plan.Reasons, "; ") + ": only if that is intended, confirm with the user and run it again with --write --allow-dangerous"
		}
		return fail(e)
	}
	if f.write {
		// --write opens a read-write transaction whatever the SQL looks like,
		// so a protected conn asks even for SQL rated read (as shell does)
		v := plan.Verdict
		v.Risk = max(v.Risk, driver.RiskWrite)
		if users := droppedUsers(plan.Statements); len(users) > 0 {
			askTypes(cl, users, "database users")
		}
		if err := GuardConns(cl, st, []*store.Conn{c}, v); err != nil {
			return fail(err)
		}
		if cl.dryRun() && (cl.out.Blocked() != nil || cl.dryRunHeld()) {
			// the real run would stop here or ask a person: run nothing, since the
			// rollback of a dry run does not undo every statement (a
			// killed session, COPY ... PROGRAM, code inside DO)
			res := &dbx.Result{Results: []dbx.StatementResult{}}
			for _, s := range plan.Statements {
				res.Results = append(res.Results, dbx.StatementResult{SQL: s.SQL, Keyword: s.Keyword, Risk: s.Risk.String(),
					Skipped: "dry run: the real run would stop at a safety check, so nothing was run"})
			}
			rec["committed"] = false
			audit(cl, st, name, nil, "", true, rec)
			cl.out.Print(name, queryData{Conn: c.Name, Database: f.db, Risk: plan.Risk.String(), Write: f.write, DryRun: true, Result: res}, nil)
			return nil
		}
	}
	db, closeDB, err := openDB(cl, ctx, st, c, !f.write)
	if err != nil {
		return fail(err)
	}
	defer closeDB()
	args := make([]any, len(f.args))
	for i, a := range f.args {
		args[i] = a
	}
	res, err := dbx.Run(ctx, db, c.Kind, plan, dbx.Options{Write: f.write, DryRun: cl.dryRun(), Limit: f.limit,
		MaxBytes: maxOutput(cl, st), Timeout: connTimeout(cl, c), Args: args, MaxBilled: f.maxBilled(c.Kind)})
	if err != nil {
		return fail(err)
	}
	var affected int64
	for _, r := range res.Results {
		if r.RowsAffected != nil {
			affected += *r.RowsAffected
		}
	}
	rec["rows_affected"] = affected
	rec["committed"] = res.Committed
	audit(cl, st, name, nil, "", true, rec)
	return printQuery(cl, name, c, plan, f, res)
}

// printQuery shows a query's result, with the conn's mask_columns hidden
// when personal data is.
func printQuery(cl *call, name string, c *store.Conn, plan driver.SQLPlan, f dbFlags, res *dbx.Result) error {
	maskColumns(cl, c, res)
	if f.table != "" {
		// a cut export would look whole in a file: refuse it instead
		for _, r := range res.Results {
			if r.Truncated == "bytes" {
				return out.Errf(out.ExitError, "OUTPUT_TRUNCATED", "raise --max-output (bytes, for example --max-output 104857600), or narrow the SQL with WHERE or LIMIT; a whole database copies with `komando database "+dbKindOf(c)+" backup "+withDB(c.Name, f.db)+"`",
					"the rows are more than the output size cap (--max-output) allows; nothing was printed")
			}
		}
		// through Redact like every other output: vault values, and for an
		// AI agent secrets and personal data, stay hidden in CSV too
		var b strings.Builder
		if err := writeDelimited(&b, res, f.table == "tsv"); err != nil {
			return err
		}
		if _, err := io.WriteString(cl.out.W, cl.out.Redact(b.String())); err != nil {
			return err
		}
		for _, r := range res.Results {
			if r.Truncated == "rows" {
				fmt.Fprintf(cl.out.Err, "Note: showing the first %d rows of each statement; raise --limit (0 shows all)\n", f.limit)
				break
			}
		}
		return nil
	}
	for _, r := range res.Results {
		if r.Truncated == "rows" {
			cl.out.CutNoted() // the text says it under the table
		}
		if cl.dryRun() && r.Skipped != "" && !strings.HasPrefix(r.Skipped, "dry run: BigQuery checked") {
			cl.out.NotSimulated(r.Keyword + " statement: " + strings.TrimPrefix(r.Skipped, "dry run: "))
		}
	}
	cl.out.Print(name, queryData{Conn: c.Name, Database: f.db, Risk: plan.Risk.String(), Write: f.write, DryRun: cl.dryRun(), Result: res}, nil)
	return nil
}

// dropUser is a statement that removes database users: DROP USER, ROLE or
// LOGIN, with the names; what follows them (ON CLUSTER, CASCADE) is cut.
var (
	dropUser     = regexp.MustCompile(`(?is)^\s*drop\s+(?:user|role|login)\s+(?:if\s+exists\s+)?(.+?)\s*;?\s*$`)
	dropUserTail = regexp.MustCompile(`(?is)\s+(?:on\s+cluster|cascade|restrict)\b.*$`)
)

// droppedUsers are the users the statements remove: a person at the
// terminal types their names to confirm (S-7.3). DROP USER MAPPING drops
// no user.
func droppedUsers(stmts []driver.Statement) []string {
	var names []string
	for _, s := range stmts {
		m := dropUser.FindStringSubmatch(s.SQL)
		if m == nil || strings.HasPrefix(strings.ToUpper(m[1]), "MAPPING ") {
			continue
		}
		for _, n := range strings.Split(dropUserTail.ReplaceAllString(m[1], ""), ",") {
			n = strings.TrimSpace(n)
			if user, _, ok := strings.Cut(n, "@"); ok && strings.HasPrefix(n, "'") {
				n = user // a MySQL account: 'app'@'host'
			}
			if n = strings.Trim(n, "\"'`[]"); n != "" {
				names = append(names, n)
			}
		}
	}
	return names
}

// connPassword is password=VALUE inside a connection string the SQL
// passes on (dblink('host=db password=x')).
var connPassword = regexp.MustCompile(`(?i)\bpassword\s*=\s*([^\s'";(),]+)`)

// redactSQL hides the passwords in SQL text so the audit log never stores
// them: what out.SQLPasswords finds ('***', or *** for a bare word), and
// password=VALUE (a connection string, PASSWORD = 0x... HASHED).
func redactSQL(q string) string {
	q = out.SQLPasswords(q, func(lit string) string {
		if prefix, ok := out.SQLQuoted(lit); ok {
			return prefix + "'***'"
		}
		return "***"
	})
	var b strings.Builder
	last := 0
	for _, m := range connPassword.FindAllStringSubmatchIndex(q, -1) {
		v := q[m[2]:m[3]]
		if v == "***" || m[3] < len(q) && strings.ContainsRune(`('"&`, rune(q[m[3]])) {
			continue // a function, or a literal's prefix: out.SQLPasswords hid what follows
		}
		b.WriteString(q[last:m[2]])
		b.WriteString("***")
		last = m[3]
	}
	b.WriteString(q[last:])
	return b.String()
}

// maxBytesFlag reads --max-bytes for dbx.Options.MaxBilled: 0 for the
// default, -1 for no cap. Only BigQuery bills by the bytes a query reads.
func maxBytesFlag(kind, s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	if kind != "bigquery" {
		return 0, out.Usage("--max-bytes is for BigQuery conns, which bill by the bytes a query reads; drop it")
	}
	n, err := dbx.ParseBytes(s)
	if n == 0 && err == nil {
		n = -1
	}
	return n, err
}

// maxBilled is --max-bytes as maxBytesFlag reads it (classifyQuery has
// checked it).
func (f dbFlags) maxBilled(kind string) int64 {
	n, _ := maxBytesFlag(kind, f.maxBytes)
	return n
}

// classifyConnQuery is classifyQuery for conn c, and the stop for SQL
// that writes a file on a SQLite conn (sqliteFileSQL).
func classifyConnQuery(cl *call, c *store.Conn, query string, f dbFlags) (driver.SQLPlan, error) {
	plan, err := classifyQuery(c.Kind, query, f)
	if err != nil {
		return plan, err
	}
	return plan, sqliteFileSQL(cl, c, query)
}

// classifyQuery is driver.ClassifySQL for runSQL, after a check of
// --max-bytes.
func classifyQuery(kind, query string, f dbFlags) (driver.SQLPlan, error) {
	if _, err := maxBytesFlag(kind, f.maxBytes); err != nil {
		return driver.SQLPlan{}, err
	}
	return driver.ClassifySQL(kind, query)
}

// The database type of the table: komando database KIND VERB. The
// inventory verbs are the shared ones (inventoryHandlers); query, backup,
// restore and shell run today's db query, dump, restore and shell, each on
// the conns of its provider only.
func init() {
	providers := []string{"postgres", "mysql", "sqlserver", "oracle", "sqlite", "mongodb", "clickhouse", "snowflake", "bigquery"}
	inventoryHandlers("database", providers...)
	backups := map[string]bool{}
	for _, l := range allLeaves { // one pass: a provider has only the verbs the table builds
		if l.Type == "database" && l.Verb == "backup" && l.State == capability.Built {
			backups[l.Provider] = true
		}
		body := databaseBodies[l.Verb]
		if l.Type != "database" || l.State != capability.Built || body == nil {
			continue
		}
		p, verb := l.Provider, l.Verb
		handlers[l.Key] = func(cl *call, ctx context.Context, in leafInput) error {
			if err := withDatabase(cl, in.Args[0], p, verb); err != nil {
				return err
			}
			b := body()
			connHints(b)
			return runBody(cl, ctx, b, in, nil)
		}
	}
	for _, l := range allLeaves {
		if l.Type == "database" && l.Area == capability.UserArea && l.State == capability.Built {
			handlers[l.Key] = dbUserHandler(l.Provider, l.Verb)
			groupShorts["database "+l.Provider+" "+capability.UserArea] = "Database users: create one or set its password from a saved credential"
			// the group shows the leaves' own examples: a --dry-run line, then the real one
			g := "komando database " + l.Provider + " " + capability.UserArea
			examples[g] = strings.TrimPrefix(examples[g]+"\n"+l.Example, "\n")
		}
	}
	groupShorts["database"] = "Databases: save them, query them, back them up and restore them"
	examples["komando database"] = `  komando database postgres add prod-db postgres://app@10.0.0.5:5432/shop --via web1 --dry-run
  komando database postgres query prod-db "select id, email from users order by id desc limit 10"
  komando database sqlite query local "select count(*) from users"
  komando database mysql backup shop-mysql --to backups/`
	for _, p := range providers {
		groupShorts["database "+p] = databaseGroupShort[p]
		examples["komando database "+p] = databaseGroupExamples(p, backups[p])
	}
	moveType("database")
}

// databaseGroupExamples are the examples of `komando database PROVIDER`
// (3 to 5 lines, a --dry-run line before the add): save, test, query, and
// a backup where the provider has one.
func databaseGroupExamples(p string, backup bool) string {
	entry, url, read, _ := capability.DatabaseExample(p)
	c := "  komando database " + p + " "
	via := " --via web1"
	if p == "sqlite" {
		via = "" // a file on this computer
	}
	ex := c + "add " + entry + " " + url + via + " --dry-run\n" +
		c + "add " + entry + " " + url + via + "\n" +
		c + "test " + entry + "\n" +
		c + "query " + entry + " " + read
	if backup {
		ex += "\n" + c + "backup " + entry + " --to backups/"
	}
	return ex
}

// leafExtras give the leaves of a key what cobra keeps outside the table:
// the annotations their help and output read (tableOutput, helpNotes,
// timeoutHelp) and their own flag error. Keyed by (type, area, verb), so
// every provider of a verb gets the same.
var leafExtras = map[safetyKey]func(c *cobra.Command){
	{"database", "", "query"}: func(c *cobra.Command) {
		c.Annotations = map[string]string{tableOutput: "yes", helpNotes: queryNotes, timeoutHelp: queryTimeout}
		c.SetFlagErrorFunc(sqlFlagError)
	},
	{"database", "", "shell"}: func(c *cobra.Command) {
		c.Annotations = map[string]string{helpNotes: shellNotes, timeoutHelp: queryTimeout}
	},
	{"database", "", "backup"}: func(c *cobra.Command) {
		c.Annotations = map[string]string{helpNotes: backupNotes}
	},
	{"database", "", "restore"}: func(c *cobra.Command) {
		c.Annotations = map[string]string{helpNotes: restoreNotes}
	},
}

// databaseBodies are today's commands that the database leaves run
// (runBody), by verb.
var databaseBodies = map[string]func() *cobra.Command{
	"query": dbQueryCmd, "backup": dbDumpCmd, "restore": dbRestoreCmd, "shell": dbShellCmd,
}

var databaseGroupShort = map[string]string{
	"postgres":   "PostgreSQL: save a database, query it, back it up and restore it",
	"mysql":      "MySQL and MariaDB: save a database, query it, back it up and restore it",
	"sqlserver":  "SQL Server: save a database and query it",
	"oracle":     "Oracle: save a database and query it",
	"sqlite":     "SQLite: save a database file, query it and back it up",
	"mongodb":    "MongoDB: save a database and send it commands",
	"clickhouse": "ClickHouse: save a database and query it",
	"snowflake":  "Snowflake: save an account and query it",
	"bigquery":   "BigQuery: save a project and query it",
}

// withDatabase is withEntry for the database verbs: a conn of another
// provider is WRONG_KIND with the path that fits it. A database whose
// provider has no such verb (a MongoDB backup, a SQLite restore) goes on
// to the body, which refuses it with the reason and the way to do it.
// name may be a selector that picks one database (@group, kind:postgres),
// as for today's db commands.
func withDatabase(cl *call, name, provider, verb string) error {
	st, err := loadState()
	if err != nil {
		return err
	}
	c, err := singleConn(cl, st, name, "db")
	if err != nil {
		return err
	}
	if t, err := driver.Parse(c.URL); err == nil && typeWord(t.Kind.Family) == "database" {
		l, ok := capability.Find(capability.Key{Type: "database", Provider: providerWord(t.Kind), Verb: verb})
		if !ok || l.State != capability.Built {
			return nil
		}
	}
	return connIsOf(c, "database", provider, verb)
}

// dbPath is the words that run verb on the saved database called name
// (komando database postgres backup), with KIND when no conn has that name.
func dbPath(name, verb string) string {
	return "komando database " + cmp.Or(connKindWord(name), "KIND") + " " + verb
}

// dbPathOf is dbPath for a conn in hand.
func dbPathOf(c *store.Conn, verb string) string {
	return "komando database " + dbKindOf(c) + " " + verb
}

// dbKindOf is the provider word of a conn in hand, KIND when its URL does
// not parse; hints spell the rest of the path so the catalog can read it.
func dbKindOf(c *store.Conn) string {
	if t, err := driver.Parse(c.URL); err == nil {
		return providerWord(t.Kind)
	}
	return "KIND"
}
