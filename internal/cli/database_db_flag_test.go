package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/dbx"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// --db changes the database of the URL and nothing else, also where the URL
// names its database in an option.
func TestURLOnAnotherDatabase(t *testing.T) {
	for _, c := range []struct{ url, db, want string }{
		{"postgres://app@10.0.0.5:5432/shop?sslmode=require", "billing", "postgres://app@10.0.0.5:5432/billing?sslmode=require"},
		{"postgres://app@10.0.0.5:5432/shop?dbname=shop&sslmode=require", "billing", "postgres://app@10.0.0.5:5432/billing?sslmode=require"},
		{"mysql://app@10.0.0.6:3306", "billing", "mysql://app@10.0.0.6:3306/billing"},
		{"sqlserver://app@10.0.0.7:1433?Database=sales&encrypt=true", "hr", "sqlserver://app@10.0.0.7:1433/hr?encrypt=true"},
		{"clickhouse://app@10.0.0.10:8123/events", "logs", "clickhouse://app@10.0.0.10:8123/logs"},
		{"postgres://app@10.0.0.5:5432/shop", "a?b#c d", "postgres://app@10.0.0.5:5432/a%3Fb%23c%20d"},
	} {
		if got, err := urlOn(c.url, c.db); err != nil || got != c.want {
			t.Errorf("%s on %s: %q %v, want %q", c.url, c.db, got, err, c.want)
		}
	}
	if got, err := urlOn("clickhouse://app@10.0.0.10:8123/events", "a/b"); err == nil {
		t.Errorf("a name ClickHouse cannot have: %q", got)
	}
}

// query --db logs in to the other database: the PostgreSQL server sees its
// name in the first message.
func TestQueryOpensTheDatabaseOfTheFlag(t *testing.T) {
	invHome(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	first := make(chan []byte, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			b := make([]byte, 4096)
			n, _ := c.Read(b)
			select {
			case first <- b[:n]:
			default:
			}
			c.Close()
		}
	}()
	mustRun(t, "database", "postgres", "add", "pg", fmt.Sprintf("postgres://app@%s/shop?sslmode=disable", ln.Addr()))
	if _, e := invRun(t, "database", "postgres", "query", "pg", "--db", "billing", "select 1"); e == nil {
		t.Fatal("the server hangs up, so the query must fail")
	}
	select {
	case b := <-first:
		if !bytes.Contains(b, []byte("database\x00billing\x00")) {
			t.Errorf("the login names another database: %q", b)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no login reached the server")
	}
}

// backup --db dumps the other database and names the file after it; an
// empty --db is refused, never read as the conn's own database.
func TestBackupTakesTheDatabaseOfTheFlag(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "db1", "u@10.0.0.2")
	mustRun(t, "database", "mysql", "add", "my", "mysql://app@10.0.0.3:3306/shop", "--via", "db1")
	d := mustRun(t, "database", "mysql", "backup", "my", "--db", "billing", "--dry-run")
	tool, _ := d["tool"].([]any)
	if len(tool) == 0 || tool[len(tool)-1] != "billing" || slices.Contains(tool, any("shop")) {
		t.Errorf("mysqldump gets %v, want the database billing", tool)
	}
	if f, _ := d["file"].(string); !strings.HasPrefix(f, "my-billing-") {
		t.Errorf("file %q, want my-billing-<date>", f)
	}
	wantCode(t, "USAGE", "database", "mysql", "backup", "my", "--db", "", "--dry-run")
	wantCode(t, "USAGE", "database", "mysql", "query", "my", "--db", "", "select 1")
	if note := restoreNote(tcl, "my", "billing", "b.sql"); strings.Contains(note, "restore my ") {
		t.Errorf("the way back loads billing over the conn's own database: %s", note)
	}
}

// What another entry for the database hides from AI agents is hidden through
// --db too.
func TestDBFlagKeepsWhatTheOtherEntryHides(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "postgres", "add", "shop", "postgres://app@10.0.0.5:5432/shop")
	mustRun(t, "database", "postgres", "add", "hr", "postgres://app@10.0.0.5:5432/hr", "--option", "mask_columns=birth_date")
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	saved := st.Conns["shop"].URL
	was, twins := tcl.personalCmd, tcl.twinMask
	t.Cleanup(func() { tcl.personalCmd, tcl.twinMask = was, twins })
	tcl.personalCmd, tcl.twinMask = true, nil
	c, err := connOn(tcl, st, "shop", "")
	if err != nil || slices.Contains(maskedColumnsFor(tcl, c), "birth_date") {
		t.Fatalf("shop itself hides nothing: %v %v", maskedColumnsFor(tcl, c), err)
	}
	c, err = connOn(tcl, st, "shop", "hr")
	if err != nil {
		t.Fatal(err)
	}
	if got := maskedColumnsFor(tcl, c); !slices.Contains(got, "birth_date") {
		t.Errorf("shop --db hr hides %v, want birth_date", got)
	}
	if st.Conns["shop"].URL != saved {
		t.Errorf("the saved entry changed: %s", st.Conns["shop"].URL)
	}
}

// dbNames makes db.internal the server 10.0.0.5 for this test, and every
// other name unknown.
func dbNames(t *testing.T) {
	t.Helper()
	dnsCache.Clear()
	old := inventory.LookupHost
	inventory.LookupHost = func(_ context.Context, host string) ([]string, error) {
		if host == "db.internal" {
			return []string{"10.0.0.5"}, nil
		}
		return nil, errors.New("no such host")
	}
	t.Cleanup(func() { inventory.LookupHost = old; dnsCache.Clear() })
}

// hiddenOn are the columns hidden for an AI agent on conn name of st, with
// --db db when it is not "".
func hiddenOn(t *testing.T, st *store.State, name, db string) []string {
	t.Helper()
	cmd, twins, personal := tcl.personalCmd, tcl.twinMask, tcl.out.Personal
	defer func() { tcl.personalCmd, tcl.twinMask, tcl.out.Personal = cmd, twins, personal }()
	tcl.personalCmd, tcl.twinMask, tcl.out.Personal = true, nil, false
	c, err := connOn(tcl, st, name, db)
	if err != nil {
		t.Fatal(err)
	}
	if db == "" {
		notePersonal(tcl, st, nil, []*store.Conn{c})
	}
	got := maskedColumnsFor(tcl, c)
	if (len(got) > 0) != tcl.out.Personal {
		t.Errorf("%s --db %q: columns %v, personal data hidden %v", name, db, got, tcl.out.Personal)
	}
	return got
}

// --db keeps what the other entry for that database hides, in whatever form
// that entry names its server and its database; so does a saved entry for
// the same database. Another database of a PostgreSQL server hides nothing.
func TestDBFlagKeepsWhatAnyFormOfTheEntryHides(t *testing.T) {
	dbNames(t)
	for _, c := range []struct{ name, hr, shop, saved string }{
		{"the path", "postgres://app@10.0.0.5/hr", "postgres://app@10.0.0.5/shop", "postgres://app@10.0.0.5/hr"},
		{"named after the user", "postgres://hr@10.0.0.5", "postgres://app@10.0.0.5/shop", "postgres://app@10.0.0.5/hr"},
		{"named after the user option", "postgres://app@10.0.0.5/?user=hr", "postgres://app@10.0.0.5/shop", "postgres://app@10.0.0.5/hr"},
		{"the dbname option", "postgres://app@10.0.0.5/?dbname=hr", "postgres://app@10.0.0.5/shop", "postgres://app@10.0.0.5/hr"},
		{"the database option", "postgres://app@10.0.0.5?database=hr", "postgres://app@10.0.0.5/shop", "postgres://app@10.0.0.5/hr"},
		{"the option before the path", "postgres://app@10.0.0.5/app?dbname=hr", "postgres://app@10.0.0.5/shop", "postgres://app@10.0.0.5/hr"},
		{"a host name", "postgres://app@db.internal/hr", "postgres://app@10.0.0.5/shop", "postgres://app@10.0.0.5/hr"},
		{"an address for a host name", "postgres://app@10.0.0.5/hr", "postgres://app@db.internal/shop", "postgres://hr@db.internal"},
		{"a host name and the user", "postgres://hr@db.internal", "postgres://app@10.0.0.5/shop", "postgres://app@10.0.0.5/?dbname=hr"},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := &store.State{Conns: map[string]*store.Conn{
				"hr":    {Name: "hr", Kind: "postgres", URL: c.hr, Options: map[string]string{"mask_columns": "birth_date"}},
				"shop":  {Name: "shop", Kind: "postgres", URL: c.shop},
				"saved": {Name: "saved", Kind: "postgres", URL: c.saved},
			}}
			if got := hiddenOn(t, st, "shop", "hr"); !slices.Contains(got, "birth_date") {
				t.Errorf("shop --db hr hides %v, want birth_date", got)
			}
			if got := hiddenOn(t, st, "saved", ""); !slices.Contains(got, "birth_date") {
				t.Errorf("the saved entry hides %v, want birth_date", got)
			}
			if got := hiddenOn(t, st, "shop", "billing"); len(got) > 0 {
				t.Errorf("shop --db billing hides %v, want nothing", got)
			}
			if got := hiddenOn(t, st, "shop", ""); len(got) > 0 {
				t.Errorf("shop itself hides %v, want nothing", got)
			}
		})
	}
}

// MySQL, SQL Server and ClickHouse conns read every database of the server,
// so what one entry hides is hidden on each database of it, named or not, and
// under each name of the server.
func TestDBFlagKeepsWhatTheServerHides(t *testing.T) {
	dbNames(t)
	for _, kind := range []string{"mysql", "sqlserver", "clickhouse"} {
		for _, hr := range []string{"://app@10.0.0.5/hr", "://hr@10.0.0.5", "://app@db.internal/hr", "://hr@db.internal"} {
			st := &store.State{Conns: map[string]*store.Conn{
				"hr":    {Name: "hr", Kind: kind, URL: kind + hr, Options: map[string]string{"mask_columns": "birth_date"}},
				"shop":  {Name: "shop", Kind: kind, URL: kind + "://app@10.0.0.5/shop"},
				"other": {Name: "other", Kind: kind, URL: kind + "://app@10.0.0.9/shop"},
			}}
			for _, db := range []string{"hr", "billing", ""} {
				if got := hiddenOn(t, st, "shop", db); !slices.Contains(got, "birth_date") {
					t.Errorf("%s%s: shop --db %q hides %v, want birth_date", kind, hr, db, got)
				}
			}
			if got := hiddenOn(t, st, "other", "hr"); len(got) > 0 {
				t.Errorf("%s%s: another server hides %v", kind, hr, got)
			}
		}
	}
}

// Entries whose URLs name the same database keep one hiding, also when an
// option or the user would open another one.
func TestEntriesThatNameOneDatabaseHideAlike(t *testing.T) {
	dbNames(t)
	for _, c := range [][2]string{
		{"postgres://app@10.0.0.5/hr", "postgres://app@10.0.0.5/hr?dbname=shop"},
		{"postgres://hr@10.0.0.5", "postgres://app@10.0.0.5"},
		{"postgres://app@10.0.0.5/hr", "postgres://app@10.0.0.5/HR"},
		{"postgres://app@10.0.0.5/?service=hr", "postgres://app@10.0.0.5/shop"},
	} {
		hr := &store.Conn{Name: "hr", URL: c[0], Options: map[string]string{"mask_columns": "birth_date"}}
		st := &store.State{Conns: map[string]*store.Conn{"hr": hr, "b": {Name: "b", URL: c[1]}}}
		if maskedTwin(st, st.Conns["b"]) == nil {
			t.Errorf("%s and %s hide apart", c[0], c[1])
		}
	}
}

// An export that is too large leads to a backup of the database it read.
func TestCutExportNamesTheDatabaseOfTheFlag(t *testing.T) {
	c := &store.Conn{Name: "shop", Kind: "postgres", URL: "postgres://app@10.0.0.5/billing"}
	for db, want := range map[string]string{
		"":         "`komando database postgres backup shop`",
		"billing":  "`komando database postgres backup shop --db billing`",
		"my sales": "`komando database postgres backup shop --db 'my sales'`",
	} {
		res := &dbx.Result{Results: []dbx.StatementResult{{Truncated: "bytes"}}}
		e := toErr(printQuery(tcl, "db.query", c, driver.SQLPlan{}, dbFlags{db: db, table: "csv"}, res))
		if e == nil || e.Code != "OUTPUT_TRUNCATED" || !strings.Contains(e.Hint, want) {
			t.Errorf("--db %q: %+v, want the hint to hold %s", db, e, want)
		}
	}
}

// The typed question and the JSON answer name the database of --db; without
// the flag both stay as they were.
func TestQuestionAndAnswerNameTheDatabase(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "db1", "u@10.0.0.2")
	mustRun(t, "database", "mysql", "add", "my", "mysql://app@10.0.0.3:3306/shop", "--via", "db1")
	if d := mustRun(t, "database", "mysql", "backup", "my", "--db", "billing", "--dry-run"); d["database"] != "billing" {
		t.Errorf("backup --db answers %v, want the database billing", d)
	}
	if d := mustRun(t, "database", "mysql", "backup", "my", "--dry-run"); d["database"] != nil {
		t.Errorf("backup without --db names a database: %v", d)
	}
	setGate(tcl, false, gateDryRun)
	for _, c := range []struct {
		flags []string
		named bool
	}{{[]string{"--db", "billing"}, true}, {nil, false}} {
		said := typesAnswers(t, "no\n")
		args := append([]string{"database", "mysql", "query", "my", "--write", "drop table invoices"}, c.flags...)
		if _, e := invRun(t, args...); e == nil {
			t.Errorf("%v: a wrong answer ran it", c.flags)
		}
		if !strings.Contains(said.String(), "Type the name my to continue: ") || strings.Contains(said.String(), `It works on the database "billing".`) != c.named {
			t.Errorf("%v: the question:\n%s", c.flags, said)
		}
	}
}

// The JSON answer of a query names the database of --db.
func TestQueryAnswerNamesTheDatabase(t *testing.T) {
	c := &store.Conn{Name: "shop", Kind: "postgres", URL: "postgres://app@10.0.0.5/billing"}
	var b bytes.Buffer
	saved := tcl.out
	tcl.out = &out.Printer{Format: "json", W: &b, Err: &b}
	t.Cleanup(func() { tcl.out = saved })
	if err := printQuery(tcl, "db.query", c, driver.SQLPlan{}, dbFlags{db: "billing"}, &dbx.Result{}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Data struct{ Conn, Database string }
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil || got.Data.Conn != "shop" || got.Data.Database != "billing" {
		t.Errorf("%v %+v: %s", err, got, b.String())
	}
}
