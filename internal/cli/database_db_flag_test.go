package cli

import (
	"bytes"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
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
	if st.Conns["shop"].URL != "postgres://app@10.0.0.5:5432/shop" {
		t.Errorf("the saved entry changed: %s", st.Conns["shop"].URL)
	}
}
