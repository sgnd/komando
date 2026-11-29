package dbx

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
)

// markDriver stands in for MariaDB: it keeps one savepoint, refuses a new
// SAVEPOINT (error 1178) once a statement has read a non-transactional
// table (mysql.user, an Aria table), and refuses RELEASE or ROLLBACK TO
// when the savepoint is gone (error 1305), as after a COMMIT.
type markDriver struct{ log *[]string }

type markConn struct {
	log         *[]string
	savepoint   bool
	touchedAria bool
}

func (d markDriver) Open(string) (driver.Conn, error) { return &markConn{log: d.log}, nil }

func (c *markConn) Prepare(q string) (driver.Stmt, error) { return nil, errors.New("not used") }
func (c *markConn) Close() error                          { return nil }
func (c *markConn) Begin() (driver.Tx, error)             { return c, nil }
func (c *markConn) Commit() error                         { return nil }
func (c *markConn) Rollback() error                       { return nil }

func (c *markConn) run(q string) error {
	*c.log = append(*c.log, q)
	switch {
	case strings.HasPrefix(q, "SAVEPOINT"):
		if c.touchedAria {
			return errors.New("Error 1178 (42000): The storage engine for the table doesn't support SAVEPOINT")
		}
		c.savepoint = true
	case strings.HasPrefix(q, "RELEASE SAVEPOINT"):
		if !c.savepoint {
			return errors.New("Error 1305 (42000): SAVEPOINT komando_tx does not exist")
		}
		c.savepoint = false
	case strings.HasPrefix(q, "ROLLBACK TO SAVEPOINT"):
		if !c.savepoint {
			return errors.New("Error 1305 (42000): SAVEPOINT komando_tx does not exist")
		}
	case q == "COMMIT":
		c.savepoint = false
	case strings.Contains(q, "mysql.user"):
		c.touchedAria = true
	}
	return nil
}

func (c *markConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	return driver.ResultNoRows, c.run(q)
}

func (c *markConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	return nil, c.run(q)
}

var markDriverN atomic.Int32

func markTxFor(t *testing.T) (*sql.Tx, *[]string) {
	t.Helper()
	log := &[]string{}
	name := "txmark-" + string(rune('a'+markDriverN.Add(1)))
	sql.Register(name, markDriver{log})
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	return tx, log
}

// Row C771: a read of a table in a non-transactional engine (MariaDB's
// mysql.user) made the check after it fail with error 1178 on the new
// SAVEPOINT, and komando reported the transaction as ended.
func TestStillInTxMySQLReadOfNonTransactionalTable(t *testing.T) {
	ctx := context.Background()
	tx, _ := markTxFor(t)
	if err := markTx(ctx, tx, "mysql", false); err != nil {
		t.Fatal(err)
	}
	tx.ExecContext(ctx, "SELECT count(*) FROM mysql.user")
	for i := 1; i <= 2; i++ {
		if err := stillInTx(ctx, tx, "mysql", false); err != nil {
			t.Fatalf("check %d after a read of an Aria table: %v", i, err)
		}
	}
}

// The guard stays: once the transaction has ended, the read-only check
// says so, with or without a non-transactional read before it.
func TestStillInTxMySQLReadOnlyRefusesEndedTransaction(t *testing.T) {
	ctx := context.Background()
	for _, aria := range []bool{false, true} {
		tx, _ := markTxFor(t)
		if err := markTx(ctx, tx, "mysql", false); err != nil {
			t.Fatal(err)
		}
		if aria {
			tx.ExecContext(ctx, "SELECT count(*) FROM mysql.user")
		}
		tx.ExecContext(ctx, "COMMIT")
		err := stillInTx(ctx, tx, "mysql", false)
		if err == nil || !strings.Contains(err.Error(), "1305") {
			t.Fatalf("aria=%v: want the missing-savepoint error 1305, got %v", aria, err)
		}
	}
}

// A write transaction keeps RELEASE then SAVEPOINT: ROLLBACK TO would undo
// the statement's own writes.
func TestStillInTxMySQLWriteReleasesAndSetsAgain(t *testing.T) {
	ctx := context.Background()
	tx, log := markTxFor(t)
	if err := markTx(ctx, tx, "mysql", true); err != nil {
		t.Fatal(err)
	}
	if err := stillInTx(ctx, tx, "mysql", true); err != nil {
		t.Fatal(err)
	}
	want := "SAVEPOINT komando_tx|RELEASE SAVEPOINT komando_tx|SAVEPOINT komando_tx"
	if got := strings.Join(*log, "|"); got != want {
		t.Fatalf("statements %q, want %q", got, want)
	}
	tx.ExecContext(ctx, "COMMIT")
	if err := stillInTx(ctx, tx, "mysql", true); err == nil {
		t.Fatal("a write transaction that ended was not refused")
	}
}
