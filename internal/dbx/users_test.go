package dbx

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

func TestScramVerifier(t *testing.T) {
	v, err := scramVerifier("pencil", []byte("0123456789abcdef"), 4096)
	if err != nil || !strings.HasPrefix(v, "SCRAM-SHA-256$4096:MDEyMzQ1Njc4OWFiY2RlZg==$") || strings.Count(v, ":") != 2 {
		t.Errorf("verifier %q %v", v, err)
	}
	a, _ := newScram("pencil")
	b, _ := newScram("pencil")
	if a == b {
		t.Error("each verifier has its own salt")
	}
}

// PostgreSQL and ClickHouse get a hash komando computes, so the password
// itself never reaches the server; every engine's shown form hides it.
func TestUserSQLHidesThePassword(t *testing.T) {
	ctx := context.Background()
	const pw = "s3cr'et"
	for _, c := range []struct {
		kind, action, stmtPrefix, shown string
		hashed                          bool
	}{
		{"postgres", "add", `create role "app_ro" login password 'SCRAM-SHA-256$`, `create role "app_ro" login password '[hidden]'`, true},
		{"postgres", "edit", `alter role "app_ro" password 'SCRAM-SHA-256$`, `alter role "app_ro" password '[hidden]'`, true},
		{"clickhouse", "add", "create user `app_ro` identified with sha256_hash by '", "create user `app_ro` " + chHiddenPassword, true},
		{"clickhouse", "edit", "alter user `app_ro` identified with sha256_hash by '", "alter user `app_ro` " + chHiddenPassword, true},
		{"mysql", "add", `create user 'app_ro'@'%' identified by 's3cr''et'`, `create user 'app_ro'@'%' identified by '[hidden]'`, false},
		{"mysql", "edit", `alter user 'app_ro'@'%' identified by 's3cr''et'`, `alter user 'app_ro'@'%' identified by '[hidden]'`, false},
		{"sqlserver", "add", "set xact_abort on; begin transaction; create login [app_ro] with password = N's3cr''et'; create user [app_ro] for login [app_ro]; commit",
			"create login [app_ro] with password = '[hidden]'; create user [app_ro] for login [app_ro]", false},
		{"sqlserver", "edit", "alter login [app_ro] with password = N's3cr''et'", "alter login [app_ro] with password = '[hidden]'", false},
		{"oracle", "edit", `alter user "APP_RO" identified by "s3cr'et"`, `alter user "APP_RO" identified by "[hidden]"`, false},
	} {
		stmt, shown, err := userSQL(ctx, nil, c.kind, c.action, UserSpec{Name: "app_ro", Password: pw})
		if err != nil || !strings.HasPrefix(stmt, c.stmtPrefix) || shown != c.shown {
			t.Errorf("%s %s: %q / %q %v", c.kind, c.action, stmt, shown, err)
		}
		if c.hashed && strings.Contains(stmt, "s3cr") {
			t.Errorf("%s %s sends the password itself: %q", c.kind, c.action, stmt)
		}
		if strings.Contains(shown, "s3cr") {
			t.Errorf("%s %s shows the password: %q", c.kind, c.action, shown)
		}
	}
	stmt, shown, err := userSQL(ctx, nil, "oracle", "add", UserSpec{Name: "app_ro", Password: pw})
	if err != nil || !strings.Contains(stmt, `create user "APP_RO" identified by "s3cr''et"`) || !strings.Contains(stmt, "grant create session") || strings.Contains(shown, "s3cr") {
		t.Errorf("oracle add: %q / %q %v", stmt, shown, err)
	}
	if stmt, _, _ := userSQL(ctx, nil, "mysql", "add", UserSpec{Name: "app", Host: "10.0.%", Password: `a\b`}); stmt != `create user 'app'@'10.0.%' identified by 'a\\b'` {
		t.Errorf("mysql host and backslash: %q", stmt)
	}
}

func TestUserSQLRefuses(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		kind, action string
		u            UserSpec
	}{
		{"postgres", "add", UserSpec{Name: "", Password: "x"}},
		{"postgres", "add", UserSpec{Name: "1abc", Password: "x"}},
		{"postgres", "add", UserSpec{Name: "a b", Password: "x"}},
		{"postgres", "edit", UserSpec{Name: `x";drop`, Password: "x"}},
		{"postgres", "add", UserSpec{Name: strings.Repeat("a", 64), Password: "x"}},
		{"postgres", "add", UserSpec{Name: "app"}},                                // no password
		{"postgres", "add", UserSpec{Name: "app", Host: "10.0.%", Password: "x"}}, // --from-host is MySQL's
		{"mysql", "add", UserSpec{Name: "app", Host: "a b", Password: "x"}},
		{"oracle", "add", UserSpec{Name: "app", Password: `a"b`}},
		{"postgres", "rm", UserSpec{Name: "app", Password: "x"}}, // removing a user is a query
		{"sqlite", "add", UserSpec{Name: "app", Password: "x"}},
	} {
		if _, _, err := userSQL(ctx, nil, c.kind, c.action, c.u); err == nil {
			t.Errorf("%s %s %+v accepted", c.kind, c.action, c.u)
		}
	}
}

// A server's error can quote the statement back (MySQL's "near '...'",
// SQL Server's unclosed quotation, ClickHouse's syntax position). The
// error komando gives never holds the password, in any form userSQL wrote
// it, nor the hash that the shown statement hides.
func TestUserErrHidesThePassword(t *testing.T) {
	const pw = `s3cr'et\x`
	ctx := context.Background()
	stmt, _, err := userSQL(ctx, nil, "clickhouse", "edit", UserSpec{Name: "app_ro", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Split(stmt, "'")[1]
	cmd := func(verb string) string { return "komando database mysql user " + verb + " CONN app_ro" }
	for _, msg := range []string{
		`Error 1064 (42000): You have an error in your SQL syntax; check the manual near 's3cr''et\\x' at line 1`,
		`Error 1064 (42000): You have an error in your SQL syntax; check the manual near 'cr''et\\x' at line 1`,
		`mssql: Unclosed quotation mark after the character string 's3cr'et\x'.`,
		`ORA-20001: password s3cr'et\x is too short`,
		"code: 62, message: Syntax error: failed at position 40 ('" + hash + "')",
	} {
		e := userErr(errors.New(msg), "app_ro", cmd, userSecrets(pw, stmt))
		var oe *out.Error
		if !errors.As(e, &oe) {
			t.Fatalf("%q: %T", msg, e)
		}
		for _, part := range []string{"s3cr", "cr''et", `et\x`, hash} {
			if strings.Contains(oe.Message+oe.Hint, part) {
				t.Errorf("%q gives %q / %q: holds %q", msg, oe.Message, oe.Hint, part)
			}
		}
	}
}
