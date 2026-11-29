package cli

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// windowSQLRun runs an agent's database query on a protected SQLite conn
// with the window answering allow, and returns what the window showed and
// the command's error.
func windowSQLRun(t *testing.T, sql string) ([]string, *out.Error) {
	t.Helper()
	args := []string{"database", "sqlite", "query", "lite", "--write", "--yes", sql}
	saved := tcl.args
	t.Cleanup(func() { tcl.args = saved })
	tcl.args = append([]string{"komando"}, args...)
	setCallerEnv(t, "CLAUDECODE", "1")
	var texts []string
	savedAsk := askOnScreen
	askOnScreen = func(_ *call, text string) (bool, bool) { texts = append(texts, text); return true, true }
	t.Cleanup(func() { askOnScreen = savedAsk; resetApproval() })
	resetApproval()
	_, e := invRun(t, args...)
	return texts, e
}

func windowSQLConn(t *testing.T) {
	t.Helper()
	invHome(t)
	mustRun(t, "database", "sqlite", "add", "lite", "sqlite://"+filepath.Join(t.TempDir(), "app.db"), "--protected")
	mustRun(t, "database", "sqlite", "query", "lite", "--write", "--yes", "create table t (name text, token text)")
	mustRun(t, "database", "sqlite", "query", "lite", "--write", "--yes", "insert into t values ('bob', 'old')")
}

// The window and the audit record show a secret literal of the SQL as a
// mask, with the rest of the statement as typed; the statement that runs
// is the one typed.
func TestWindowHidesSQLSecrets(t *testing.T) {
	windowSQLConn(t)
	const secret = "Zq8-kept-out"
	texts, _ := windowSQLRun(t, "UPDATE t SET token = '"+secret+"' WHERE name = 'bob'")
	if len(texts) != 1 {
		t.Fatalf("%d windows", len(texts))
	}
	if strings.Contains(texts[0], secret) || !strings.Contains(texts[0], `'UPDATE t SET token = '\''[hidden]'\'' WHERE name = '\''bob'\'''`) {
		t.Errorf("window text:\n%s", texts[0])
	}
	a := lastAudit(t)
	if strings.Contains(fmt.Sprint(a), secret) || a["sql"] != "UPDATE t SET token = '***' WHERE name = 'bob'" {
		t.Errorf("audit record: %v", a)
	}
	d := mustRun(t, "database", "sqlite", "query", "lite", "select token from t")
	if !strings.Contains(fmt.Sprint(d), secret) {
		t.Errorf("the statement that ran was not the one typed: %v", d)
	}
}

// SQL outside the two positions shows in clear: a window opens with the
// statement as typed, and the audit record keeps its text.
func TestWindowShowsOtherSQLInClear(t *testing.T) {
	windowSQLConn(t)
	const sql = `UPDATE t SET token = 'a\b' WHERE name = 'bob'`
	texts, e := windowSQLRun(t, sql)
	if e != nil {
		t.Fatalf("the command failed: %v", e)
	}
	if len(texts) != 1 || !strings.Contains(texts[0], `token = '\''a\b'\''`) {
		t.Fatalf("windows: %q", texts)
	}
	if a := lastAudit(t); a["sql"] == nil || a["sql_sha256"] != nil {
		t.Errorf("the audit record: %v", a)
	}
}

// A window that cannot find the argument it shows in another form shows
// the command line as typed.
func TestWindowLineNeedsItsArgument(t *testing.T) {
	cl := &call{args: []string{"komando", "database", "postgres", "query", "db", "--yes", "ALTER ROLE app PASSWORD 'other'"}}
	noteWindowSQL(cl, "postgres", "ALTER ROLE app PASSWORD 'Zq8'")
	if line := windowLine(cl); !strings.Contains(line, "PASSWORD '\\''other'\\''") {
		t.Errorf("line %q", line)
	}
	cl.args[6] = "ALTER ROLE app PASSWORD 'Zq8'"
	if line := windowLine(cl); !strings.Contains(line, "PASSWORD '\\''[hidden]'\\''") || strings.Contains(line, "Zq8") {
		t.Errorf("line %q", line)
	}
}
