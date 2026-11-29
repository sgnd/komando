package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// personalDB is a SQLite file with one customer, reached as a protected
// conn (prod) and an ordinary one (dev).
func personalDB(t *testing.T) {
	t.Helper()
	invHome(t)
	dir := t.TempDir()
	// two files: a conn on the same address as a protected one is protected too
	mustRun(t, "database", "sqlite", "add", "prod", "sqlite://"+filepath.Join(dir, "prod.db"), "--protected")
	mustRun(t, "database", "sqlite", "add", "dev", "sqlite://"+filepath.Join(dir, "dev.db"))
	for _, conn := range []string{"prod", "dev"} {
		mustRun(t, "database", "sqlite", "query", conn, "--write", "--yes", "create table users (id int, name text, email text, phone text, card text)")
		mustRun(t, "database", "sqlite", "query", conn, "--write", "--yes", "insert into users values (1, 'Ada Lovelace', 'ada@example.com', '+44 20 7946 0958', '4111 1111 1111 1111')")
	}
}

// customer is the first row of `select * from users` on conn.
func customer(t *testing.T, conn string) []any {
	t.Helper()
	d := mustRun(t, "database", "sqlite", "query", conn, "select * from users")
	return d["results"].([]any)[0].(map[string]any)["rows"].([]any)[0].([]any)
}

func TestPersonalHiddenFromAgentOnProtected(t *testing.T) {
	personalDB(t)
	shown := []any{float64(1), "Ada Lovelace", "ada@example.com", "+44 20 7946 0958", "4111 1111 1111 1111"}
	hidden := []any{float64(1), "Ada Lovelace", "[hidden: email]", "[hidden: phone]", "[hidden: card]"}
	same := func(got, want []any) bool { return strings.Join(strs(got), "|") == strings.Join(strs(want), "|") }

	if got := customer(t, "prod"); !same(got, shown) {
		t.Errorf("a person sees the data: %v", got)
	}
	setCallerEnv(t, "KOMANDO_AGENT", "1")
	if got := customer(t, "prod"); !same(got, hidden) {
		t.Errorf("an agent on a protected conn: %v", got)
	}
	if got := customer(t, "dev"); !same(got, shown) {
		t.Errorf("an agent on an ordinary conn (setting protected): %v", got)
	}

	mustRun(t, "config", "set", "mask_personal", "all") // more hiding needs no yes
	if got := customer(t, "dev"); !same(got, hidden) {
		t.Errorf("setting all: %v", got)
	}
	e := wantCode(t, "SAFETY_SETTING", "config", "set", "mask_personal", "off")
	if !strings.Contains(e.Message+e.Hint, "personal") {
		t.Errorf("why: %+v", e)
	}
	os.Unsetenv("KOMANDO_AGENT") // a person turns it off
	mustRun(t, "config", "set", "mask_personal", "off", "--yes")
	setCallerEnv(t, "KOMANDO_AGENT", "1")
	if got := customer(t, "prod"); !same(got, shown) {
		t.Errorf("setting off: %v", got)
	}
	wantCode(t, "USAGE", "config", "set", "mask_personal", "sometimes")
}

func TestPersonalMaskColumns(t *testing.T) {
	personalDB(t)
	mustRun(t, "database", "sqlite", "edit", "dev", "--option", "mask_columns=Name  card")
	setCallerEnv(t, "KOMANDO_AGENT", "1")
	got := strs(customer(t, "dev"))
	want := []string{"1", "[hidden: column]", "[hidden: email]", "[hidden: phone]", "[hidden: column]"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("mask_columns on an ordinary conn: %v", got)
	}

	// CSV goes through the same masking
	var buf bytes.Buffer
	saved := tcl.out.W
	tcl.out.W = &buf
	root := newRoot(tcl)
	t.Cleanup(endCommand) // the next test starts with none of this command's flags
	root.SetArgs([]string{"database", "sqlite", "query", "prod", "-o", "csv", "select email, card from users"})
	err := root.Execute()
	tcl.out.W = saved
	if err != nil || !strings.Contains(buf.String(), "[hidden: email],[hidden: card]") || strings.Contains(buf.String(), "ada@") {
		t.Errorf("CSV for an agent: %q %v", buf.String(), err)
	}
}

func TestPersonalHiddenValueNotWritten(t *testing.T) {
	personalDB(t)
	setCallerEnv(t, "KOMANDO_AGENT", "1")
	wantCode(t, "HIDDEN_VALUE", "database", "sqlite", "query", "dev", "--write", "update users set email = '[hidden: email]' where id = 1")
	wantCode(t, "HIDDEN_VALUE", "database", "sqlite", "query", "dev", "--write", "--arg", "[hidden: phone]", "update users set phone = ? where id = 1")
	os.Unsetenv("KOMANDO_AGENT")
	resetApproval()
	if got := strs(customer(t, "dev")); got[2] != "ada@example.com" || got[3] != "+44 20 7946 0958" {
		t.Errorf("the real values stay: %v", got)
	}
}

func TestPersonalOnlyForDataCommands(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "admin@web1.example.com", "--protected")
	setCallerEnv(t, "KOMANDO_AGENT", "1")
	for _, args := range [][]string{{"host", "ssh", "show", "web1"}, {"list"}} {
		b, _ := json.Marshal(mustRun(t, args...))
		if strings.Contains(string(b), "[hidden") || !strings.Contains(string(b), "web1.example.com") {
			t.Errorf("%v: komando's own inventory is never hidden: %s", args, b)
		}
	}
}

func strs(v []any) []string {
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = fmt.Sprint(x)
	}
	return s
}
