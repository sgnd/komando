package cli

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/policy"
	"github.com/sgnd/komando/internal/store"
)

func TestInvPolicy(t *testing.T) {
	invHome(t)
	wantCode(t, "BUILTIN_RULE", "policy", "remove", "rm-root")
	wantCode(t, "RULE_NOT_FOUND", "policy", "remove", "nonexistent")
	wantCode(t, "USAGE", "policy", "create", " ")
	mustRun(t, "policy", "create", `kubectl\s+apply`)
	mustRun(t, "policy", "remove", policy.CustomID(`kubectl\s+apply`), "--yes")
	if a := mustRun(t, "audit", "list", "--command", "policy.remove"); a["count"].(float64) != 1 {
		t.Errorf("policy remove is audited as policy.remove: %v", a)
	}
	if e := wantCode(t, "POLICY_BLOCKED", "policy", "check", "rm -rf //"); e.Exit != out.ExitPolicy {
		t.Errorf("exit %d", e.Exit)
	}
	mustRun(t, "policy", "check", "grep mkfs notes.txt")
	if a := mustRun(t, "audit", "list", "--command", "policy."); a["count"].(float64) != 2 {
		t.Errorf("policy changes audited: %v", a)
	}
}

// Custom rule ids stay with their rule: removing one does not move another
// to its id, so a second rm from an old list cannot hit the wrong rule.
func TestPolicyCustomIDsStay(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "policy", "create", `shutdown\s+-h`)
	mustRun(t, "policy", "create", `kubectl\s+delete`)
	ids := map[string]string{}
	for _, r := range mustRun(t, "policy", "list")["custom_rules"].([]any) {
		m := r.(map[string]any)
		ids[m["pattern"].(string)] = m["id"].(string)
	}
	kube := ids[`kubectl\s+delete`]
	mustRun(t, "policy", "remove", ids[`shutdown\s+-h`], "--yes")
	wantCode(t, "RULE_NOT_FOUND", "policy", "remove", ids[`shutdown\s+-h`], "--yes")
	wantCode(t, "RULE_NOT_FOUND", "policy", "remove", "custom-0", "--yes")
	if r := mustRun(t, "policy", "list")["custom_rules"].([]any); len(r) != 1 || r[0].(map[string]any)["id"] != kube {
		t.Errorf("after rm: %v", r)
	}
}

// policy create refuses a pattern that matches empty text: it would block
// every command.
func TestPolicyDenyMatchesEverything(t *testing.T) {
	invHome(t)
	for _, p := range []string{".*", "^", "x*", "(?i)"} {
		wantCode(t, "USAGE", "policy", "create", p)
	}
	mustRun(t, "policy", "create", ".+")
}

// policy check --conn-kind: a kind it does not rate says which it does, MongoDB
// commands are rated, and a destructive verdict exits 6 like a blocked
// shell command.
func TestPolicyCheckFor(t *testing.T) {
	invHome(t)
	for _, k := range []string{"bogus", "sql"} {
		if e := wantCode(t, "USAGE", "policy", "check", "--conn-kind", k, "x"); !strings.Contains(e.Message, "not a kind komando rates") || !strings.Contains(e.Hint, "postgres") {
			t.Errorf("%s: %+v", k, e)
		}
	}
	if d := mustRun(t, "policy", "check", "--conn-kind", "postgres", "select 1"); d["risk"] != "read" {
		t.Errorf("read: %v", d)
	}
	if e := wantCode(t, "POLICY_BLOCKED", "policy", "check", "--conn-kind", "postgres", "drop table users"); e.Exit != out.ExitPolicy {
		t.Errorf("drop: exit %d", e.Exit)
	}
	if e := wantCode(t, "POLICY_BLOCKED", "policy", "check", "--conn-kind", "mongodb", `{"dropDatabase": 1}`); !strings.Contains(e.Message, "mongo-drop") {
		t.Errorf("mongodb: %+v", e)
	}
	if d := mustRun(t, "policy", "check", "--conn-kind", "MongoDB", `{"find": "users"}`); d["risk"] != "read" {
		t.Errorf("mongodb find: %v", d)
	}
	wantCode(t, "POLICY_BLOCKED", "policy", "check", "--conn-kind", "redis", "FLUSHALL")
	// split as cache run splits it, so both rate a quoted command the same
	wantCode(t, "POLICY_BLOCKED", "policy", "check", "--conn-kind", "redis", `"FLUSHALL"`)
	wantCode(t, "POLICY_BLOCKED", "policy", "check", "--conn-kind", "redis", `FLUSHALL ASYNC`)
}

func TestAgentSafetySettingThroughCommand(t *testing.T) {
	setHome(t, t.TempDir())
	run := func(args ...string) error {
		root := newRoot(tcl)
		t.Cleanup(endCommand) // the next test starts with none of this command's flags
		root.SetArgs(append([]string{"-o", "json"}, args...))
		root.SetOut(&strings.Builder{})
		saved := tcl.out.W
		tcl.out.W = &strings.Builder{}
		defer func() { tcl.out.W = saved }()
		return root.Execute()
	}
	if err := run("policy", "create", "kubectl apply"); err != nil {
		t.Fatal(err)
	}
	asAgent(t, false, true)
	err := run("policy", "remove", "kubectl apply", "--yes")
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != "SAFETY_SETTING" {
		t.Fatalf("denied in the window: %v", err)
	}
	n := asAgent(t, true, true)
	if err := run("policy", "remove", "kubectl apply", "--yes"); err != nil || *n != 1 {
		t.Fatalf("allowed in the window: %v (windows %d)", err, *n)
	}
}

// damageStore makes the sealed store refuse to open: a row in its settings
// that komando did not write.
func damageStore(t *testing.T) {
	t.Helper()
	store.Close()
	db, err := sql.Open("sqlite", "file:"+store.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO meta(k,v) VALUES('key_moving','x')`); err != nil {
		t.Fatal(err)
	}
}

// customRules is how many deny rules of the person policy list shows.
func customRules(t *testing.T) int {
	t.Helper()
	rs, _ := mustRun(t, "policy", "list")["custom_rules"].([]any)
	return len(rs)
}

// TestPolicyCommands pins the guards of policy create and policy check: what
// a deny rule must be, what is stored once, and how a command is rated.
func TestPolicyCommands(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "host", "ssh", "add", "web1", "deploy@10.0.0.1")

	t.Run("create refuses a pattern that is empty, or not a regular expression", func(t *testing.T) {
		for _, c := range []struct{ pattern, message string }{
			{"", "empty pattern: it would match every command"},
			{" ", "empty pattern: it would match every command"},
			{"\t\n", "empty pattern: it would match every command"},
			{"(", "komando cannot read the pattern"},
			{"[a-", "komando cannot read the pattern"},
			{`a\`, "komando cannot read the pattern"},
			{".*", "matches empty text"},
		} {
			if e := wantCode(t, "USAGE", "policy", "create", c.pattern); !strings.Contains(e.Message, c.message) || e.Exit != out.ExitUsage {
				t.Errorf("create %q: %+v, want a usage error saying %q", c.pattern, e, c.message)
			}
		}
		if n := customRules(t); n != 0 {
			t.Errorf("%d rules stored after the refusals", n)
		}
	})

	t.Run("create stores a rule once, and audits it once", func(t *testing.T) {
		first := mustRun(t, "policy", "create", `kubectl\s+get`)
		if first["added"] != true || first["id"] != policy.CustomID(`kubectl\s+get`) || len(first["custom"].([]any)) != 1 {
			t.Errorf("first create: %v", first)
		}
		again := mustRun(t, "policy", "create", `kubectl\s+get`)
		if again["added"] != false || len(again["custom"].([]any)) != 1 {
			t.Errorf("second create: %v", again)
		}
		if n := customRules(t); n != 1 {
			t.Errorf("%d rules stored for one pattern", n)
		}
		if a := mustRun(t, "audit", "list", "--command", "policy.create"); a["count"].(float64) != 1 {
			t.Errorf("a rule that was there already is audited again: %v", a)
		}
		if other := mustRun(t, "policy", "create", `kubectl\s+top`); other["added"] != true || len(other["custom"].([]any)) != 2 {
			t.Errorf("another pattern: %v", other)
		}
		if a := mustRun(t, "audit", "list", "--command", "policy.create"); a["count"].(float64) != 2 {
			t.Errorf("two rules, %v audit records", a["count"])
		}
	})

	t.Run("check says allowed, or which rules block", func(t *testing.T) {
		d := mustRun(t, "policy", "check", "grep mkfs notes.txt")
		if d["blocked"] != false {
			t.Errorf("an allowed command: %v", d)
		}
		d, e := invRun(t, "policy", "check", "rm -rf //")
		if e == nil || e.Code != "POLICY_BLOCKED" || e.Exit != out.ExitPolicy || !strings.Contains(e.Message, "rm-root") || d["blocked"] != true {
			t.Errorf("a blocked command: %v %+v", d, e)
		}
		d, e = invRun(t, "policy", "check", "kubectl   get pods")
		if e == nil || e.Code != "POLICY_BLOCKED" || !strings.Contains(e.Message, "blocked by [custom-") || fmt.Sprint(d["off"]) != "map[]" {
			t.Errorf("a command a deny rule of the person blocks: %v %+v", d, e)
		}
	})

	// where a rule is off is named for that rule only: a command two rules
	// block says it for the one that is off
	t.Run("check names where a matching rule is off", func(t *testing.T) {
		mustRun(t, "policy", "edit", "docker-prune", "--off", "--add-server", "web1", "--yes")
		line := "docker system prune -f && rm -rf /"
		d, e := invRun(t, "policy", "check", line)
		if e == nil || e.Code != "POLICY_BLOCKED" {
			t.Fatalf("%v %+v", d, e)
		}
		off, _ := d["off"].(map[string]any)
		if len(off) != 1 || off["docker-prune"] != "web1" {
			t.Errorf("off = %v, want only docker-prune: web1", d["off"])
		}
		if m := d["matches"].([]any); len(m) < 2 {
			t.Errorf("the line should hit two rules: %v", m)
		}
	})

	// a destructive verdict always names the rules that make it so: policy
	// check never has to fall back to the word "destructive"
	t.Run("check --conn-kind names the rules of a destructive verdict", func(t *testing.T) {
		for _, c := range []struct{ kind, statement, rule string }{
			{"redis", "FLUSHALL", "redis-flush"},
			{"memcached", "flush_all", "memcached-flush"},
			{"mongodb", `{"dropDatabase": 1}`, "mongo-drop"},
			{"mongodb", `{"delete": "c", "deletes": [{"q": {}, "limit": 0}]}`, "mongo-delete-all"},
			{"postgres", "delete from users", "sql-delete-no-where"},
			{"mysql", "truncate table y", "sql-truncate"},
			{"sqlite", "drop table x", "sql-drop"},
		} {
			d, e := invRun(t, "policy", "check", "--conn-kind", c.kind, c.statement)
			if e == nil || e.Code != "POLICY_BLOCKED" || e.Message != "blocked by ["+c.rule+"]" || fmt.Sprint(d["rules"]) != "["+c.rule+"]" {
				t.Errorf("%s %q: %v %+v, want blocked by [%s]", c.kind, c.statement, d, e, c.rule)
			}
		}
	})

	t.Run("check --conn-kind with a statement that does not parse", func(t *testing.T) {
		for _, c := range []struct {
			kind, statement string
		}{
			{"redis", `GET "abc`},
			{"memcached", `get "abc`},
			{"mongodb", `{`},
			{"postgres", " "},
			{"mysql", ""},
		} {
			d, e := invRun(t, "policy", "check", "--conn-kind", c.kind, c.statement)
			if e == nil || e.Code == "POLICY_BLOCKED" || d["risk"] != nil {
				t.Errorf("%s %q: %v %+v, want an error and no verdict", c.kind, c.statement, d, e)
			}
		}
	})
}

// A damaged store stops every policy command with the error, and none of
// them goes on as if it had read the rules.
func TestPolicyDamagedStore(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "policy", "create", `kubectl\s+get`)
	damageStore(t)
	for _, args := range [][]string{
		{"policy", "list"},
		{"policy", "check", "uptime"},
		{"policy", "check", "--conn-kind", "postgres", "select 1"},
		{"policy", "show", "rm-root"},
		{"policy", "create", `kubectl\s+top`},
		{"policy", "remove", `kubectl\s+get`, "--yes"},
		{"policy", "edit", "docker-prune", "--off", "--yes"},
		{"policy", "edit", "docker-prune", "--off=false"},
	} {
		d, e := invRun(t, args...)
		if e == nil || e.Code != "STATE_CORRUPT" || d["added"] != nil || d["removed"] != nil {
			t.Errorf("%v: %v %+v, want STATE_CORRUPT and no result", args, d, e)
		}
	}
}

// TestPolicyRemove pins policy remove: a rule as written or by its id, what
// it refuses, and what it audits.
func TestPolicyRemove(t *testing.T) {
	invHome(t)
	noAgent(t)
	if e := wantCode(t, "BUILTIN_RULE", "policy", "remove", "rm-root", "--yes"); e.Exit != out.ExitUsage {
		t.Errorf("a built-in rule: exit %d", e.Exit)
	}
	if e := wantCode(t, "RULE_NOT_FOUND", "policy", "remove", "nope", "--yes"); e.Exit != out.ExitNotFound || !strings.Contains(e.Hint, "there are no custom rules") {
		t.Errorf("no rules: %+v", e)
	}
	mustRun(t, "policy", "create", `a\s+b`)
	mustRun(t, "policy", "create", `c\s+d`)
	if e := wantCode(t, "RULE_NOT_FOUND", "policy", "remove", "nope", "--yes"); !strings.Contains(e.Hint, "komando policy list") || strings.Contains(e.Hint, "there are no custom rules") {
		t.Errorf("rules, none of that name: hint %q", e.Hint)
	}
	// removing a rule weakens a check: without a yes nothing is removed
	if _, e := invRun(t, "policy", "remove", `a\s+b`); e == nil || e.Code != "SAFETY_SETTING" || e.Exit != out.ExitPolicy {
		t.Errorf("no --yes: %+v", e)
	}
	if n := customRules(t); n != 2 {
		t.Fatalf("%d rules after a refused remove", n)
	}
	// a dry run changes nothing
	if d := mustRun(t, "policy", "remove", `a\s+b`, "--yes", "--dry-run"); d["removed"] != `a\s+b` {
		t.Errorf("dry run: %v", d)
	}
	if n := customRules(t); n != 2 {
		t.Fatalf("%d rules after a dry run", n)
	}
	audited := func() float64 {
		return mustRun(t, "audit", "list", "--command", "policy.remove", "-n", "0")["count"].(float64)
	}
	before := audited()
	// by its id
	d := mustRun(t, "policy", "remove", policy.CustomID(`a\s+b`), "--yes")
	if d["removed"] != `a\s+b` || fmt.Sprint(d["custom"]) != `[c\s+d]` {
		t.Errorf("remove by id: %v", d)
	}
	// as written; the last rule leaves a list, not nothing
	d = mustRun(t, "policy", "remove", `c\s+d`, "--yes")
	if d["removed"] != `c\s+d` || fmt.Sprint(d["custom"]) != "[]" {
		t.Errorf("remove as written: %v", d)
	}
	if got := audited(); got != before+2 {
		t.Errorf("two removes: %v audit records after %v", got, before)
	}
	if n := customRules(t); n != 0 {
		t.Errorf("%d rules left", n)
	}
}

// A store that cannot be written (its lock file is a folder) stops the policy
// commands that change it with the error: none says it added or removed a rule.
func TestPolicyStoreWriteFails(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "policy", "create", `kubectl\s+get`)
	store.Close()
	lock := store.Path(".runtime.lock")
	if err := os.RemoveAll(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"policy", "create", `kubectl\s+top`},
		{"policy", "remove", `kubectl\s+get`, "--yes"},
		{"policy", "edit", "docker-prune", "--off", "--yes"},
		{"policy", "edit", "docker-prune", "--off=false"},
	} {
		d, e := invRun(t, args...)
		if e == nil || d["added"] != nil || d["removed"] != nil || d["rule"] != nil {
			t.Errorf("%v: %v %+v, want an error and no result", args, d, e)
		}
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if n := customRules(t); n != 1 {
		t.Errorf("%d rules after the failed changes, want the one made before", n)
	}
}
