package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
)

// A password typed where it does not belong never comes back in an error or
// the audit log: in the address of a server (user:password@host), in --user,
// in --address, in a WinRM address, or in a conn URL of any kind, whether the
// URL parses, does not parse, or holds a slash, a digit run, a colon or an @
// inside the password. The walk goes through every kind of conn the driver
// knows, for add and for the test and edit paths that read the same text.
const pwTok = "PWTOK91"

func TestErrorsAndAuditNeverRepeatAPassword(t *testing.T) {
	invHome(t)
	var runs [][]string
	for i, a := range []string{
		"deploy:" + pwTok + "@10.0.0.5", "deploy:" + pwTok + "@bad host", "deploy:" + pwTok + "/x@10.0.0.5", "deploy:12345/" + pwTok + "@10.0.0.5:22",
		"deploy:" + pwTok + "@10.0.0.5:notaport", "deploy:p@" + pwTok + "@10.0.0.5", "deploy:" + pwTok + "?x=1@10.0.0.5",
		"winrm://u:" + pwTok + "@10.0.0.9", "winrm://u:" + pwTok + "@bad host:xx", "winrm://u:" + pwTok + "@10.0.0.9:zz?auth=nope",
	} {
		n := "h" + string(rune('a'+i))
		runs = append(runs,
			[]string{"host", "ssh", "add", n, a},
			[]string{"host", "ssh", "add", n, a, "--user", "deploy"},
			[]string{"host", "ssh", "add", n, "--address", a},
			[]string{"host", "winrm", "add", n, a},
			[]string{"host", "ssh", "add", "ok" + n, "10.0.0.5"},
			[]string{"host", "ssh", "edit", "ok" + n, "--address", a},
			[]string{"host", "ssh", "edit", "ok" + n, "--user", "deploy:" + pwTok},
		)
	}
	runs = append(runs, []string{"host", "ssh", "add", "u1", "10.0.0.5", "--user", "deploy:" + pwTok})
	for _, k := range driver.Kinds() {
		fam := map[string]string{"db": "database", "cache": "cache", "queue": "queue", "storage": "storage", "cluster": "cluster", "registry": "registry"}[k.Family]
		if fam == "" {
			continue
		}
		prov := map[string]string{"k8s": "kubernetes", "registry": "oci"}[k.Name]
		if prov == "" {
			prov = k.Name
		}
		base := strings.Fields(k.Example)[0]
		scheme, rest, ok := strings.Cut(base, "://")
		if !ok {
			continue
		}
		rest = rest[strings.LastIndex(rest, "@")+1:]
		for j, u := range []string{
			scheme + "://u:" + pwTok + "@" + rest,
			scheme + "://u:" + pwTok + " x@" + rest,
			scheme + "://u:12345/" + pwTok + "@" + rest,
			scheme + "://u:" + pwTok + "@" + rest + "?password=" + pwTok,
			scheme + "://u:" + pwTok + "@h:notaport/db",
			scheme + "://u:" + pwTok + "@%zz/db",
			scheme + "://u:p@" + pwTok + "@" + rest,
		} {
			n := "c" + k.Name + string(rune('a'+j))
			runs = append(runs, []string{fam, prov, "add", n, u})
		}
	}
	checked := 0
	for _, args := range runs {
		_, e := invRun(t, args...)
		if e != nil {
			if text := e.Message + " " + e.Hint; strings.Contains(text, pwTok) || strings.Contains(text, "12345/") {
				t.Errorf("%v: the error repeats the password: %s", args, text)
			}
		}
		checked++
	}
	if log := auditText(t); strings.Contains(log, pwTok) {
		t.Errorf("the audit log holds the password")
	}
	if checked < 200 {
		t.Errorf("the walk ran only %d commands", checked)
	}
}

// The "did you mean" hint rebuilds the command line, and an ad-hoc target is
// named by what was typed: a password in either comes back in no part of the
// error and in no audit line, and an ad-hoc target with a password is refused
// before it is named or run.
func TestSuggestionAndAdHocTargetKeepAPasswordOut(t *testing.T) {
	invHome(t)
	for _, args := range [][]string{
		{"host", "ssh", "add", "w1", "deploy:" + pwTok + "@10.0.0.5", "--grup", "x"},
		{"database", "postgres", "add", "d1", "postgres://u:" + pwTok + "@db/a", "--credentail", "c"},
		{"host", "ssh", "exec", "deploy:" + pwTok + "@10.0.0.5", "--", "uptime"},
		{"host", "ssh", "exec", "deploy:" + pwTok + "@10.0.0.5:99999", "--", "x"},
		{"host", "ssh", "exec", "deploy@10.0.0.5", "--via", "deploy:" + pwTok + "@jump", "--", "x"},
		{"host", "ssh", "rm", "deploy:" + pwTok + "@h"},
	} {
		_, e := invRun(t, args...)
		if e == nil {
			t.Errorf("%v: no error", args)
			continue
		}
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), pwTok) {
			t.Errorf("%v: the error repeats the password: %s", args, b)
		}
	}
	if log := auditText(t); strings.Contains(log, pwTok) {
		t.Errorf("the audit log holds the password: %s", log)
	}
}

// pairWords gives the words of the command line that hold a login name with a
// password, whole, and the pieces of the password; a word after -- is the remote
// command's own and is not one.
func TestPairWords(t *testing.T) {
	got := pairWords([]string{"host", "ssh", "exec", "deploy:" + pwTok + " tokB92@h", "--via=u:" + pwTok + "@j", "--", "echo", "a:b@c"})
	for _, want := range []string{"deploy:" + pwTok + " tokB92@h", pwTok + " tokB92", pwTok, "tokB92", "u:" + pwTok + "@j"} {
		if !slices.Contains(got, want) {
			t.Errorf("pairWords misses %q: %q", want, got)
		}
	}
	if slices.Contains(got, "a:b@c") || slices.Contains(got, "host") {
		t.Errorf("pairWords took a word that is not a pair: %q", got)
	}
}

// A password too short to be hidden by itself (it would hide every copy of its
// letters) is left to the pair pattern; a word that holds it is still hidden whole.
func TestPairWordsKeepsAShortPasswordOffTheList(t *testing.T) {
	got := pairWords([]string{"host", "ssh", "show", "x:e@h"})
	if !slices.Contains(got, "x:e@h") || slices.Contains(got, "e") {
		t.Errorf("pairWords: %q", got)
	}
}

// A dry run that would be stopped shows the stop in data.would_be_blocked and
// in meta; neither holds a password typed in the command line (the plan
// itself shows the line that would run, as the audit does).
func TestDryRunStopKeepsATypedPasswordOut(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.9", "--protected")
	for _, args := range [][]string{
		{"host", "ssh", "exec", "web1", "--dry-run", "--", "reboot", "deploy:" + pwTok + "@10.0.0.5"},
		{"host", "ssh", "exec", "web1", "--dry-run", "--", "echo", "deploy:" + pwTok + "@10.0.0.5"},
	} {
		got, _ := walkRun(t, args, "json")
		var env struct {
			Data struct {
				Blocked json.RawMessage `json:"would_be_blocked"`
			} `json:"data"`
			Meta struct {
				Blocked json.RawMessage `json:"would_be_blocked"`
			} `json:"meta"`
		}
		if err := json.Unmarshal([]byte(got), &env); err != nil || len(env.Data.Blocked) == 0 || len(env.Meta.Blocked) == 0 {
			t.Fatalf("%v: no stop in the answer (%v): %.400s", args, err, got)
		}
		if strings.Contains(string(env.Data.Blocked)+string(env.Meta.Blocked), pwTok) {
			t.Errorf("%v: the stop shows the password: %s", args, env.Data.Blocked)
		}
	}
}

// An address typed in the wrong place (a URL of another provider in an add or
// an edit --url, a URL where the name goes, a name that is taken) is refused
// without its login name, its password or its query: the refusal names the URL
// by its scheme and hosts, or names the entry. The raw error, the printed
// answer and the audit log hold none of them. usrTok is a login name; pwTok
// stands where url.Parse reads a password as a port and a path, and in a query.
const usrTok = "usrQ7K"

func TestWrongPlaceAddressKeepsItsLoginOut(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "postgres", "add", "d0", "postgres://app@db/a", "--protected")
	mustRun(t, "site", "web", "add", "s0", "https://app.example.com/")
	mustRun(t, "host", "ssh", "add", "h0", "10.0.0.5")
	other := "postgres://" + usrTok + "@db2/a?token=" + pwTok
	misread := "mysql://" + usrTok + ":123/" + pwTok + "@db2/a"
	for _, c := range []struct {
		args []string
		code string
		says string // what the refusal names instead
	}{
		{[]string{"database", "mysql", "add", "d1", other}, "WRONG_KIND", "postgres://db2 is a postgres URL"},
		{[]string{"database", "postgres", "add", "d1", misread}, "WRONG_KIND", "mysql://db2 is a mysql URL"},
		{[]string{"database", "postgres", "edit", "d0", "--url", "mysql://" + usrTok + "@db2/a?token=" + pwTok}, "WRONG_KIND", "mysql://db2 is a mysql URL"},
		{[]string{"database", "postgres", "edit", "d0", "--url=" + misread}, "WRONG_KIND", "mysql://db2 is a mysql URL"},
		{[]string{"site", "web", "add", "s1", other}, "WRONG_KIND", "postgres://db2 is a postgres URL"},
		{[]string{"site", "web", "edit", "s0", "--url", other}, "WRONG_KIND", "postgres://db2 is a postgres URL"},
		{[]string{"cache", "redis", "add", "c1", other}, "WRONG_KIND", "postgres://db2 is a postgres URL"},
		{[]string{"site", "web", "add", "s2", "https://" + usrTok + ":" + pwTok + "@h.example/"}, "SITE_URL_INVALID", ""},
		{[]string{"site", "web", "edit", "s0", "--url", "https://" + usrTok + ":" + pwTok + "@h.example/"}, "SITE_URL_INVALID", ""},
		{[]string{"database", "postgres", "add", "postgres://" + usrTok + ":" + pwTok + "@db2/a", "d2"}, "USAGE", "an address cannot be a conn name"},
		{[]string{"database", "postgres", "add", other, "d2"}, "USAGE", "an address cannot be a conn name"},
		{[]string{"database", "postgres", "add", "d0", other}, "CONN_EXISTS", `"d0" already exists`},
		{[]string{"database", "postgres", "add", "h0", other}, "NAME_TAKEN", "h0"},
		{[]string{"queue", "nats", "add", "n1", "nats://h:4222?creds=" + pwTok}, "USAGE", "takes credential:NAME"},
		{[]string{"queue", "nats", "add", "n1", "nats://" + usrTok + "@h:4222?creds=credential:x"}, "USAGE", "drop the user"},
		{[]string{"storage", "smb", "add", "m1", "smb://" + usrTok + ";u@h/share?domain=" + pwTok}, "USAGE", "two domains"},
	} {
		_, e := invRun(t, c.args...)
		if e == nil || e.Code != c.code {
			t.Errorf("%v: %+v, want %s", c.args, e, c.code)
			continue
		}
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), pwTok) || strings.Contains(string(raw), usrTok) {
			t.Errorf("%v: the error repeats the typed login: %s", c.args, raw)
		}
		if !strings.Contains(e.Message, c.says) {
			t.Errorf("%v: the error does not say %q: %s", c.args, c.says, e.Message)
		}
		if _, printed := runMain(t, c.args...); strings.Contains(printed, pwTok) || strings.Contains(printed, usrTok) {
			t.Errorf("%v: the answer repeats the typed login: %s", c.args, printed)
		}
	}
	// a stop on a protected entry is recorded with the command line: the URL in
	// it keeps its scheme, hosts and path
	if code, _ := runMain(t, "database", "postgres", "edit", "d0", "--url", other); code != out.ExitPolicy {
		t.Fatalf("an edit of a protected conn's URL: exit %d, want a stop", code)
	}
	log := auditText(t)
	if strings.Contains(log, pwTok) || strings.Contains(log, usrTok) {
		t.Errorf("the audit log holds the typed login: %s", log)
	}
	if !strings.Contains(log, "postgres://db2") {
		t.Errorf("the stop's record does not say which URL: %s", log)
	}
}

// The stop on where a conn's login goes (an AI agent's add or edit of a conn
// that asks for a typed password, or of one that sends a stored password) and
// its record name the place by its hosts and by the settings that say where and
// how: not the URL's login name, and no value of another setting. The one stop
// that is about the login name, a change of the user in a login-ask conn's URL,
// names the user, now and before: it is the account the person types the
// password of. The hint that hands the line to a person repeats the line on
// purpose and is not recorded.
func TestLoginPlaceStopKeepsTheURLsLoginOut(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "postgres", "add", "pa", "postgres://app@db.internal:5432/app", "--login", "ask")
	mustRun(t, "database", "postgres", "add", "pg1", "postgres://app@db.internal:5432/app", "--credential", savedName(t, "pg1-pw", "stored-pw"))
	setCallerEnv(t, "CLAUDECODE", "1")
	moved := "postgres://" + usrTok + "@db3.internal:5432/app?sslmode=require&sig=" + pwTok
	for _, c := range []struct {
		args []string
		code string
	}{
		{[]string{"database", "postgres", "add", "pb", moved, "--login", "ask"}, "NEEDS_PERSON"},
		{[]string{"database", "postgres", "edit", "pa", "--url", moved}, "NEEDS_PERSON"},
		{[]string{"database", "postgres", "edit", "pa", "--url", "postgres://acct9@db.internal:5432/app"}, "NEEDS_PERSON"},
		{[]string{"database", "postgres", "edit", "pg1", "--url", moved}, "SECRET_DESTINATION"},
	} {
		_, e := invRun(t, c.args...)
		if e == nil || e.Code != c.code {
			t.Errorf("%v: %+v, want %s", c.args, e, c.code)
			continue
		}
		if strings.Contains(e.Message, pwTok) || strings.Contains(e.Message, usrTok) {
			t.Errorf("%v: the stop repeats the URL's login or a setting's value: %s", c.args, e.Message)
		}
		if userChange := strings.Contains(c.args[len(c.args)-1], "acct9@"); userChange != strings.Contains(e.Message, `user "acct9" instead of "app"`) {
			t.Errorf("%v: the stop about a change of the user must name the user now and before, and no other stop names a user: %s", c.args, e.Message)
		}
		if c.code == "SECRET_DESTINATION" && !strings.Contains(e.Message, "db3.internal:5432 (sig&sslmode=require)") {
			t.Errorf("%v: the stop does not name the place and its settings: %s", c.args, e.Message)
		}
		if code, _ := runMain(t, c.args...); code != out.ExitPolicy {
			t.Errorf("%v: exit %d, want a stop", c.args, code)
		}
	}
	log := auditText(t)
	if strings.Contains(log, pwTok) || strings.Contains(log, usrTok) {
		t.Errorf("the audit log holds the URL's login or a setting's value: %s", log)
	}
	if !strings.Contains(log, "db3.internal:5432") {
		t.Errorf("the stops' records do not name the place: %s", log)
	}
}

// The audit's record of what ran on a server or in a database is evidence: a
// typed URL that the command line also holds stays in remote and sql as it ran,
// and each still matches its hash; the fields of komando's own arguments and
// messages show it by its scheme and hosts.
func TestAuditKeepsWhatRanAsItRan(t *testing.T) {
	invHome(t)
	u := "postgres://" + usrTok + "@db/a?sig=" + pwTok
	tcl.out.ShowInErrors(u)
	t.Cleanup(func() { tcl.out.ShowInErrors() })
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	remote, sql := "echo "+u, "select '"+u+"'"
	if err := appendAudit(tcl, "", map[string]any{
		"command": "host.ssh.exec", "ts": "2026-12-13T00:00:00Z",
		"remote": remote, "remote_sha256": sum(remote), "sql": sql, "sql_sha256": sum(sql),
		"conns": []string{u}, "error": "no conn named " + u,
	}); err != nil {
		t.Fatal(err)
	}
	log := auditText(t)
	var rec map[string]any
	if err := json.Unmarshal([]byte(log[strings.LastIndex(log, "\n")+1:]), &rec); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"remote", "sql"} {
		if v, _ := rec[k].(string); sum(v) != rec[k+"_sha256"] || !strings.Contains(v, u) {
			t.Errorf("%s is not what ran: %v", k, rec[k])
		}
	}
	if b, _ := json.Marshal([]any{rec["conns"], rec["error"]}); strings.Contains(string(b), pwTok) || strings.Contains(string(b), usrTok) {
		t.Errorf("the record's own fields hold the typed URL: %s", b)
	}
}

// A flag that takes no value, given one, is named with what it takes: the
// value (a password typed after --ask-password=) is not repeated.
func TestFlagValueIsNotRepeated(t *testing.T) {
	invHome(t)
	_, e := invRun(t, "host", "ssh", "add", "w1", "10.0.0.5", "--ask-password="+pwTok)
	if e == nil || e.Code != "USAGE" {
		t.Fatalf("%+v", e)
	}
	if b, _ := json.Marshal(e); strings.Contains(string(b), pwTok) || !strings.HasPrefix(e.Message, "--ask-password: ") {
		t.Errorf("the error: %s", b)
	}
}
