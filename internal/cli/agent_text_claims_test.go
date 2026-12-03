package cli

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
)

// The texts an AI agent follows (the guide, the skill, AGENTS.md) say what
// the program does. Each claim below ties a sentence to a run: the text must
// hold the right wording, must not hold the old wrong one, and the program
// must still behave as the text says. A claim that stops being true fails
// here, not in an agent's session (agent e2e of v0.20.0, 2026-12-02).
//
// The runs use the same in-process home as the golden tests; an agent run
// is a call with KOMANDO_AGENT set (asAgent: no screen, so no window).

// agentText is a file the claims read, with its white space folded so a
// sentence wrapped over lines is found.
func agentText(t *testing.T, name string) string {
	t.Helper()
	var s string
	switch name {
	case "guide":
		s = guideText
	case "skill":
		s = skillText
	default:
		b, err := os.ReadFile("../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		s = string(b)
	}
	return strings.Join(strings.Fields(s), " ")
}

// claimWords names, per text, words that must be there (want) and words
// that must not (gone: the old wrong sentences).
type claimWords struct {
	text       string
	want, gone []string
}

// stdoutEnvelope is the last line of what a run printed, as the contract's
// envelope: some commands print a line before it.
type stdoutEnvelope struct {
	OK    bool `json:"ok"`
	Error struct {
		Code string `json:"code"`
		Hint string `json:"hint"`
	} `json:"error"`
	Meta struct {
		WouldBeBlocked struct {
			Code string `json:"code"`
		} `json:"would_be_blocked"`
		WouldNeed []string `json:"would_need"`
	} `json:"meta"`
}

func lastEnvelope(t *testing.T, stdout string) stdoutEnvelope {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	var e stdoutEnvelope
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &e); err != nil {
		t.Fatalf("no envelope in %q: %v", stdout, err)
	}
	return e
}

func checkClaimWords(t *testing.T, claims []claimWords) {
	t.Helper()
	for _, c := range claims {
		s := agentText(t, c.text)
		for _, w := range c.want {
			if !strings.Contains(s, strings.Join(strings.Fields(w), " ")) {
				t.Errorf("%s no longer says %q", c.text, w)
			}
		}
		for _, w := range c.gone {
			if strings.Contains(s, strings.Join(strings.Fields(w), " ")) {
				t.Errorf("%s still says %q, which the program does not do", c.text, w)
			}
		}
	}
}

// noScreenAgent runs the rest of a test as an agent on a computer with no
// screen: a window it would open is answered "no screen" at once.
func noScreenAgent(t *testing.T) {
	t.Helper()
	setCallerEnv(t, "CLAUDECODE", "1")
	saved := askOnScreen
	askOnScreen = func(*call, string) (bool, bool) { return false, false }
	t.Cleanup(func() { askOnScreen = saved; resetApproval() })
	resetApproval()
}

// Claims 1 and 2 of the report (the guide's intro and skill, "Reading the
// output"): a run in a session prints a line before its envelope, and its
// stderr is merged into stdout.
func TestAgentTextSessionOutput(t *testing.T) {
	checkClaimWords(t, []claimWords{
		{text: "guide", want: []string{`{"host":"web1","session":"ID"}`, "merged into stdout"},
			gone: []string{"every komando command prints exactly one JSON object", "One server: its stdout as it is. Its stderr goes to stderr"}},
		{text: "skill", want: []string{"first prints a line", "stderr is merged into its stdout"},
			gone: []string{"every command prints one JSON object"}},
	})
	startSessionServer(t, "out\nerr\n", true)
	first, res, err := runSession(t, "host", "ssh", "exec", "dev", "--read-only", "--", "uptime")
	if err != nil {
		t.Fatal(err)
	}
	r := res.Data.Results[0]
	if len(first) != 2 || first["host"] != "dev" || r.Session == nil || first["session"] != *r.Session {
		t.Errorf("the first line %v, the session %v: want {host, session} and the same ID in the result", first, r.Session)
	}
	if r.Stdout != "out\nerr\n" || r.Stderr != "" {
		t.Errorf("stdout %q, stderr %q: a session has one stream", r.Stdout, r.Stderr)
	}
}

// Claim 3: two or more words after -- are the command and its arguments,
// each quoted for the server's shell; one word, and -c, give a line for it.
func TestAgentTextWordsAfterDash(t *testing.T) {
	checkClaimWords(t, []claimWords{
		{text: "guide", want: []string{"each word is quoted for the server's shell", `-c "grep -c -F -x 'a b' FILE"`},
			gone: []string{"joins the words after `--` with single spaces"}},
		{text: "skill", want: []string{"two or more words are", `-c "COMMAND"`}, gone: []string{"joins the words with single spaces"}},
		{text: "AGENTS.md", want: []string{"each quoted for the server's shell", `-c "COMMAND"`}, gone: []string{"joins the words with single spaces"}},
		{text: "docs/features/commands.md", want: []string{"Two or more words are the command", "`-c`"},
			gone: []string{"joins the words with single spaces", "Everything after `--` is the command. It runs through"}},
	})
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.1")
	run := func(args ...string) string {
		d := mustRun(t, append([]string{"host", "ssh", "exec", "web1", "--dry-run"}, args...)...)
		w, _ := d["would_run"].([]any)
		if len(w) != 1 {
			t.Fatalf("%v: would_run %v", args, d)
		}
		cmd, _ := w[0].(map[string]any)["remote_command"].(string)
		return cmd
	}
	if got := run("--", "echo", "a   b", "c;d"); got != "echo 'a   b' 'c;d'" {
		t.Errorf("words after --: the line is %q; the text says each word is quoted for the server's shell", got)
	}
	if got := run("--", "echo a; echo b"); got != "echo a; echo b" {
		t.Errorf("one word after --: the line is %q; the text says it is a line for the server's shell", got)
	}
	if got := run("-c", "echo 'a   b' 'c;d'"); got != "echo 'a   b' 'c;d'" {
		t.Errorf("-c: the line is %q, want the string as given", got)
	}
}

// Claim 4: a dry run does not name every stop.
func TestAgentTextDryRunNamesMostStops(t *testing.T) {
	checkClaimWords(t, []claimWords{
		{text: "guide", want: []string{"It names most stops, not all", "`--allow-dangerous` shows no stop"}},
		{text: "skill", want: []string{"It names most stops, not all", "`--allow-dangerous` shows no stop"}},
		{text: "AGENTS.md", want: []string{"but not for every stop", "`--allow-dangerous` shows no stop"}},
	})
	noScreenAgent(t)
	setup := func(t *testing.T) { mustRun(t, "host", "ssh", "add", "web1", "agent@10.0.0.1") }
	run := func(args ...string) (stdoutEnvelope, int) {
		o, _, code := goldenRunWith(t, true, args, setup)
		return lastEnvelope(t, o), code
	}
	// --ask-password: the dry run says SECRET_DESTINATION and --yes; the real run
	// is NEEDS_PERSON, which no flag clears
	dry, code := run("host", "ssh", "add", "web2", "agent@10.0.0.2", "--ask-password", "--dry-run")
	if code != 0 || dry.Meta.WouldBeBlocked.Code != "SECRET_DESTINATION" || len(dry.Meta.WouldNeed) != 1 || dry.Meta.WouldNeed[0] != "--yes" {
		t.Errorf("--ask-password dry run: exit %d %+v", code, dry.Meta)
	}
	real, code := run("host", "ssh", "add", "web2", "agent@10.0.0.2", "--ask-password")
	if code != 6 || real.Error.Code != "NEEDS_PERSON" {
		t.Errorf("--ask-password real run: exit %d %+v", code, real.Error)
	}
	// --allow-dangerous: the dry run shows no stop; the real run is stopped
	dry, code = run("host", "ssh", "exec", "web1", "--allow-dangerous", "--dry-run", "--", "rm", "-rf", "/")
	if code != 0 || !dry.OK || dry.Meta.WouldBeBlocked.Code != "" {
		t.Errorf("--allow-dangerous dry run: exit %d %+v", code, dry.Meta)
	}
	real, code = run("host", "ssh", "exec", "web1", "--allow-dangerous", "--", "rm", "-rf", "/")
	if code != 6 || real.Error.Code != "POLICY_BLOCKED" {
		t.Errorf("--allow-dangerous real run: exit %d %+v", code, real.Error)
	}
}

// Claims 5 and 8: a first host key is pinned by itself under accept-new and
// asks a person under strict; a key login on a new server is not stopped,
// a password reference is.
func TestAgentTextHostKeysAndKeyLogins(t *testing.T) {
	checkClaimWords(t, []claimWords{
		{text: "guide", want: []string{"With the default `accept-new` nobody is asked", "uses the human's ssh-agent keys"}},
		{text: "skill", want: []string{"uses the human's ssh-agent keys"}},
	})
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "root@192.0.2.10:22")
	setCallerEnv(t, "CLAUDECODE", "1")
	d, e := invRun(t, "host", "ssh", "trust", "web1", "--dry-run")
	setGate(tcl, false, gateDryRun)
	if e != nil || blockedCode(d) != "" {
		t.Errorf("accept-new: trust names a stop (%v %+v), the guide says nobody is asked", blockedCode(d), e)
	}
	mustRun(t, "config", "set", "host_key_policy", "strict")
	d, e = invRun(t, "host", "ssh", "trust", "web1", "--dry-run")
	setGate(tcl, false, gateDryRun)
	if e != nil || blockedCode(d) != "SAFETY_SETTING" {
		t.Errorf("strict: trust names %q (%+v), the guide says it asks", blockedCode(d), e)
	}

	asAgent(t, false, false)
	setup := func(t *testing.T) {
		t.Setenv("KOMANDO_TEXT_CLAIM_PW", "a-stored-password-123")
		mustRun(t, "credential", "password", "add", "u-pass", "--from-env", "KOMANDO_TEXT_CLAIM_PW")
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"host", "ssh", "add", "ghost", "root@203.0.113.7"}, 0, ""},
		{[]string{"host", "ssh", "add", "w5", "agent@203.0.113.5", "--credential", "u-pass"}, 6, "SECRET_DESTINATION"},
	} {
		o, _, code := goldenRunWith(t, true, c.args, setup)
		if env := lastEnvelope(t, o); code != c.code || env.Error.Code != c.want {
			t.Errorf("%v: exit %d %+v, want exit %d %q", c.args, code, env.Error, c.code, c.want)
		}
	}
}

// Claim 7: a password a person knows is typed by the person (an agent gets
// NEEDS_PERSON); a token a program made goes in from stdin.
func TestAgentTextPasswordsAreTyped(t *testing.T) {
	checkClaimWords(t, []claimWords{
		{text: "guide", want: []string{"`--ask-password` and a bare `credential password add` stop with `NEEDS_PERSON`", "pipe only what your program made"},
			gone: []string{"`komando credential password add NAME` reads it from `--from-env VAR` or stdin"}},
	})
	invHome(t)
	asAgent(t, false, false)
	if _, e := invRun(t, "credential", "password", "add", "p1"); e == nil || e.Code != "NEEDS_PERSON" || e.Exit != 6 {
		t.Errorf("a bare credential password add: %+v", e)
	}
	o, _, code := goldenRunIn(t, true, []string{"credential", "token", "add", "t1"}, nil, "token-made-by-a-program\n")
	if env := lastEnvelope(t, o); code != 0 || !env.OK {
		t.Errorf("credential token add from stdin: exit %d %+v", code, env.Error)
	}
}

// Claim 9 (row C1070): hiding a value in output is a best effort, said in
// the words of safety.md, in every text that speaks of it.
func TestAgentTextHidingIsABestEffort(t *testing.T) {
	never := []string{"An AI agent never sees them", "An agent never sees a value", "never sees the values", "The agent never sees your passwords"}
	checkClaimWords(t, []claimWords{
		{text: "guide", want: []string{"That is a best effort, not a wall", "`mask_columns`"}},
		{text: "skill", want: []string{"That is a best effort, not a wall", "`mask_columns`"}},
		{text: "AGENTS.md", want: []string{"it is a best effort, not a wall"}},
		{text: "README.md", want: []string{"best effort"}, gone: never},
		{text: "SECURITY.md", want: []string{"best-effort"}, gone: never},
		{text: "docs/features/secrets.md", want: []string{"best effort, not a wall", "`mask_columns`"}, gone: never},
		{text: "docs/features/safety.md", want: []string{"| **Secrets hidden in output** | A best effort"}},
	})
}

// Claim 10: pkg-security reads the index as it is, and pkg-security-refresh
// is the change; the answer has index_age.
func TestAgentTextPackageSecurity(t *testing.T) {
	checkClaimWords(t, []claimWords{
		{text: "guide", want: []string{"it reads the package index as it is", "`index_age`", "pkg-security-refresh TARGET"}},
		{text: "skill", want: []string{"in the package index as it is", "`index_age`", "`pkg-security-refresh`"}},
	})
	tiers := map[string]capability.Tier{}
	for _, b := range pkgSecSnippets() {
		tiers[b.Name] = b.Tier
	}
	if tiers["pkg-security"] != capability.Read || tiers["pkg-security-refresh"] != capability.Change {
		t.Errorf("tiers %v: pkg-security reads, pkg-security-refresh changes", tiers)
	}
	b, _ := json.Marshal(pkgSecResult{IndexAge: "never"})
	if !strings.Contains(string(b), `"index_age":"never"`) {
		t.Errorf("the answer is %s, the texts name index_age", b)
	}
}

// Claims 6 and 11, and the hint of komando alone: the code lists once; a
// pointer says how big what it points to is; komando alone points to the
// guide, not to the 600 KB schema.
func TestAgentTextPointers(t *testing.T) {
	checkClaimWords(t, []claimWords{
		{text: "guide", want: []string{"komando schema --compact host", "about 130 KB", "about 600 KB"},
			gone: []string{"`PROTECTED_TARGET` / `PROTECTED_TARGET`", "komando schema --compact # every command"}},
	})
	size := func(args ...string) int {
		o, _, code := goldenRun(t, true, args)
		if code != 0 {
			t.Fatalf("%v: exit %d", args, code)
		}
		return len(o)
	}
	group, all := size("schema", "--compact", "host"), size("schema", "--compact")
	if group > 20<<10 || all < 80<<10 || all > 300<<10 {
		t.Errorf("schema --compact host is %d bytes and schema --compact %d; the guide says one group is a few KB and all is about 130 KB", group, all)
	}
	o, _, code := goldenRun(t, true, nil)
	e := lastEnvelope(t, o)
	if code != 2 || e.Error.Code != "USAGE" || !strings.Contains(e.Error.Hint, "`komando guide`") || strings.Contains(e.Error.Hint, "`komando schema`") {
		t.Errorf("komando alone: exit %d %+v, want USAGE (exit 2) with a hint to the guide and not to the schema", code, e.Error)
	}
	for _, args := range [][]string{{"schema", "nosuchcommand"}} {
		o, _, code := goldenRun(t, true, args)
		e := lastEnvelope(t, o)
		if code != 3 || e.Error.Code != "COMMAND_NOT_FOUND" || strings.Contains(e.Error.Hint, "`komando schema --compact` ") || !strings.Contains(e.Error.Hint, "`komando schema --compact cluster`") {
			t.Errorf("%v: exit %d %+v", args, code, e.Error)
		}
	}
}
