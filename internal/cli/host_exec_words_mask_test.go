package cli

import (
	"math/rand"
	"net/url"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// storedCopies are the copies of a command's words after -- that komando
// stores or sends, each as the code composes it: exec's audit remote and
// its syslog copy (Printer.Stored of storedRemoteLine, sh and PowerShell),
// an AI agent's result and dry run plan with --sudo, the timeout hint,
// cluster exec's and credential run's stored line, the protected question
// as the audit stores it in confirmed, and exec's note on the words
// (stderr, meta.warnings, the window). The protected question, which
// reads komando's whole command tree, only when question is true.
func storedCopies(words []string, question bool) map[string]string {
	stored := &out.Printer{}
	agent := &out.Printer{Mask: true}
	c := map[string]string{
		"argv (cluster exec, credential run)": argvLine(out.MaskWords(words)),
		"note, sh":                            wordsNote(words, false),
		"note, PowerShell":                    wordsNote(words, true),
	}
	if question {
		args := append([]string{"host", "ssh", "exec", "db1", "--"}, words...)
		_, q := protectedQuestions(args, []string{"db1"}, "it", wordsNote(words, false))
		c["protected question, confirmed"] = stored.Stored(q)
	}
	for _, windows := range []bool{false, true} {
		line := storedRemoteLine(words, windows)
		c[map[bool]string{false: "exec audit remote and syslog, sh", true: "exec audit remote and syslog, PowerShell"}[windows]] = stored.Stored(line)
		c[map[bool]string{false: "agent result, sh", true: "agent result, PowerShell"}[windows]] = agent.Redact(line)
	}
	line := storedRemoteLine(words, false)
	plan, _, err := sshx.BuildCommand(&sshx.Client{Host: &store.Host{Name: "db1"}}, sshx.RunRequest{Command: line, Sudo: true})
	if err != nil {
		plan = err.Error()
	}
	c["agent dry run with --sudo"] = agent.Redact(plan)
	c["agent timeout hint"] = agent.Redact(execLine("exec", &store.Host{Name: "db1"}, line, nil, execOpts{sudo: true}))
	return c
}

// leaks is the first run of four characters of pw that copy holds and
// skeleton (the same copy for another password) does not, or "".
func leaks(pw, copy, skeleton string) string {
	for i := 0; i+4 <= len(pw); i++ {
		if r := pw[i : i+4]; strings.Contains(copy, r) && !strings.Contains(skeleton, r) {
			return r
		}
	}
	return ""
}

// The reader's case: a password given as one word holds & ; | < > or a
// backquote. After -- that is part of the value, so no stored or sent copy
// holds what follows it.
func TestStoredCopiesHideAWholeSecretWord(t *testing.T) {
	for _, c := range []struct {
		words []string
		tail  string
	}{
		{[]string{"mysql", "--password=Xy7&Qw9", "-e", "select 1"}, "Qw9"},
		{[]string{"mysql", "--password=Xy7;Qw9", "-e", "select 1"}, "Qw9"},
		{[]string{"env", "TOKEN=ab|cd99", "deploy"}, "cd99"},
		{[]string{"mysql", "--password=Xy7<Qw9>`id`", "-e", "x;y"}, "Qw9"},
		{[]string{"psql", "postgres://app:Xy7&Qw9@db/app", "-c", "x|y"}, "Qw9"},
	} {
		for name, copy := range storedCopies(c.words, true) {
			if strings.Contains(copy, c.tail) {
				t.Errorf("%q: %s holds %q: %q", c.words, name, c.tail, copy)
			}
		}
	}
}

// refPrefixes are values komando keeps as written because they name where
// a secret is (credential:db, env:PW), not the secret.
var refPrefixes = []string{"credential:", "[credential:", "env:", "file:", "op://", "vault:", "aws-sm:", "gcp-sm:", "azure-kv:", "[hidden"}

// For passwords over every printable character, given as --name=value, as
// NAME=value, as the word after --password and inside a URL, no stored or
// sent copy holds a run of four characters of the password.
func TestStoredCopiesNeverHoldAPassword(t *testing.T) {
	r := rand.New(rand.NewSource(20261203))
	forms := []func(pw string) []string{
		func(pw string) []string { return []string{"mysql", "--password=" + pw, "-e", "select 1;"} },
		func(pw string) []string { return []string{"env", "PGPASSWORD=" + pw, "psql", "-l", "x*"} },
		func(pw string) []string { return []string{"mysql", "--password", pw, "-e", "a|b"} },
		func(pw string) []string {
			u := url.URL{Scheme: "postgres", User: url.UserPassword("app", pw), Host: "db", Path: "/app"}
			return []string{"psql", u.String(), "-c", "x;y"}
		},
	}
	skeletons := make([]map[string]string, len(forms)) // the copies for another password
	for f, form := range forms {
		skeletons[f] = storedCopies(form("\x01\x02"), true)
	}
	tried := 0
	for n := 0; n < 3000; n++ {
		b := make([]byte, 8+r.Intn(17))
		for i := range b {
			b[i] = byte(0x20 + r.Intn(0x7f-0x20))
		}
		pw := string(b)
		if strings.HasPrefix(pw, "-") || keepsAsWritten(pw) {
			continue
		}
		tried++
		for f, form := range forms {
			words := form(pw)
			skeleton := skeletons[f]
			for name, copy := range storedCopies(words, n%10 == 0) {
				enc := url.UserPassword("", pw).String()
				if run := leaks(pw, copy, skeleton[name]); run != "" {
					t.Fatalf("form %d, password %q: %s holds %q: %q", f, pw, name, run, copy)
				}
				if f == 3 {
					if run := leaks(enc, copy, skeleton[name]); run != "" {
						t.Fatalf("URL, password %q: %s holds %q of %q: %q", pw, name, run, enc, copy)
					}
				}
			}
		}
	}
	if tried < 2000 {
		t.Fatalf("only %d passwords tried", tried)
	}
}

// keepsAsWritten: a value komando keeps because it names where a secret
// is, or says none is there (true, none).
func keepsAsWritten(v string) bool {
	lv := strings.ToLower(v)
	for _, p := range refPrefixes {
		if strings.HasPrefix(lv, p) {
			return true
		}
	}
	return false
}

// The note names a word by its number, the option or variable name before
// its =, and the shell characters it holds: never a value.
func TestWordsNoteNamesNoValue(t *testing.T) {
	got := wordsNote([]string{"mysql", "--password=Xy7&Qw9", "-e", "select *"}, false)
	for _, want := range []string{"words 2 (--password=…, holds &) and 4 (holds *) after --"} {
		if !strings.Contains(got, want) {
			t.Errorf("note %q, want %q", got, want)
		}
	}
	for _, deny := range []string{"Xy7", "Qw9", "select"} {
		if strings.Contains(got, deny) {
			t.Errorf("note %q holds %q", got, deny)
		}
	}
	if got := wordsNote([]string{"rm", "-f", "/tmp/*.log"}, false); !strings.HasPrefix(got, "word 3 (holds *) after -- goes to the program as written") {
		t.Errorf("one word: %q", got)
	}
	// a name with odd characters before = is not named
	if got := wordsNote([]string{"echo", "a b=c*"}, false); strings.Contains(got, "a b") {
		t.Errorf("odd name: %q", got)
	}
}

// The note names a long option before its = only: not a short option glued
// to its value, not a variable, and not the value of --password.
func TestWordsNoteNamesOnlyALongOption(t *testing.T) {
	for _, c := range []struct {
		words []string
		deny  string
	}{
		{[]string{"mysql", "-pAbc1=x$y", "-e", "x"}, "Abc1"},
		{[]string{"mysql", "--password", "Abc1=x$y", "-e", "x"}, "Abc1"},
		{[]string{"mysql", "--password", "--Abc1=x$y", "-e", "x"}, "Abc1"},
		{[]string{"htpasswd", "-b", "f", "user", "Abc1=x$y"}, "Abc1"},
		{[]string{"env", "SECRETWORD=x$y", "prog"}, "SECRETWORD"},
	} {
		if got := wordsNote(c.words, false); got == "" || strings.Contains(got, c.deny) {
			t.Errorf("%q: %q", c.words, got)
		}
	}
	if got := wordsNote([]string{"grep", "--regexp=a|b", "f"}, false); !strings.Contains(got, "word 2 (--regexp=…, holds |)") {
		t.Errorf("long option: %q", got)
	}
}

// End to end with the reader's input: after exec, neither meta.warnings
// nor the audit log holds any part of a password given as one word.
func TestExecStoresNoPartOfAPasswordWord(t *testing.T) {
	srv := startWordsServer(t)
	srv.answer = func(string) (string, int) { return "", 0 }
	srv.take()
	_, warns, _ := execEnvelope(t, "--", "mysql", "--password=Xy7&Qw9", "-e", "select 1")
	if execs := srv.take(); len(execs) == 0 || !strings.Contains(execs[0].cmd, "'--password=Xy7&Qw9'") {
		t.Fatalf("the server did not get the password word whole: %v", execs)
	}
	if note := strings.Join(warns, "\n"); note == "" || strings.Contains(note, "Xy7") || strings.Contains(note, "Qw9") {
		t.Errorf("meta.warnings: %q", warns)
	}
	if log := auditText(t); !strings.Contains(log, "--password=[hidden]") || strings.Contains(log, "Xy7") || strings.Contains(log, "Qw9") {
		t.Errorf("audit log: %s", log)
	}
}

// komando's own flags after -- on a Windows target: the hint names the
// forms and shows no -c line, which PowerShell would read wrongly.
func TestWindowsFlagsHintShowsNoLine(t *testing.T) {
	e := toErr(komandoFlagsAfterDash("exec win", []string{"Get-Item", "@admins", "--dry-run"}, []string{"Get-Item", "@admins", "--dry-run"}, true))
	if e == nil || strings.Contains(e.Hint, "-c '") || !strings.Contains(e.Hint, "one quoted word after -- or with -c") {
		t.Errorf("windows hint: %+v", e)
	}
	if e := toErr(komandoFlagsAfterDash("exec web1", []string{"apt-get", "upgrade", "--dry-run"}, []string{"apt-get", "upgrade", "--dry-run"}, false)); e == nil || !strings.Contains(e.Hint, "-c 'apt-get upgrade --dry-run'") {
		t.Errorf("sh hint: %+v", e)
	}
}
