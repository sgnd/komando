package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// execEnvelope runs exec on both servers and gives komando's error code
// ("" when it ran), meta.warnings and the first result's error.
func execEnvelope(t *testing.T, args ...string) (code string, warnings []string, failed *struct{ Code, Hint string }) {
	t.Helper()
	got := captureOutput(t, func() error {
		code = errCode(runRoot(t, append([]string{"host", "ssh", "exec", "*"}, args...)...))
		return nil
	})
	var env struct {
		Data struct {
			Results []struct {
				Error *struct{ Code, Hint string } `json:"error"`
			} `json:"results"`
		} `json:"data"`
		Meta struct {
			Warnings []string `json:"warnings"`
		} `json:"meta"`
	}
	for _, l := range strings.Split(got, "\n") {
		if strings.HasPrefix(l, "{") && json.Unmarshal([]byte(l), &env) == nil && (len(env.Data.Results) > 0 || len(env.Meta.Warnings) > 0) {
			break
		}
	}
	if len(env.Data.Results) > 0 {
		failed = env.Data.Results[0].Error
	}
	return code, env.Meta.Warnings, failed
}

// A word the server's shell would have read (a glob, a leading ~, $) goes
// to the program as written: komando says so before the run, also when
// the program succeeds on the literal text (rm -f exits 0 and deletes
// nothing). One word and -c are lines for the shell: no note.
func TestExecWordsForTheShellAreNotedBeforeTheRun(t *testing.T) {
	srv := startWordsServer(t)
	srv.answer = func(string) (string, int) { return "", 0 }
	for _, c := range []struct {
		name, want string
		args       []string
	}{
		{"cat with a quoted glob", "word 2 (holds *) after --", []string{"--", "cat", "/tmp/*.log"}},
		{"echo $HOME", "word 2 (holds $) after --", []string{"--", "echo", "$HOME"}},
		{"a pipe word", "word 3 (holds |) after --", []string{"--", "grep", "-E", "a|b", "/var/log/syslog"}},
		{"the note under --dry-run too", "word 3 (holds *) after --", []string{"--dry-run", "--", "rm", "-f", "/tmp/*.log"}},
		{"a lone ~", "word 2 (holds ~) after --", []string{"--", "tr", "~", "_"}},
		{"a bracket", "word 3 (holds [) after --", []string{"--", "ls", "-l", "/tmp/x[12].log"}},
		{"a brace list", "word 3 (holds {) after --", []string{"--", "mkdir", "-p", "/srv/{a,b}"}},
		{"a later NAME=~/x", "word 2 (holds ~) after --", []string{"--", "env", "DEST=~/x", "prog"}},
		{"~user", "word 2 (holds ~) after --", []string{"--", "ls", "~root/x"}},
	} {
		code, warns, _ := execEnvelope(t, c.args...)
		if code != "" {
			t.Errorf("%s: %s", c.name, code)
		}
		note := strings.Join(warns, "\n")
		if !strings.Contains(note, c.want) || !strings.Contains(note, "as written") || !strings.Contains(note, "-c") {
			t.Errorf("%s: warnings %q, want the word %s, as written and -c", c.name, warns, c.want)
		}
	}
	for _, args := range [][]string{
		{"--", "ls /tmp/*.log"},
		{"-c", "ls /tmp/*.log"},
		{"--", "ls", "/var/log/syslog"},
		{"--", "grep", "-c", "a~b", "/etc/hosts"},
	} {
		if _, warns, _ := execEnvelope(t, args...); len(warns) > 0 {
			t.Errorf("%q: a note %q", args, warns)
		}
	}
	// a secret given as the next word is never named in the note
	_, warns, _ := execEnvelope(t, "--", "mysql", "--password", "pa$$word", "-e", "select 1")
	if strings.Contains(strings.Join(warns, " "), "pa$$word") {
		t.Errorf("the note names a password: %q", warns)
	}
}

// A path that starts with ~/ (or a lone ~) among two or more words never
// reaches the home folder: no program expands it, and mkdir -p would make
// a folder named ~. komando refuses it before the run and names the forms
// that reach the home folder. A lone ~ (tr '~' _) gets the note only; on
// Windows nothing is refused, as PowerShell's own commands read ~.
func TestExecTildePathWordIsRefused(t *testing.T) {
	srv := startWordsServer(t)
	srv.answer = func(string) (string, int) { return "", 0 }
	for _, words := range [][]string{{"mkdir", "-p", "~/backup"}, {"ls", "-la", "~/"}} {
		srv.take()
		code, _, _ := execEnvelope(t, append([]string{"--"}, words...)...)
		if code != "USAGE" {
			t.Errorf("%q: %q, want USAGE", words, code)
		}
		if execs := srv.take(); len(execs) > 0 {
			t.Errorf("%q: the server got %q", words, execs[0].cmd)
		}
	}
	e := toErr(tildeWords([]string{"mkdir", "-p", "~/backup"}, false))
	if e == nil || !strings.Contains(e.Hint, "-c") || !strings.Contains(e.Hint, "one quoted word") {
		t.Errorf("hint: %+v", e)
	}
	if e == nil || !strings.Contains(e.Message, "word 3 after -- starts with ~/") || strings.Contains(e.Message, "backup") {
		t.Errorf("message names the word by number only: %+v", e)
	}
	// a lone ~, the home folder of another user (~root) and a ~ inside a
	// word are words: the note, no refusal
	for _, words := range [][]string{{"tr", "~", "_"}, {"grep", "-F", "~", "f"}, {"ls", "~root/x"}, {"grep", "-c", "a~/b", "f"}} {
		if err := tildeWords(words, false); err != nil {
			t.Errorf("%q: %v", words, err)
		}
	}
	// on Windows nothing is refused
	for _, words := range [][]string{{"mkdir", "~/x"}, {"Get-ChildItem", "~"}, {"ls", "-la", "~/"}} {
		if err := tildeWords(words, true); err != nil {
			t.Errorf("windows %q: %v", words, err)
		}
	}
}

// The hint of a failed run never makes a shell line from the words (a data
// word would become code), and it comes only with the note's condition, not
// on every non-zero exit.
func TestExecWordsHintNeverJoinsTheWords(t *testing.T) {
	srv := startWordsServer(t)
	srv.answer = func(string) (string, int) { return "", 1 }
	_, _, failed := execEnvelope(t, "--", "grep", "-F", "x;touch /srv/m", "app.log")
	if failed == nil || failed.Code != "COMMAND_FAILED" || !strings.Contains(failed.Hint, "-c") {
		t.Fatalf("error: %+v", failed)
	}
	if strings.Contains(failed.Hint, "touch") || strings.Contains(failed.Hint, "app.log") {
		t.Errorf("the hint makes a line from the words: %q", failed.Hint)
	}
	if _, _, failed := execEnvelope(t, "--", "grep", "-c", "error", "app.log"); failed != nil && failed.Code == "COMMAND_FAILED" {
		t.Errorf("plain words: %+v", failed)
	}
}

// A first word NAME=value is a program name for the server, not a
// variable: komando says so before the run and names --env.
func TestExecLeadingAssignmentIsNoted(t *testing.T) {
	srv := startWordsServer(t)
	srv.answer = func(string) (string, int) { return "sh: VAR=1: not found\n", 127 }
	code, warns, failed := execEnvelope(t, "--", "VAR=1", "env")
	note := strings.Join(warns, "\n")
	if code != "REMOTE_ERROR" || !strings.Contains(note, "--env VAR=") || strings.Contains(note, "VAR=1") {
		t.Errorf("%s: warnings %q, want --env VAR= and not the value", code, warns)
	}
	if failed == nil || !strings.Contains(failed.Hint, "--env") {
		t.Errorf("error: %+v", failed)
	}
	// the value is never named: it may be a password
	_, warns, _ = execEnvelope(t, "--", "PGPASSWORD=s3cret", "psql", "-l")
	if strings.Contains(strings.Join(warns, " "), "s3cret") {
		t.Errorf("the note names the value: %q", warns)
	}
}

// startMixedServers adds win2, a WinRM server in the group wins with win,
// and the group mix that holds dev and win.
func startMixedServers(t *testing.T) {
	t.Helper()
	startWindowsServer(t)
	if err := store.Update(store.Save(), func(st *store.State) error {
		w := *st.Hosts["win"]
		w.Name, w.Transport, w.Groups = "win2", store.TransportWinRM, []string{"wins"}
		st.Hosts["win2"] = &w
		st.Hosts["win"].Groups = []string{"wins", "mix"}
		st.Hosts["dev"].Groups = []string{"mix"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// The review shows the line exec sends on every target kind: a WinRM
// server and a group of Windows servers read PowerShell; a group that
// mixes them is refused by exec, and the review says that instead of a
// line.
func TestExecReviewIsTheSentLineOnWindows(t *testing.T) {
	startMixedServers(t)
	for _, c := range []struct {
		words      []string
		want, deny string
	}{
		{[]string{"host", "winrm", "exec", "win2", "--", `C:\my tools\x.exe`, "--name", "a"}, "This runs `& 'C:\\\\my tools\\\\x.exe' --name a` on win2", ""}, // a typed backslash is written \\
		{[]string{"host", "ssh", "exec", "@wins", "--", "echo", "it's"}, "This runs `echo 'it''s'` on @wins", `'"'"'`},
		{[]string{"host", "ssh", "exec", "win", "--", "echo", "it's"}, "This runs `echo 'it''s'` on win", ""},
		{[]string{"host", "ssh", "exec", "@mix", "--", "echo", "it's"}, "picks Windows servers (win) and other servers (dev)", "This runs"},
		{[]string{"host", "ssh", "exec", "dev", "--", "rm", "-f", "/tmp/*.log"}, "goes to the program as written", ""},
	} {
		if got := screenRemoteRun(c.words); !strings.Contains(got, c.want) || c.deny != "" && strings.Contains(got, c.deny) {
			t.Errorf("%q: %q, want %q and no %q", c.words, got, c.want, c.deny)
		}
	}
	// the review and the sent script agree for winrm exec
	line, windows, err := execRemoteText(tcl, "win2", []string{`C:\my tools\x.exe`, "--name", "a"})
	if err != nil || !windows || line != `& 'C:\my tools\x.exe' --name a` {
		t.Errorf("win2: %q %v %v", line, windows, err)
	}
}

// The note names the characters each shell would have read: on Windows
// only what PowerShell's parser reads.
func TestWordsNoteOnEachShell(t *testing.T) {
	if got := wordsNote([]string{"Write-Output", "$env:PATH"}, true); !strings.HasPrefix(got, "word 2 (holds $) after --") || strings.Contains(got, "PATH") {
		t.Errorf("windows: %q", got)
	}
	// PowerShell's own commands read * [ { and ~ in a path themselves
	if got := wordsNote([]string{"Get-ChildItem", "-Filter", "*.log", "~", "a[1]", "{a,b}"}, true); got != "" {
		t.Errorf("windows glob: %q", got)
	}
	if got := wordsNote([]string{"echo", "it's;x", "a*b"}, true); !strings.HasPrefix(got, "word 2 (holds ;) after -- goes") {
		t.Errorf("windows: %q", got)
	}
	if got := wordsNote([]string{"echo", "it's*", "a;b", "c"}, false); !strings.HasPrefix(got, "words 2 (holds *) and 3 (holds ;) after -- go") {
		t.Errorf("sh: %q", got)
	}
	if got := wordsNote([]string{"a", "1*", "2?", "3$"}, false); !strings.HasPrefix(got, "words 2 (holds *), 3 (holds ?) and 4 (holds $) after -- go") {
		t.Errorf("three: %q", got)
	}
	for _, words := range [][]string{{"ls *.log"}, {"ls", "/tmp"}, {"VAR=1"}, {"echo", "{a}"}, {"echo", "a}b{"}} {
		if got := wordsNote(words, false); got != "" {
			t.Errorf("%q: %q", words, got)
		}
	}
}

// A protected server's question and an agent's approval window say exec's
// note too, as the menu's review does; the note never names a password.
func TestProtectedQuestionSaysTheWordsNote(t *testing.T) {
	words := []string{"mysql", "--password", "pa$$", "-e", "x;y"}
	note := wordsNote(words, false)
	if note == "" || strings.Contains(note, "pa$$") {
		t.Fatalf("note %q", note)
	}
	shown, stored := protectedQuestions(append([]string{"host", "ssh", "exec", "web1", "--"}, words...), []string{"web1"}, "it", note)
	for _, q := range []string{shown, stored} {
		if !strings.HasSuffix(q, "which can change it. Note: "+note+". Continue?") {
			t.Errorf("question %q", q)
		}
	}
	if shown, _ := protectedQuestions([]string{"host", "ssh", "exec", "web1", "--", "uptime"}, []string{"web1"}, "it", ""); !strings.HasSuffix(shown, "which can change it. Continue?") {
		t.Errorf("no note: %q", shown)
	}
	cl := &call{wordsNote: note}
	if got := cl.withWordsNote("protected", "it runs on web1"); len(got) != 3 || got[2] != note {
		t.Errorf("window: %q", got)
	}
	if got := (&call{}).withWordsNote("protected"); len(got) != 1 {
		t.Errorf("window without a note: %q", got)
	}
}

// PowerShell quoting of the words: every character PowerShell's parser
// reads makes a word quoted, and a typographic quote is doubled as ' is.
func TestPowerShellWordsQuoteWhatItReads(t *testing.T) {
	psWord := func(w string) string { return strings.TrimPrefix(out.PSArgvLine([]string{"x", w}), "x ") }
	for _, c := range []string{"@", ",", "#", "(", "{", "%", "<", ">", "|", "&", "`", "$", ";", "'", " ", "*", "\u2018", "\u201b"} {
		if w := "a" + c + "b"; psWord(w) == w {
			t.Errorf("%q stays bare", w)
		}
	}
	for _, w := range []string{`C:\app\x.log`, "-Tail", "50", "a=b", "./x", "a:b", "a_b"} {
		if psWord(w) != w {
			t.Errorf("%q is quoted: %q", w, psWord(w))
		}
	}
	if got := out.PSArgvLine([]string{"echo", "a\u2018b", "c\u2019d"}); got != "echo 'a\u2018\u2018b' 'c\u2019\u2019d'" {
		t.Errorf("typographic quotes: %q", got)
	}
}

// --env and --dir are added outside the quoted words: the program gets
// the variable, runs in the folder, and the words stay as typed.
func TestExecWordsWithEnvAndDir(t *testing.T) {
	srv := startWordsServer(t)
	dir := t.TempDir() + "/a b"
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/f1", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	srv.answer = func(cmd string) (string, int) {
		b, err := exec.Command("/bin/sh", "-c", cmd).CombinedOutput()
		if err != nil {
			return string(b), 1
		}
		return string(b), 0
	}
	srv.take()
	if code := runCode(t, "host", "ssh", "exec", "*", "--env", "A=1 2", "--dir", dir, "--", "sh", "-c", `printf '%s:' "$A"; ls`); code != "" {
		t.Fatalf("exec: %s", code)
	}
	execs := srv.take()
	if len(execs) == 0 {
		t.Fatal("nothing reached the server")
	}
	if got, _ := srv.answer(execs[0].cmd); got != "1 2:f1\n" {
		t.Errorf("the server got %q, which prints %q", execs[0].cmd, got)
	}
}

// The note's edges: a variable's value is never named, even when it holds
// what a shell reads; a review of numbered lines has the note on a line
// of its own.
func TestWordsNoteEdges(t *testing.T) {
	if got := wordsNote([]string{"PATH=$HOME/bin", "make"}, false); strings.Contains(got, "$HOME") || !strings.Contains(got, "--env PATH=VALUE") {
		t.Errorf("assignment: %q", got)
	}
	if got := wordsNote([]string{"--opt=1", "x"}, false); got != "" {
		t.Errorf("an option first: %q", got)
	}
	review := screenRemoteRun([]string{"host", "ssh", "exec", "web1", "--", "echo", "a\nb", "x*"})
	if !strings.Contains(review, "\nWord 3 (holds *) after -- goes to the program as written") {
		t.Errorf("review of lines: %q", review)
	}
	if review := screenRemoteRun([]string{"host", "ssh", "exec", "web1", "--", "ls", "x*"}); !strings.Contains(review, "something. Word 2 (holds *) after -- goes") {
		t.Errorf("review of one line: %q", review)
	}
}

// The review of a ~/ word says that exec refuses it, not a line.
func TestExecReviewOfATildeWord(t *testing.T) {
	got := screenRemoteRun([]string{"host", "ssh", "exec", "web1", "--", "mkdir", "-p", "~/backup"})
	if !strings.HasPrefix(got, "komando refuses this: word 3 after -- starts with ~/") || strings.Contains(got, "This runs") {
		t.Errorf("review: %q", got)
	}
}
