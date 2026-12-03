package cli

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/out"
)

// A stored copy has two duties: it keeps no secret, and it says what ran.
// A script word (the word after sh -c) is read with the shell's grammar:
// the setting's value is hidden, the commands after it stay.
func TestStoredCopiesSayWhatAScriptRan(t *testing.T) {
	for _, c := range []struct {
		words      []string
		keep, deny []string
	}{
		{[]string{"sh", "-c", "X_TOKEN=1; rm -rf /data"}, []string{"rm -rf /data", "X_TOKEN="}, nil},
		{[]string{"sh", "-c", `PGPASSWORD='Xy7&Qw9' psql -c "drop table t"`}, []string{"drop table t", "psql"}, []string{"Xy7", "Qw9"}},
		{[]string{"bash", "-lc", "cd /srv && TOKEN=1 ./deploy.sh; rm -rf /data"}, []string{"./deploy.sh", "rm -rf /data", "cd /srv"}, nil},
		// read 3's M3: a kept value first, then a secret in the same word
		{[]string{"sh", "-c", "API_TOKEN=none; PGPASSWORD='Xy7&Qw9' psql"}, []string{"psql"}, []string{"Xy7", "Qw9"}},
	} {
		copies := map[string]string{
			"argv (cluster exec, credential run)": out.StoreRun(c.words, out.RunArgv).Text(),
			"protected question, stored":          storedLine(append([]string{"host", "ssh", "exec", "web1", "--"}, c.words...)),
		}
		for name, copy := range copies {
			for _, k := range c.keep {
				if !strings.Contains(copy, k) {
					t.Errorf("%q: %s lost %q: %q", c.words, name, k, copy)
				}
			}
			for _, d := range c.deny {
				if strings.Contains(copy, d) {
					t.Errorf("%q: %s holds %q: %q", c.words, name, d, copy)
				}
			}
		}
	}
}

// End to end: the audit log of an exec says what ran and keeps no value,
// for words after --, one word after -- and -c.
func TestExecAuditSaysWhatAScriptRan(t *testing.T) {
	srv := startWordsServer(t)
	srv.answer = func(string) (string, int) { return "", 0 }
	for _, args := range [][]string{
		{"--", "sh", "-c", `PGPASSWORD='Xy7&Qw9' psql -c "drop table t"`},
		{"--", `PGPASSWORD='Xy7&Qw9' psql -c "drop table t"`},
		{"-c", `PGPASSWORD='Xy7&Qw9' psql -c "drop table t"`},
	} {
		before := len(auditText(t))
		execEnvelope(t, args...)
		log := auditText(t)[before:]
		if !strings.Contains(log, "drop table t") || strings.Contains(log, "Qw9") || strings.Contains(log, "Xy7") {
			t.Errorf("%q: audit log %s", args, log)
		}
	}
}

// An AI agent's dry run with --sudo quotes the line again: the plan must
// be built from the masked words, not from the line.
func TestExecAgentDryRunWithSudoKeepsNoValue(t *testing.T) {
	startWordsServer(t)
	setCallerEnv(t, "KOMANDO_AGENT", "1")
	got := captureOutput(t, func() error {
		return runRoot(t, "host", "ssh", "exec", "*", "--sudo", "--dry-run", "-o", "json", "--", "mysql", "--password=Xy7&Qw9", "-e", "select 1")
	})
	if !strings.Contains(got, "remote_command") || strings.Contains(got, "Qw9") || strings.Contains(got, "Xy7") {
		t.Errorf("agent dry run: %s", got)
	}
}

// scriptCopies are the stored copies of a script given to exec: as its one
// word, with -c, after sh -c among words, and after bash -lc in a pod.
func scriptCopies(script string) map[string]string {
	p := &out.Printer{}
	return map[string]string{
		"exec one word, audit":         p.Stored(out.StoreRun([]string{script}, out.RunSh).Text()),
		"exec sh -c words, audit":      p.Stored(out.StoreRun([]string{"sh", "-c", script}, out.RunSh).Text()),
		"protected question, one word": storedLine([]string{"host", "ssh", "exec", "db1", "--", script}),
		"protected question, -c":       storedLine([]string{"host", "ssh", "exec", "db1", "-c", script}),
		"cluster exec, bash -lc":       out.StoreRun([]string{"bash", "-lc", script}, out.RunArgv).Text(),
	}
}

// For generated scripts of several commands joined by ; && || | and line
// breaks, each with a secret setting whose value holds any printable
// character (quoted as a person writes it), the record names every command
// and no stored copy holds four characters of any value.
func TestStoredScriptsSayWhatRanAndKeepNoValue(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	names := []string{"PGPASSWORD", "API_TOKEN", "X_SECRET", "--password"}
	seps := []string{"; ", " && ", " || ", " | ", "\n"}
	value := func() string {
		for {
			b := make([]byte, 8+r.Intn(13))
			for i := range b {
				b[i] = byte(0x20 + r.Intn(0x7f-0x20))
			}
			if v := string(b); !keepsAsWritten(v) {
				return v
			}
		}
	}
	for n := 0; n < 600; n++ {
		var script, skeleton strings.Builder
		var cmds, vals []string
		for j := 0; j < 2+r.Intn(3); j++ {
			if j > 0 {
				sep := seps[r.Intn(len(seps))]
				script.WriteString(sep)
				skeleton.WriteString(sep)
			}
			cmd, v, name := fmt.Sprintf("step_%d_%d", n, j), value(), names[r.Intn(len(names))]
			cmds, vals = append(cmds, cmd), append(vals, v)
			if name == "--password" {
				script.WriteString(cmd + " --password=" + out.ShellWord(v))
				skeleton.WriteString(cmd + " --password=" + out.ShellWord("\x01\x02"))
			} else {
				script.WriteString(name + "=" + out.ShellWord(v) + " " + cmd)
				skeleton.WriteString(name + "=" + out.ShellWord("\x01\x02") + " " + cmd)
			}
		}
		copies, base := scriptCopies(script.String()), scriptCopies(skeleton.String())
		for _, words := range [][]string{{script.String()}, {"sh", "-c", script.String()}} {
			names := " " + strings.Join(out.StoreRun(words, out.RunSh).Names(), " ") + " "
			for _, c := range cmds {
				if !strings.Contains(names, " "+c+" ") {
					t.Fatalf("script %q: the names %q lack %s", script.String(), names, c)
				}
			}
		}
		for name, copy := range copies {
			for _, v := range vals {
				if run := leaks(v, copy, base[name]); run != "" {
					t.Fatalf("script %q: %s holds %q of %q: %q", script.String(), name, run, v, copy)
				}
			}
		}
	}
}

// What a script komando cannot place word by word becomes: hidden whole
// with the script marker when it holds a secret, kept when it holds none.
func TestStoredScriptsKomandoCannotRead(t *testing.T) {
	for _, c := range []struct {
		script string
		hidden bool
	}{
		{"X_TOKEN=1; rm 'unclosed", true},
		{"echo 'unclosed", false},
		{"echo `X_TOKEN=1 deploy`", true},
		{"cat > /etc/app.env <<EOF\npassword=abcdef\nEOF", true},
		{"cat > /etc/motd <<EOF\nhello\nEOF", false},
	} {
		got := out.StoreRun([]string{c.script}, out.RunSh).Text()
		if c.hidden && got != out.ScriptHidden(len(c.script)) {
			t.Errorf("%q: %q, want the script marker", c.script, got)
		}
		if !c.hidden && strings.Contains(got, "a script of") {
			t.Errorf("%q: %q, hidden whole", c.script, got)
		}
	}
	// a comment's secret, a substitution's command and the commands after it
	got := out.StoreRun([]string{"PGPASSWORD=$(cat /run/pw) psql; rm x # password=abcdef"}, out.RunSh).Text()
	if !strings.Contains(got, "$(cat /run/pw)") || !strings.Contains(got, "rm x") || strings.Contains(got, "abcdef") {
		t.Errorf("substitution and comment: %q", got)
	}
	// scripts in scripts, as deep as the reader goes: masked word by word
	nested := "X_TOKEN=1; rm y"
	for i := 0; i < 2; i++ {
		nested = "sh -c " + out.ShellWord(nested)
	}
	if got := out.StoreRun([]string{nested}, out.RunSh).Text(); !strings.Contains(got, "X_TOKEN=[hidden]") || !strings.Contains(got, "rm y") || strings.Contains(got, "a script of") {
		t.Errorf("nested: %q", got)
	}
	// deeper than the reader goes: the inner script is hidden with the marker
	deep := "X_TOKEN=1; rm y"
	for i := 0; i < 6; i++ {
		deep = "sh -c " + out.ShellWord(deep)
	}
	if got := out.StoreRun([]string{deep}, out.RunSh).Text(); !strings.Contains(got, "a script of") || strings.Contains(got, "X_TOKEN=1") {
		t.Errorf("deep: %q", got)
	}
	// PowerShell: no reader, so a script with a secret is hidden whole
	ps := `$env:PGPASSWORD='Xy7&Qw9'; Remove-Item C:\x`
	if got := out.StoreRun([]string{ps}, out.RunPowerShell).Text(); got != out.ScriptHidden(len(ps)) {
		t.Errorf("PowerShell with a secret: %q", got)
	}
	if got := out.StoreRun([]string{"Get-Service | Select-Object -First 1"}, out.RunPowerShell).Text(); got != "Get-Service | Select-Object -First 1" {
		t.Errorf("PowerShell without one: %q", got)
	}
}

// The protected question as stored, on a Windows server: PowerShell has no
// reader in komando, so a line with a secret is hidden whole.
func TestStoredQuestionOnWindowsHidesTheScript(t *testing.T) {
	startWindowsServer(t)
	ps := `$env:PGPASSWORD='Xy7&Qw9'; Remove-Item C:\data`
	for _, args := range [][]string{
		{"host", "ssh", "exec", "win", "--", ps},
		{"host", "ssh", "exec", "win", "-c", ps},
	} {
		if got := storedLine(args); !strings.Contains(got, out.ScriptHidden(len(ps))) || strings.Contains(got, "Xy7") {
			t.Errorf("%q: %q", args, got)
		}
	}
	if got := storedLine([]string{"host", "ssh", "exec", "win", "--", "Get-Service"}); !strings.HasSuffix(got, "-- Get-Service") {
		t.Errorf("no secret: %q", got)
	}
}

// --read-only's refusal quotes a word it cannot judge: masked, as it is
// stored and sent.
func TestReadOnlyRefusalMasksTheWord(t *testing.T) {
	for _, line := range []string{"echo PGPASSWORD=${X:-Xy7Qw9abc}", "echo TOKEN={Xy7Qw9abc,b}"} {
		if got := readOnlyViolation(line); got == "" || strings.Contains(got, "Xy7") {
			t.Errorf("%q: %q", line, got)
		}
	}
}

// A session's record on the server (read back by --attach) holds the
// stored line: the setting's value hidden, the commands kept.
func TestExecSessionRecordIsTheStoredLine(t *testing.T) {
	srv := startWordsServer(t)
	srv.answer = func(string) (string, int) { return "", 0 }
	srv.take()
	_ = runCode(t, "host", "ssh", "exec", "dev", "--", `PGPASSWORD='Xy7&Qw9' psql -c "drop table t"`)
	for _, e := range srv.take() {
		all := e.cmd + e.stdin
		at := strings.Index(all, `printf '%s\n' `)
		end := strings.Index(all, ` > "$d/cmd"`)
		if at < 0 || end < at {
			continue
		}
		if record := all[at:end]; strings.Contains(record, "Qw9") || !strings.Contains(record, "drop table t") {
			t.Errorf("session record: %s", record)
		}
		return
	}
	t.Skip("this server ran the command without a session")
}

// The hint for komando's own flags after -- quotes the words: an AI
// agent's copy is built from the masked words.
func TestFlagsAfterDashHintForAnAgentKeepsNoValue(t *testing.T) {
	startWordsServer(t)
	setCallerEnv(t, "KOMANDO_AGENT", "1")
	e := toErr(runRoot(t, "host", "ssh", "exec", "*", "-o", "json", "--", "mysql", "--password=Xy7&Qw9", "-e", "select 1", "--dry-run"))
	if e == nil || !strings.Contains(e.Hint, "--dry-run --") || strings.Contains(e.Hint, "Qw9") || strings.Contains(e.Hint, "Xy7") {
		t.Errorf("hint: %+v", e)
	}
}

// An AI agent's copies of a run: its result's command and a timed-out
// run's hint are built from the stored line.
func TestExecAgentResultAndHintKeepNoValue(t *testing.T) {
	srv := startWordsServer(t)
	setCallerEnv(t, "KOMANDO_AGENT", "1")
	srv.answer = func(string) (string, int) { return "", 0 }
	got := captureOutput(t, func() error {
		return runRoot(t, "host", "ssh", "exec", "*", "-o", "json", "--", "mysql", "--password=Xy7&Qw9", "-e", "select 1")
	})
	if !strings.Contains(got, `"command"`) || strings.Contains(got, "Qw9") || strings.Contains(got, "Xy7") {
		t.Errorf("agent result: %s", got)
	}
	srv.answer = func(string) (string, int) { time.Sleep(3 * time.Second); return "", 0 }
	got = captureOutput(t, func() error {
		return runRoot(t, "host", "ssh", "exec", "*", "--timeout", "1s", "-o", "json", "--", "mysql", "--password=Xy7&Qw9", "-e", "select 1")
	})
	if !strings.Contains(got, "TIMEOUT") || !strings.Contains(got, "raise --timeout, or run it in a session") || strings.Contains(got, "Qw9") || strings.Contains(got, "Xy7") {
		t.Errorf("agent timeout hint: %s", got)
	}
	srv.answer = func(string) (string, int) { return dropMark, 0 }
	got = captureOutput(t, func() error {
		return runRoot(t, "host", "ssh", "exec", "*", "-o", "json", "--", "mysql", "--password=Xy7&Qw9", "-e", "select 1")
	})
	if !strings.Contains(got, "CONNECTION_LOST") || !strings.Contains(got, "over a shaky link run it in a session") || strings.Contains(got, "Qw9") || strings.Contains(got, "Xy7") {
		t.Errorf("agent lost-connection hint: %s", got)
	}
}

// A one-word line to a Windows server is a PowerShell line: stored hidden
// whole when it holds a secret.
func TestExecOneWordOnWindowsIsStoredWhole(t *testing.T) {
	startWindowsServer(t)
	ps := `$env:PGPASSWORD='Xy7&Qw9'; Remove-Item C:\data`
	before := len(auditText(t))
	_ = runCode(t, "host", "ssh", "exec", "win", "--", ps)
	if log := auditText(t)[before:]; !strings.Contains(log, "a script of") || strings.Contains(log, "Xy7") {
		t.Errorf("audit: %s", log)
	}
}

// The word after a secret option inside a script, and a script komando
// cannot read that names one.
func TestStoredScriptSecretOption(t *testing.T) {
	if got := out.StoreRun([]string{`mysql --password Xy7\&Qw9abc -e x; rm y`}, out.RunSh).Text(); strings.Contains(got, "Qw9") || !strings.Contains(got, "rm y") {
		t.Errorf("next word: %q", got)
	}
	if got := out.StoreRun([]string{"mysql --password Xy7Qw9 'unclosed"}, out.RunSh).Text(); strings.Contains(got, "Xy7") {
		t.Errorf("unreadable: %q", got)
	}
}
