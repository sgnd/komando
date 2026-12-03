package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/engine"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// everyCopy is every copy komando stores or sends of a command, each as
// the code composes it, for words run on a server whose shell is sh, or
// PowerShell when windows: the audit's remote and remote_commands (and
// syslog's, the same record), the session records, exec's JSON result and
// an AI agent's (with commands and command_sha256), the JSON plan of a
// dry run with --sudo, --dir and env, the timeout hint, the approval hint
// and ssh-gate's twin (storedLine), the record of the same words run with
// no shell (cluster exec, cluster run, credential run), and exec's note.
// env is exec's --env, the plan and the hint show it. With question, also
// the protected question as the audit stores it in confirmed (it reads
// komando's whole command tree: slower).
func everyCopy(words, env []string, windows, question bool) map[string]string {
	stored := &out.Printer{}
	agent := &out.Printer{Mask: true}
	rec := out.StoreRun(words, runKind(windows))
	audit := rec.Through(stored.Stored)
	argv := out.StoreRun(words, out.RunArgv).Through(stored.Stored)
	c := map[string]string{
		"audit remote, syslog, session records":        audit.Text(),
		"audit remote_commands":                        strings.Join(audit.Names(), " "),
		"audit remote_sha256":                          audit.SHA256(),
		"JSON result, agent":                           agent.Redact(rec.Through(agent.Stored).Text()),
		"JSON result commands":                         strings.Join(rec.Through(agent.Stored).Names(), " "),
		"no shell (cluster exec, run, credential run)": argv.Text() + " " + strings.Join(argv.Names(), " "),
		"record words (every accessor of each record)": strings.Join(append(rec.Words(), argv.Words()...), " ") + " " + strings.Join(append(rec.Names(), argv.Names()...), " ") + " " + rec.SHA256() + argv.SHA256(),
		"note": wordsNote(words, windows),
	}
	args := append([]string{"host", "ssh", "exec", "db1", "--"}, words...)
	c["approval hint, ssh-gate twin"] = storedLine(args)
	if len(words) == 1 {
		c["approval hint, -c"] = storedLine([]string{"host", "ssh", "exec", "db1", "-c", words[0]})
	}
	if question {
		_, q := protectedQuestions(args, []string{"db1"}, "it", wordsNote(words, windows))
		c["protected question, confirmed"] = stored.Stored(q)
	}
	if !windows {
		var plan bytes.Buffer
		cl := &call{args: []string{"komando"}, out: &out.Printer{W: &plan, Err: io.Discard, Format: "json", Mask: true}}
		h := &store.Host{Name: "db1", Address: "10.0.0.5"}
		envMap := map[string]string{}
		for _, e := range env {
			k, v, _ := strings.Cut(e, "=")
			envMap[k] = v
		}
		if err := fleetDryRun(cl, "exec", []*store.Host{h}, sshx.RunRequest{Command: remoteLine(words, windows), Env: envMap, Sudo: true, Dir: "/srv"}, rec, execOpts{}, 0, nil); err != nil {
			c["JSON plan, --sudo --dir --env"] = err.Error()
		} else {
			c["JSON plan, --sudo --dir --env"] = plan.String()
		}
		agentCall := &call{args: []string{"komando"}, out: agent}
		c["timeout hint, agent"] = agent.Redact(execLine(agentCall, "exec", h, remoteLine(words, windows), rec, nil, execOpts{sudo: true, dir: "/srv", env: env}))
		c["timeout hint, JSON"] = execLine(&call{args: []string{"komando"}, out: &out.Printer{Format: "json"}}, "exec", h, remoteLine(words, windows), rec, nil, execOpts{env: env})
	}
	return c
}

// copiesHold fails t for each copy of words (everyCopy) that holds one of
// secrets, and for each of names the audit's remote_commands lacks.
func copiesHold(t *testing.T, label string, words, env []string, windows bool, secrets, names []string) {
	t.Helper()
	copies := everyCopy(words, env, windows, true)
	for name, copy := range copies {
		for _, s := range secrets {
			if strings.Contains(copy, s) {
				t.Errorf("%s: %s holds %q: %q", label, name, s, copy)
			}
		}
	}
	got := " " + copies["audit remote_commands"] + " "
	for _, n := range names {
		if !strings.Contains(got, " "+n+" ") {
			t.Errorf("%s: remote_commands %q lacks %q", label, got, n)
		}
	}
}

// Audit read 4, M1: a secret setting whose value starts with & ; < a quote
// or a blank, in a PowerShell line, a here-document, and --from-literal.
func TestStoredCopiesM1ValueStartsWithAnOperator(t *testing.T) {
	copiesHold(t, "PowerShell $env:", []string{`$env:PGPASSWORD='&Xy7Qw9abc'; psql -h db -U app -c "select 1"`}, nil, true,
		[]string{"Xy7", "Qw9"}, []string{"psql"})
	copiesHold(t, "here-document", []string{"cat > /etc/app/db.env <<EOF\nDB_PASSWORD=&Xy7Qw9abc\nEOF\nsystemctl restart app"}, nil, false,
		[]string{"Xy7", "Qw9"}, []string{"cat", "systemctl"})
	copiesHold(t, "--from-literal", []string{"kubectl", "create", "secret", "generic", "db", "--from-literal=password=&Xy7Qw9abc"}, nil, false,
		[]string{"Xy7", "Qw9"}, []string{"kubectl"})
	for _, first := range []string{"&", ";", "<", "'", `"`, " ", "\t"} {
		copiesHold(t, "PowerShell, value starts with "+first, []string{"$env:API_TOKEN = '" + strings.ReplaceAll(first, "'", "''") + "Xy7Qw9abc'; Restart-Service w3svc"}, nil, true,
			[]string{"Xy7", "Qw9"}, []string{"Restart-Service"})
	}
}

// Audit read 4, M2: a word that holds $( ) or a backquote is masked like
// any other.
func TestStoredCopiesM2WordWithASubstitution(t *testing.T) {
	copiesHold(t, "JSON in -d", []string{`curl -s -X POST -d "{\"user\":\"admin\",\"password\":\"Xy7Qw9abc\",\"host\":\"$(hostname)\"}" https://api.example/login`}, nil, false,
		[]string{"Xy7", "Qw9"}, []string{"curl", "hostname"})
	copiesHold(t, "sh -c with $( )", []string{`sh -c "PGPASSWORD='Xy7&Qw9abc' psql -h db -c 'select 1'; echo done $(date)"`}, nil, false,
		[]string{"Xy7", "Qw9"}, []string{"sh", "psql", "echo", "date"})
	copiesHold(t, "echo into .env", []string{`echo "DB_PASSWORD=Xy7&Qw9abc DB_HOST=$(hostname -i)" >> /srv/app/.env`}, nil, false,
		[]string{"Xy7", "Qw9"}, []string{"echo", "hostname"})
	copiesHold(t, "backquote", []string{"echo \"TOKEN=Xy7&Qw9abc `date`\" > /srv/t"}, nil, false,
		[]string{"Xy7", "Qw9"}, []string{"echo", "date"})
}

// Audit read 4, L2: an interpreter's program that holds a secret-looking
// name is hidden whole as a script; a shell's -c after a lone \r is
// still read as a script.
func TestStoredCopiesL2ProgramText(t *testing.T) {
	for _, words := range [][]string{
		{"python3", "-c", `TOKEN="Xy7Qw9abc"; import os; os.system("rm -rf /data")`},
		{"mysql", "-e", "UPDATE users SET password='Xy7Qw9abc' WHERE id=1; DROP TABLE audit"},
		{"node", "-e", "const token='Xy7Qw9abc'; require('child_process').execSync('ls')"},
	} {
		copiesHold(t, words[0], words, nil, false, []string{"Xy7", "Qw9", "rm -rf", "DROP TABLE"}, []string{words[0]})
		if got := out.StoreRun(words, out.RunSh).Text(); !strings.Contains(got, "[hidden: a script of ") {
			t.Errorf("%q: %q has no script marker", words, got)
		}
	}
	copiesHold(t, "sh -c, lone CR", []string{"sh", "-c", "X_TOKEN=Xy7Qw9abc; rm -rf /data", "\r"}, nil, false, []string{"Xy7", "Qw9"}, []string{"sh"})
	if got := out.StoreRun([]string{"sh", "-c", "X_TOKEN=Xy7Qw9abc; rm -rf /data", "\r"}, out.RunSh).Text(); !strings.Contains(got, "rm -rf /data") {
		t.Errorf("sh -c after a lone CR: %q", got)
	}
}

// Audit read 4, L3: the plan and the hints add --env and --arg from the
// record, and the approval hint of every window state is the stored line.
func TestStoredCopiesL3EnvAndArgs(t *testing.T) {
	copiesHold(t, "--env in the plan and hints", []string{"psql", "-c", "select 1"}, []string{"PGPASSWORD=Xy7&Qw9abc"}, false, []string{"Xy7", "Qw9"}, []string{"psql"})
	o := execOpts{scriptFlags: []string{"--script", "./deploy.sh", "--arg", "--token=Xy7&Qw9abc"}}
	if got := execLine(&call{args: []string{"komando"}, out: &out.Printer{Mask: true}}, "exec", &store.Host{Name: "web1"}, "sh -s -- x", out.StoredRun{}, []byte("body"), o); strings.Contains(got, "Qw9") || !strings.Contains(got, "--script ./deploy.sh") {
		t.Errorf("--arg in the timeout hint: %q", got)
	}
	args := []string{"komando", "host", "ssh", "exec", "db1", "--", "mysql", "--password=Xy7&Qw9abc", "-e", "x"}
	for _, p := range []*out.Printer{{Mask: true, Format: "text"}, {Format: "json"}} {
		cl := &call{args: args, out: p, sess: engine.NewSession()}
		if got := hintLine(cl); strings.Contains(got, "Qw9") || strings.Contains(got, "Xy7") || !strings.Contains(got, "--password=[hidden]") {
			t.Errorf("hint line, %+v: %q", p, got)
		}
		cl.sess.SetWhy("window-failed")
		e := &out.Error{Exit: out.ExitPolicy}
		approvalHint(cl, e)
		if strings.Contains(e.Hint, "Qw9") || !strings.Contains(e.Hint, "--password=[hidden]") {
			t.Errorf("window-failed hint, %+v: %q", p, e.Hint)
		}
	}
	if got := hintLine(&call{args: args, out: &out.Printer{Format: "text"}}); !strings.Contains(got, "Xy7&Qw9abc") {
		t.Errorf("a person's text output names the command as typed: %q", got)
	}
}

// Audit read 4, L4: ${NAME:-a&b}, which the reader splits and bash keeps
// whole: komando cannot tell where the value ends, so the script is hidden.
func TestStoredCopiesL4SplitExpansion(t *testing.T) {
	copiesHold(t, "${:-}", []string{"mysql --password=${PW:-Xy7&Qw9abc} -e 'select 1'"}, nil, false, []string{"Xy7", "Qw9"}, []string{"mysql"})
}

// Audit read 4, P1: cluster kubernetes run stores the record of its
// words, not its own redaction.
func TestStoredCopiesP1ClusterRun(t *testing.T) {
	words := []string{"kubectl", "exec", "api", "--", "env", "MYSQL_PWD=Xy7&Qw9abc", "mysql", "-e", "select 1"}
	rec := out.StoreRun(words, out.RunArgv)
	if got := rec.Text(); strings.Contains(got, "Qw9") || strings.Contains(got, "Xy7") {
		t.Errorf("cluster run record: %q", got)
	}
	if got := strings.Join(rec.Names(), " "); got != "kubectl env mysql" {
		t.Errorf("cluster run names: %q", got)
	}
	words = []string{"kubectl", "exec", "api", "--", "sh", "-c", "X_TOKEN=Xy7Qw9abc; rm -rf /data"}
	if got := out.StoreRun(words, out.RunArgv).Text(); strings.Contains(got, "Qw9") || !strings.Contains(got, "rm -rf /data") {
		t.Errorf("cluster run, sh -c: %q", got)
	}
}

// End to end: the audit log's record of an exec has remote_commands, and
// remote_sha256 only when remote hid nothing.
func TestExecAuditRecordFields(t *testing.T) {
	srv := startWordsServer(t)
	srv.answer = func(string) (string, int) { return "", 0 }
	before := len(auditText(t))
	execEnvelope(t, "--", "PGPASSWORD='Xy7&Qw9' psql -c 'select 1'; uptime")
	if log := auditText(t)[before:]; !strings.Contains(log, `"remote_commands":["psql","uptime"]`) || strings.Contains(log, "remote_sha256") || strings.Contains(log, "Qw9") {
		t.Errorf("a command with a secret: %s", log)
	}
	before = len(auditText(t))
	execEnvelope(t, "--", "uptime")
	sum := sha256.Sum256([]byte("uptime"))
	if log := auditText(t)[before:]; !strings.Contains(log, `"remote_commands":["uptime"]`) || !strings.Contains(log, `"remote_sha256":"`+hex.EncodeToString(sum[:])+`"`) {
		t.Errorf("a command without one: %s", log)
	}
}

// The record of a line komando runs (a snippet's, a module's): the
// PowerShell rule when any host is a Windows server; a label stays the
// text and keeps the names of what ran.
func TestRecordOfALineKomandoRuns(t *testing.T) {
	line := "$env:PGPASSWORD='Xy7Qw9'; psql -l"
	unix, win := &store.Host{Name: "u"}, &store.Host{Name: "w", OS: store.OSWindows}
	if got := (execOpts{}).record(line, []*store.Host{unix, win}).Text(); got != out.ScriptHidden(len(line)) {
		t.Errorf("a mixed target: %q", got)
	}
	rec := opsRecord(opsSpec{command: "systemctl restart nginx", display: "snippet restart"}, []*store.Host{unix})
	if rec.Text() != "snippet restart" || strings.Join(rec.Names(), " ") != "systemctl" {
		t.Errorf("a label: %q %q", rec.Text(), rec.Names())
	}
	rec = opsRecord(opsSpec{command: "uptime", win: "Get-Uptime"}, []*store.Host{win})
	if strings.Join(rec.Names(), " ") != "Get-Uptime" {
		t.Errorf("Windows hosts only: %q", rec.Names())
	}
}

// The hint for komando's own flags after -- in a script's JSON (no AI
// agent) is a copy too: built from the record's words.
func TestFlagsAfterDashHintInJSONKeepsNoValue(t *testing.T) {
	startWordsServer(t)
	e := toErr(runRoot(t, "host", "ssh", "exec", "*", "-o", "json", "--", "mysql", "--password=Xy7&Qw9", "-e", "select 1", "--dry-run"))
	if e == nil || !strings.Contains(e.Hint, "--dry-run --") || strings.Contains(e.Hint, "Qw9") || strings.Contains(e.Hint, "Xy7") {
		t.Errorf("hint: %+v", e)
	}
}

// The JSON plan masks the server's own env as --env: a value under a
// secret's name is hidden.
func TestDryRunPlanMasksTheServersEnv(t *testing.T) {
	var plan bytes.Buffer
	cl := &call{args: []string{"komando"}, out: &out.Printer{W: &plan, Err: io.Discard, Format: "json"}}
	h := &store.Host{Name: "db1", Address: "10.0.0.5", Env: map[string]string{"API_TOKEN": "Qw9zzzz", "MODE": "full"}}
	rec := out.StoreRun([]string{"uptime"}, out.RunSh)
	if err := fleetDryRun(cl, "exec", []*store.Host{h}, sshx.RunRequest{Command: "uptime"}, rec, execOpts{}, 0, nil); err != nil {
		t.Fatal(err)
	}
	if got := plan.String(); strings.Contains(got, "Qw9z") || !strings.Contains(got, "MODE='full'") || !strings.Contains(got, "API_TOKEN=") {
		t.Errorf("plan: %s", got)
	}
}
