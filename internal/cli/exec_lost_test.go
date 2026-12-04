package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// A connection that breaks while the session is read is CONNECTION_LOST
// (exit 4), with the output read before it, on each server; not a bare
// exit -1. The hint names the way on.
func TestExecConnectionLost(t *testing.T) {
	srv := startSessionServer(t, "step 1 done\n", false)
	reads := 0 // the server calls answer with srv.mu held
	srv.mu.Lock()
	srv.answer = func(cmd string) (string, int) {
		if readID.MatchString(cmd) {
			if reads++; reads > 1 {
				return dropMark, 0
			}
		}
		out, status, _ := sessionAnswer(cmd, srv.log, false, 0)
		return out, status
	}
	srv.mu.Unlock()
	var err error
	got := captureOutput(t, func() error {
		err = runRoot(t, "host", "ssh", "exec", "dev", "--read-only", "--", "uptime")
		return err
	})
	if code, ok := err.(exitCode); !ok || int(code) != 4 {
		t.Fatalf("want exit 4, got %v\n%s", err, got)
	}
	var env struct {
		Data struct {
			Results []struct {
				ExitCode int    `json:"exit_code"`
				Stdout   string `json:"stdout"`
				Error    struct {
					Code    string `json:"code"`
					Message string `json:"message"`
					Hint    string `json:"hint"`
				} `json:"error"`
			} `json:"results"`
		} `json:"data"`
		Error struct {
			Code string `json:"code"`
			Hint string `json:"hint"`
		} `json:"error"`
	}
	got = strings.TrimSpace(got)
	if e := json.Unmarshal([]byte(got[strings.LastIndex(got, "\n")+1:]), &env); e != nil { // after the session's line
		t.Fatalf("%v\n%s", e, got)
	}
	if env.Error.Code != "CONNECTION_LOST" || !strings.Contains(env.Error.Hint, "session") {
		t.Fatalf("top error: %+v", env.Error)
	}
	r := env.Data.Results[0]
	if r.Error.Code != "CONNECTION_LOST" || r.Stdout != "step 1 done\n" || r.ExitCode != -1 ||
		!strings.Contains(r.Error.Message, "may still be running") {
		t.Fatalf("result: %+v", r)
	}
}

// A run its stop ended reads as stopped, with the signal and the output up
// to the stop: never as a run that ended without an exit code (row C652).
func TestExecSessionStoppedSaysStopped(t *testing.T) {
	srv := startSessionServer(t, "a\n", false)
	srv.mu.Lock()
	srv.answer = func(cmd string) (string, int) {
		if m := readID.FindStringSubmatch(cmd); m != nil {
			return "read-begin " + m[1] + "\nexit 143\nkilled TERM stop\nsize 2\nread-end " + m[1] + "\na\n", 0
		}
		out, status, _ := sessionAnswer(cmd, srv.log, false, 0)
		return out, status
	}
	srv.mu.Unlock()
	first, res, _ := runSession(t, "host", "ssh", "exec", "dev", "--read-only", "--", "uptime")
	id, _ := first["session"].(string)
	if len(res.Data.Results) != 1 {
		t.Fatalf("results: %+v", res)
	}
	if r := res.Data.Results[0]; r.Stdout != "a\n" || r.Signal != "TERM" || r.ExitCode != -1 {
		t.Errorf("result: %+v", r)
	}
	if want := "dev: session " + id + " was stopped with TERM"; !slices.Contains(res.Meta.Warnings, want) {
		t.Errorf("warnings %q, want %q", res.Meta.Warnings, want)
	}
	for _, w := range res.Meta.Warnings {
		if strings.Contains(w, "without an exit code") {
			t.Errorf("a stopped run reads as lost: %q", w)
		}
	}
}

// A session run with --sudo and the server's sudo password: the password
// goes as input to a private file, never on the command line. sudo is
// first asked whether it needs one: when it does not, the file is deleted
// unread; when it does, sudo reads it before the command starts.
func TestExecSessionSudoPassword(t *testing.T) {
	srv := startSessionServer(t, "up\n", true)
	const pw = "hunter2-Sudo-pw"
	if err := vault.Set(store.Save(), "dev-sudo", pw); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(store.Save(), func(st *store.State) error { st.Hosts["dev"].SudoRef = "credential:dev-sudo"; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runSession(t, "host", "ssh", "exec", "dev", "--sudo", "--read-only", "--", "uptime"); err != nil {
		t.Fatal(err)
	}
	execs := srv.take()
	if len(execs) == 0 || !strings.Contains(execs[0].cmd, "mkfifo") {
		t.Fatalf("execs: %+v", execs)
	}
	e := execs[0]
	if strings.Contains(e.cmd, pw) {
		t.Fatalf("the password is on the command line: %s", e.cmd)
	}
	if e.stdin != pw+"\n" {
		t.Fatalf("stdin = %q", e.stdin)
	}
	for _, want := range []string{`(umask 077; dd bs=1 count=16 of="$d/pw" 2>/dev/null)`, `if sudo -n sh -c : 2>/dev/null; then rm -f "$d/pw"; `,
		`{ cat "$d/pw"; rm -f "$d/pw"; `, `| sudo -S -p `} {
		if !strings.Contains(e.cmd, want) {
			t.Fatalf("command lacks %q:\n%s", want, e.cmd)
		}
	}
}

// C686 F1b, M1: a run under sudo starts inside the guard, which gets the
// timeout and runs its own timer (old sudo drops a USR1 from the watcher's
// group), and reaches the run's processes of sudo's user; a run without
// sudo has no guard, and its timeout TERMs the group itself.
func TestExecSessionSudoGuard(t *testing.T) {
	srv := startSessionServer(t, "up\n", true)
	for _, tt := range []struct {
		flags []string
		guard bool
	}{{[]string{"--sudo"}, true}, {[]string{"--sudo-user", "bob"}, true}, {nil, false}} {
		args := append(append([]string{"host", "ssh", "exec", "dev", "--read-only", "--timeout", "7s"}, tt.flags...), "--", "uptime")
		if _, _, err := runSession(t, args...); err != nil {
			t.Fatalf("%v: %v", tt.flags, err)
		}
		execs := srv.take()
		if len(execs) == 0 || !strings.Contains(execs[0].cmd, "mkfifo") {
			t.Fatalf("%v: execs %+v", tt.flags, execs)
		}
		cmd := execs[0].cmd
		if got := strings.Contains(cmd, `g=$1; l=; if kill -0 -"$g" 2>/dev/null; then l=1; fi; c=; s=; t() {`); got != tt.guard {
			t.Errorf("%v: guard %v, want %v", tt.flags, got, tt.guard)
		}
		if got := strings.Contains(cmd, `sleep $(($3 + 1)) & x=$!; wait $x; [ "$(ks_ppid "$p")" != "$$" ] || kill -USR1 $$`) && strings.Contains(cmd, ` 7 & w=$!`); got != tt.guard {
			t.Errorf("%v: the guard's own timer with the timeout's 7 s: %v, want %v", tt.flags, got, tt.guard)
		}
		if strings.Contains(cmd, `kill -USR1 $w`) {
			t.Errorf("%v: the watcher signals sudo, which old sudo drops", tt.flags)
		}
	}
}

// The audit log has the session's start, with its ID, when the run
// starts, and the end names the same session.
func TestExecSessionAudit(t *testing.T) {
	startSessionServer(t, "up\n", true)
	first, _, err := runSession(t, "host", "ssh", "exec", "dev", "--read-only", "--", "uptime")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := first["session"].(string)
	if id == "" {
		t.Fatalf("first line %v names no session", first)
	}
	var recs []map[string]any
	for _, line := range strings.Split(auditText(t), "\n") {
		var r map[string]any
		if json.Unmarshal([]byte(line), &r) == nil && r["session"] == id {
			recs = append(recs, r)
		}
	}
	if len(recs) != 2 || recs[0]["started"] != true || recs[1]["exit_codes"] == nil {
		t.Fatalf("audit records of session %v: %v", id, recs)
	}
}

// A run whose exit came while its output was still being written (a
// process it left holds the output, or the capper outlasted its wait)
// says so: the output shown may be incomplete, and the way to read the
// rest. An agent that gets an empty stdout with exit 0 sees the warning in
// meta.warnings. The session is not removed, so the rest can be read.
func TestExecSessionPartialSaysIncomplete(t *testing.T) {
	srv := startSessionServer(t, "", false)
	srv.mu.Lock()
	srv.answer = func(cmd string) (string, int) {
		if m := readID.FindStringSubmatch(cmd); m != nil {
			return "read-begin " + m[1] + "\nexit 0\npartial\nsize 0\nread-end " + m[1] + "\n", 0
		}
		out, status, _ := sessionAnswer(cmd, srv.log, false, 0)
		return out, status
	}
	srv.mu.Unlock()
	first, res, err := runSession(t, "host", "ssh", "exec", "dev", "--read-only", "--", "uptime")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := first["session"].(string)
	if r := res.Data.Results[0]; r.ExitCode != 0 || r.Stdout != "" || r.NextFrom == nil || *r.NextFrom != 0 {
		t.Fatalf("result %+v, want exit 0 and next_from 0", r)
	}
	if a := lastAudit(t); a["session"] != id || a["partial"] != true {
		t.Errorf("audit record %v, want the session and partial", a)
	}
	want := "dev: session " + id + " ended while its output was still being written"
	if !slices.ContainsFunc(res.Meta.Warnings, func(w string) bool {
		return strings.HasPrefix(w, want) && strings.Contains(w, "may be incomplete") && strings.Contains(w, "--attach "+id+" --offset 0")
	}) {
		t.Errorf("warnings %q, want one that starts %q and names --attach", res.Meta.Warnings, want)
	}
	if k := srv.kinds(); slices.Contains(k, "remove") {
		t.Errorf("calls %v: a run whose output may go on was removed", k)
	}
	if rt, _ := store.ReadRuntime(); rt.ExecSessions[id] == nil {
		t.Error("the record of a run whose output may go on was removed")
	}
	_, res, _ = runSession(t, "host", "ssh", "exec", "dev", "--attach", attachID)
	if !slices.ContainsFunc(res.Meta.Warnings, func(w string) bool { return strings.Contains(w, "may be incomplete") }) {
		t.Errorf("--attach warnings %q, want the partial note", res.Meta.Warnings)
	}
	if a := lastAudit(t); a["partial"] != true {
		t.Errorf("--attach audit record %v, want partial", a)
	}
}
