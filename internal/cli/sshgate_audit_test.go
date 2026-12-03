package cli

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// readOnlyStore prepares to make komando's folder and every file in it
// read-only, so the next audit record cannot be written; apply does it,
// at the moment the test chooses. The modes come back when the test ends.
func readOnlyStore(t *testing.T) (apply func()) {
	t.Helper()
	unixOnly(t, "file modes make the audit write fail")
	if os.Geteuid() == 0 {
		t.Skip("SKIPPED: root writes a read-only folder")
	}
	home := os.Getenv("KOMANDO_HOME")
	walk := func(dirMode, fileMode fs.FileMode) error {
		var dirs []string
		err := filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case d.IsDir():
				dirs = append(dirs, p)
				return nil
			}
			return os.Chmod(p, fileMode)
		})
		for i := len(dirs) - 1; i >= 0; i-- { // the deepest first
			if cerr := os.Chmod(dirs[i], dirMode); err == nil {
				err = cerr
			}
		}
		return err
	}
	t.Cleanup(func() { // before t.TempDir removes the folder
		store.Close()
		_ = walk(0o700, 0o600)
	})
	return func() {
		store.Close() // the next write opens the store again, read-only now
		if err := walk(0o500, 0o400); err != nil {
			t.Errorf("making the store read-only: %v", err)
		}
	}
}

// gateRunFrom is gateRun with the client address sshd puts in
// SSH_CONNECTION ("" when there is none).
func gateRunFrom(t *testing.T, conn, line string, gateArgs ...string) (ran []string, e *out.Error) {
	t.Helper()
	t.Setenv("SSH_ORIGINAL_COMMAND", line)
	t.Setenv("SSH_CONNECTION", conn)
	saved := gateExec
	defer func() { gateExec = saved }()
	gateExec = func(_ string, argv, _ []string) error {
		ran = argv
		return errors.New("stand-in for exec")
	}
	_, e = invRun(t, append([]string{"ssh-gate"}, gateArgs...)...)
	return ran, e
}

// TestSSHGateAudit pins the gate's audit record, one rule per case: no
// record, no command; and the record holds what happened, with nothing
// made up for what did not.
func TestSSHGateAudit(t *testing.T) {
	t.Run("a store that cannot be written before the gate runs nothing", func(t *testing.T) {
		invHome(t)
		mustRun(t, "list") // the store exists
		readOnlyStore(t)()
		for _, line := range []string{"komando list", "sh -c id"} {
			ran, e := gateRunFrom(t, "203.0.113.7 51000 10.0.0.2 22", line, "--name", "phone")
			if ran != nil || e == nil || e.Code != "AUDIT_UNAVAILABLE" {
				t.Errorf("%q: ran %q, error %+v, want AUDIT_UNAVAILABLE and nothing run", line, ran, e)
			}
		}
	})
	t.Run("a record that cannot be written runs nothing", func(t *testing.T) {
		// the store turns read-only after komando's own check at the start
		// and before the gate writes its record: here, while the gate
		// resolves the server's name
		invHome(t)
		gateStubInterfaces(t)
		savedKeys := sshdHostKeys
		sshdHostKeys = filepath.Join(t.TempDir(), "none_*.pub")
		t.Cleanup(func() { sshdHostKeys = savedKeys })
		err := store.Update(store.Save(), func(st *store.State) error {
			st.Hosts["web"] = &store.Host{Name: "web", Address: "web.example", User: "u"}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		readOnly := readOnlyStore(t)
		saved := gateLookup
		t.Cleanup(func() { gateLookup = saved })
		// one line the gate lets through, one it refuses after the lookup (a
		// read key without --network)
		for _, c := range []struct{ line, args string }{
			{"komando host ssh exec web -- uptime", "--name=phone"},
			{"komando host ssh exec web --read-only -- uptime", "--name=phone-read --read-only"},
		} {
			done := false
			gateLookup = func(_ context.Context, host string) ([]net.IP, error) {
				if host == "web.example" && !done {
					done = true
					readOnly()
				}
				return ips("203.0.113.5"), nil
			}
			ran, e := gateRunFrom(t, "203.0.113.7 51000 10.0.0.2 22", c.line, strings.Fields(c.args)...)
			if ran != nil || e == nil || e.Code != "AUDIT_UNAVAILABLE" || !strings.Contains(e.Message, "so the key's command does not run") || !done {
				t.Errorf("%q: ran %q, error %+v, want the gate's AUDIT_UNAVAILABLE and nothing run", c.line, ran, e)
			}
			store.Close()
			if err := filepath.WalkDir(os.Getenv("KOMANDO_HOME"), func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				return os.Chmod(p, map[bool]fs.FileMode{true: 0o700, false: 0o600}[d.IsDir()])
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("what did not happen is not in the record", func(t *testing.T) {
		invHome(t)
		// no client address, no KOMANDO_AGENT, a key of this computer, and
		// a line that names no komando command
		gateRunFrom(t, "", "sh -c id", "--name", "phone")
		a := lastAudit(t)
		if a["ssh_gate"] != "phone" || a["blocked"] != "SSH_GATE_REFUSED" {
			t.Fatalf("audit %v", a)
		}
		for _, k := range []string{"here", "runs", "client", "client_agent", "shell_access"} {
			if v, has := a[k]; has {
				t.Errorf("the record has %s = %v for a call without it", k, v)
			}
		}
	})
	t.Run("a refusal's message is stored masked", func(t *testing.T) {
		invHome(t)
		for _, first := range []string{"ghp_" + strings.Repeat("A1b2", 9), "--password=Zx9-s3cret-9157"} {
			gateRunFrom(t, "", first+" list", "--name", "phone")
			a := lastAudit(t)
			reason, _ := a["reason"].(string)
			if strings.Contains(reason, "A1b2A1b2") || strings.Contains(reason, "Zx9-s3cret") || !strings.Contains(reason, "is not komando") {
				t.Errorf("%q: the record's reason is %q", first, reason)
			}
		}
	})
	t.Run("a key's own secret word is stored masked", func(t *testing.T) {
		invHome(t)
		gateRunFrom(t, "", "KOMANDO_AGENT=bot komando host ssh exec web9 -- mysql --password -S3cretWord-9157 app", "--name", "phone")
		s, _ := lastAudit(t)["ssh_command"].(string)
		if strings.Contains(s, "S3cretWord") || !strings.Contains(s, "mysql --password") || !strings.Contains(s, "KOMANDO_AGENT=bot") {
			t.Errorf("ssh_command is %q", s)
		}
	})
	t.Run("a long command is cut in the record", func(t *testing.T) {
		invHome(t)
		gateRunFrom(t, "203.0.113.7 51000 10.0.0.2 22", "komando version "+strings.Repeat("a", 3000), "--name", "phone")
		s, _ := lastAudit(t)["ssh_command"].(string)
		if len(s) != 2003 || !strings.HasPrefix(s, "komando version aaa") || !strings.HasSuffix(s, "a...") {
			t.Errorf("ssh_command is %d characters (%.40q...), want 2000 and ...", len(s), s)
		}
	})
	t.Run("a key on the server itself says so", func(t *testing.T) {
		serverHome(t)
		saved := gateSystemLog
		gateSystemLog = func(map[string]any) {}
		t.Cleanup(func() { gateSystemLog = saved })
		gateRunFrom(t, "203.0.113.7 51000 10.0.0.2 22", "komando ssh-gate status", "--name", "phone", "--here")
		if a := lastAudit(t); a["here"] != true || a["runs"] != "ssh-gate.status" || a["client"] != "203.0.113.7" {
			t.Errorf("audit %v", a)
		}
	})
	t.Run("typed by a person with text output, it prints its help", func(t *testing.T) {
		invHome(t)
		t.Setenv("SSH_ORIGINAL_COMMAND", "")
		t.Setenv("SSH_CONNECTION", "")
		if _, e := invRun(t, "ssh-gate", "-o", "text"); e != nil {
			t.Errorf("bare ssh-gate, text output: %+v, want its help", e)
		}
	})
}
