//go:build c686dump

package execsession

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// Throwaway: writes the real start and stop scripts of a --sudo run for the
// C686 F1 docker proof. Not committed.
func TestC686Dump(t *testing.T) {
	dir := os.Getenv("C686_OUT")
	inner := `trap '' TERM; echo started; sleep 60; echo late`
	run := Feed(false) + " | sudo -n sh -c " + sshx.Q(inner) + " & w=$!"
	plain := Feed(false) + " | sudo -n sh -c " + sshx.Q(`echo started; sleep 60; echo late`) + " & w=$!"
	for name, to := range map[string]time.Duration{"start.sh": 0, "start-timeout.sh": 2 * time.Second} {
		r := run
		if to > 0 {
			r = plain
		}
		s, err := StartScript(Start{ID: testID, Shown: "x", Run: r, Timeout: to, LogMax: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, sig := range map[string]string{"stop-term.sh": "TERM", "stop-kill.sh": "KILL"} {
		s, err := StopCommand(&store.ExecSession{ID: testID, PID: 11111, PGID: 11111, ProcStart: "PSTART", Sudo: true}, sig, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := ReadScript(testID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "read.sh"), []byte(r), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "facts.sh"), []byte(FactsScript+`; ks_start "$1"`), 0o644); err != nil {
		t.Fatal(err)
	}
}
