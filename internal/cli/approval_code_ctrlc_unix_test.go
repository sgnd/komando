//go:build unix

package cli

import (
	"bufio"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/sgnd/komando/internal/vault"
)

// Ctrl-C at the check question changes nothing: no secret is stored and
// the code stays off.
func TestApprovalCodeCtrlC(t *testing.T) {
	invHome(t)
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	savedIn, savedErr, savedTerm := tcl.stdin, tcl.out.Err, tcl.terminal
	tcl.stdin, tcl.out.Err, tcl.terminal = inR, errW, true
	done := make(chan struct{})
	go func() { // the person presses Ctrl-C at the question, and types nothing
		defer close(done)
		var seen strings.Builder
		r := bufio.NewReader(errR)
		for {
			s, err := r.ReadString(':')
			seen.WriteString(s)
			if strings.Contains(seen.String(), "Type the 6-digit code") {
				// the question shows once komando listens for Ctrl-C (term.ReadAnswer)
				syscall.Kill(os.Getpid(), syscall.SIGINT)
				_, _ = r.WriteTo(&seen)
				return
			}
			if err != nil {
				return
			}
		}
	}()
	_, e := invRun(t, "config", "approval-code")
	tcl.stdin, tcl.out.Err, tcl.terminal = savedIn, savedErr, savedTerm
	errW.Close()
	<-done
	inW.Close()
	inR.Close()
	errR.Close()
	if e == nil || e.Code != "CANCELLED" {
		t.Errorf("Ctrl-C: %+v", e)
	}
	if approvalCodeOn(t) {
		t.Error("turned on")
	}
	if _, err := vault.Get(approvalSecret); err != vault.ErrNotFound {
		t.Errorf("a secret was stored: %v", err)
	}
}
