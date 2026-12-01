package cli

import (
	"cmp"
	"os"
	"testing"
)

// personTypes runs the rest of a test as a person at the terminal who types
// answer at the first question (stderr is kept out of the test's output).
func personTypes(t *testing.T, answer string) {
	t.Helper()
	noAgent(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.WriteString(answer + "\n")
	w.Close()
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	savedIn, savedErr, savedInteractive := tcl.stdin, tcl.out.Err, tcl.terminal
	tcl.stdin, tcl.out.Err, tcl.terminal = r, devnull, true
	t.Cleanup(func() {
		tcl.stdin, tcl.out.Err, tcl.terminal = savedIn, savedErr, savedInteractive
		r.Close()
		devnull.Close()
		resetApproval()
	})
}

// A dangerous command a person runs at the terminal asks them to type the
// name of what goes (OD-8), instead of sending them back to add
// --allow-dangerous. A wrong name (the server's) stops it.
func TestDangerousAsksAPerson(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		args         []string
		wrong        string // a name that does not let it through; the server's name when empty
	}{
		{"host ssh exec rm -r", "web1", []string{"host", "ssh", "exec", "web1", "--", "rm", "-r", "/srv/app/old"}, "not-the-server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invHome(t)
			mustRun(t, "host", "ssh", "add", "web1", "u@127.0.0.1:1") // nothing listens: the command fails after the question
			wrong := cmp.Or(tc.wrong, "web1")
			personTypes(t, wrong)
			_, e := invRun(t, tc.args...)
			if e == nil || e.Code != "POLICY_BLOCKED" || !tcl.sess.PersonSaidNo() {
				t.Fatalf("a wrong name stops it: %+v", e)
			}
			personTypes(t, tc.answer)
			if _, e = invRun(t, tc.args...); e == nil || e.Code == "POLICY_BLOCKED" {
				t.Fatalf("the typed name lets it through to the server: %+v", e)
			}
		})
	}
}
