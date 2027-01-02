//go:build darwin || linux

package term

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// atLabel runs once, when the question's label is written: the moment a
// person sees it and may start to type.
type atLabel struct{ run func() }

func (w *atLabel) Write(b []byte) (int, error) {
	if w.run != nil {
		w.run()
		w.run = nil
	}
	return len(b), nil
}

// The terminal shows nothing of a hidden answer from the moment the label
// shows, an answer that shows keeps the echo, and both leave echo on.
func TestReadAnswerEchoWhenTheLabelShows(t *testing.T) {
	for _, hidden := range []bool{true, false} {
		master, tty, err := openPTY()
		if err != nil {
			t.Fatal(err)
		}
		defer master.Close()
		defer tty.Close()
		echo := func() bool {
			tm, err := unix.IoctlGetTermios(int(tty.Fd()), ioctlGetTermios)
			if err != nil {
				t.Fatal(err)
			}
			return tm.Lflag&unix.ECHO != 0
		}
		saved := os.Stdin
		os.Stdin = tty
		defer func() { os.Stdin = saved }()
		var atShow, interrupted bool
		label := &atLabel{run: func() {
			atShow = echo()
			if _, err := master.WriteString("typed\n"); err != nil {
				t.Error(err)
			}
		}}
		got, err := ReadAnswer(tty, label, &interrupted, "Password: ", hidden)
		if err != nil || got != "typed" && got != "typed\n" {
			t.Fatalf("hidden %v: answer %q, %v", hidden, got, err)
		}
		if atShow == hidden {
			t.Errorf("hidden %v: echo is %v when the label shows", hidden, atShow)
		}
		if !echo() {
			t.Errorf("hidden %v: echo stays off after the answer", hidden)
		}
	}
}
