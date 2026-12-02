package cli

import (
	"runtime"
	"testing"
)

// The line komando prints as a command runs, and the review, write the
// person's home folder as ~ (F5 of the person end-to-end report, 2026-12-02):
// a long path is not shown whole and cut in the middle of a word.
func TestCommandLineShowsTheHomeFolderAsTilde(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows home folder has backslashes")
	}
	t.Setenv("HOME", "/home/someone")
	got := screenShown([]string{"host", "ssh", "add", "web1", "u@h", "--identity=/home/someone/.ssh/id_web", "--notes=/home/someone/a b", "--pool=/home/someone", "--x=/home/someone2/k", "/home/someone/f"})
	want := "host ssh add web1 u@h --identity=~/.ssh/id_web '--notes=/home/someone/a b' --pool=~ --x=/home/someone2/k ~/f"
	if got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	// the words that run are the ones given: only the picture changes
	words := []string{"host", "ssh", "add", "--identity=/home/someone/.ssh/id_web"}
	_ = screenShown(words)
	if words[3] != "--identity=/home/someone/.ssh/id_web" {
		t.Errorf("the words were changed: %q", words)
	}
}
