package cli

import (
	"strings"
	"testing"
)

// host ssh shell --resume takes one session ID, in the form komando makes
// (52 characters of a-z and 2-7), like exec --attach. A wrong form is
// refused by the option's pattern; a right one passes the pattern and meets
// the "no shell sessions yet" answer. Neither connects.
func TestHostShellResumeIDForm(t *testing.T) {
	const notYet = "does not have yet"
	srv := startSessionServer(t, "", true)
	for _, tc := range []struct {
		name   string
		id     string
		passed bool
	}{
		{"a made ID", attachID, true},
		{"a path", "../x", false},
		{"an empty ID", "", false},
		{"one character short", attachID[1:], false},
		{"one character long", attachID + "a", false},
		{"upper case", strings.ToUpper(attachID), false},
		{"a digit outside 2-7", "1" + attachID[1:], false},
		{"a list", attachID + ",c" + attachID[1:], false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runChange(t, "host", "ssh", "shell", "dev", "--resume", tc.id)
			if errCode(err) != "USAGE" {
				t.Fatalf("got %v, want USAGE", err)
			}
			if got := strings.Contains(err.Error(), notYet); got != tc.passed {
				t.Fatalf("%q: past the pattern is %v, want %v (%v)", tc.id, got, tc.passed, err)
			}
		})
	}
	if e := srv.take(); len(e) != 0 {
		t.Fatalf("connected: %+v", e)
	}
}
