package sshx

import (
	"strings"
	"testing"
)

// withSudoHint picks the stream that holds sudo's words: stderr, or with a
// terminal (pty) stdout and stderr together.
func TestWithSudoHintStream(t *testing.T) {
	const refused = "sudo: a password is required\n"
	cases := []struct {
		name           string
		pty            bool
		stdout, stderr string
		wantHint       bool
	}{
		{"stderr, no terminal", false, "", refused, true},
		{"stdout only, no terminal", false, refused, "", false},
		{"stdout, terminal", true, refused, "", true},
		{"stderr, terminal", true, "", refused, true},
		{"nothing refused, terminal", true, "ok\n", "", false},
	}
	for _, c := range cases {
		got := withSudoHint(nil, 1, c.pty, c.stdout, c.stderr)
		if has := strings.Contains(got, "[komando] hint: "); has != c.wantHint {
			t.Errorf("%s: hint=%v, want %v: %q", c.name, has, c.wantHint, got)
		}
		if !strings.HasPrefix(got, c.stderr) {
			t.Errorf("%s: stderr lost: %q", c.name, got)
		}
	}
	if got := withSudoHint(nil, 0, true, refused, ""); got != "" {
		t.Errorf("exit 0 got a hint: %q", got)
	}
}
