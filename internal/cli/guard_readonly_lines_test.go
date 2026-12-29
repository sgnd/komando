package cli

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Wrapper lines that --read-only reads: each pins how a wrapper's
// options, values and words are stepped over before its command.
func TestGuardReadOnlyWrapperLines(t *testing.T) {
	cases := []struct {
		line string
		deny bool
	}{
		// an option with its value attached, alone or in a group
		{`nice -n5 ls`, false},
		{`sudo -nu root ls`, false},
		{`sudo -nq ls`, true},
		// an option's value is not the command
		{`nice -n 5 ls`, false},
		{`nice --adjustment 5 ls`, false},
		{`sudo -u root ls`, false},
		{`sudo -n=u ls rm`, false},
		// -- ends the options; an unknown option is refused
		{`sudo -- ls`, false},
		{`nice --foo ls`, true},
		// settings and words before the command
		{`timeout dir=1 5 ls`, false},
		{`env PATH=/tmp ls`, true},
		{`timeout 5 ls`, false},
		{`timeout abc ls`, true},
	}
	for _, c := range cases {
		if w := readOnlyViolation(c.line); (w != "") != c.deny {
			t.Errorf("%s: want refused=%v, got %q", c.line, c.deny, w)
		}
	}
}

// Lines where xargs, echo and printf hand words to another program:
// the guard reads the line that program runs.
func TestGuardFedProgramLines(t *testing.T) {
	home, _ := guardLineHome(t)
	run := filepath.Join(home, "Library", "Application Support", "komando", "run")
	cases := []struct {
		line   string
		deny   bool
		reason string // a part of the refusal, when it matters
	}{
		// xargs: names split at blanks, and at line ends with -0
		{`echo ~/.netrc | xargs cat`, true, ""},
		{`echo ~/.netrc x | xargs cat`, true, ""},
		{"echo " + run + "/x | xargs -0 cat", true, ""},
		// printf and echo text the guard cannot read
		{`printf -- ~/.bashrc | xargs rm`, true, "gives its program values"},
		{`printf 'a%' | xargs echo`, true, "gives its program values"},
		{`echo 'a\' | xargs echo`, true, "gives its program values"},
	}
	for _, c := range cases {
		if runtime.GOOS != "darwin" && strings.Contains(c.line, "Application Support") {
			// macOS only: komando's run folder sits under Library/Application Support on macOS alone
			continue
		}
		d := checkTool(tcl, "Bash", map[string]any{"command": c.line}, home, home)
		if d.Deny != c.deny || c.reason != "" && !strings.Contains(d.Reason, c.reason) {
			t.Errorf("%s: want deny=%v %q, got deny=%v %q", c.line, c.deny, c.reason, d.Deny, d.Reason)
		}
	}
}
