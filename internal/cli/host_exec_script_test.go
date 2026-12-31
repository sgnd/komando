package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The stop for a script names the line the rule matched: the line of the
// command itself, not of the first line that mentions its words, and never
// the text of the line.
func TestRuleLineNamesTheMatchedLine(t *testing.T) {
	for _, c := range []struct {
		name, text, id, want string
	}{
		{"one line", "rm -f /srv/app/a", "rm-files", ""},
		{"the third line", "#!/bin/sh\nset -e\nrm -f /srv/app/a\necho done\n", "rm-files", " (line 3)"},
		{"the first of two", "uptime\nrm -f /srv/a\nrm -f /srv/b\n", "rm-files", " (line 2)"},
		{"a comment before it", "# rm -f is below\nuptime\nrm -f /srv/a\n", "rm-files", " (line 3)"},
		{"a rule that does not match", "uptime\ndf -h\n", "rm-files", ""},
	} {
		if got := ruleLine(c.text, c.id, nil); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if got := ruleLine("uptime\necho a-b\n", "custom-x", []string{"a-b"}); got != "" {
		t.Errorf("another custom rule's ID gave %q", got)
	}
}

// A person at a terminal confirms a script that deletes files by typing the
// server's name, as for a command; another answer runs nothing. dev is
// protected, so its own question comes after it.
func TestScriptIsConfirmedByTheServerName(t *testing.T) {
	for _, c := range []struct {
		answer string
		runs   bool
	}{{"dev\ny\n", true}, {"yes\n", false}} {
		srv := startSessionServer(t, "done\n", true)
		file := filepath.Join(t.TempDir(), "clean.sh")
		if err := os.WriteFile(file, []byte("set -e\nrm -f /srv/app/old.log\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		typesAnswers(t, c.answer)
		var err error
		said := captureOutput(t, func() error {
			err = runRoot(t, "host", "ssh", "exec", "dev", "--script", file)
			return err
		})
		if ran := slices.Contains(srv.kinds(), "start"); ran != c.runs || (err == nil) != c.runs {
			t.Errorf("answer %q: ran %v, error %v; want ran %v\n%s", c.answer, ran, err, c.runs, said)
		}
		for _, want := range []string{"This deletes files (line 2).", "Type the name dev to continue: "} {
			if !strings.Contains(said, want) {
				t.Errorf("answer %q: the question lacks %q:\n%s", c.answer, want, said)
			}
		}
	}
}

// A script that matches several rules is asked about once, with every reason
// and its line.
func TestScriptQuestionNamesEveryReason(t *testing.T) {
	startSessionServer(t, "done\n", true)
	file := filepath.Join(t.TempDir(), "clean.sh")
	if err := os.WriteFile(file, []byte("set -e\nrm -f /srv/app/old.log\nuptime\nreboot\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	typesAnswers(t, "no\n")
	said := captureOutput(t, func() error { return runRoot(t, "host", "ssh", "exec", "dev", "--script", file) })
	for _, want := range []string{"deletes files (line 2)", "reboots the server (line 4)"} {
		if !strings.Contains(said, want) {
			t.Errorf("the question lacks %q:\n%s", want, said)
		}
	}
	if n := strings.Count(said, "to continue: "); n != 1 {
		t.Errorf("%d questions, want one:\n%s", n, said)
	}
}

// With --stdin-file one answer covers the input and the command, so the one
// question holds the reasons of both.
func TestInputQuestionNamesTheCommandToo(t *testing.T) {
	startSessionServer(t, "done\n", true)
	file := filepath.Join(t.TempDir(), "input.sh")
	if err := os.WriteFile(file, []byte("set -e\nrm -f /srv/app/old.log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	typesAnswers(t, "dev\ny\n")
	said := captureOutput(t, func() error {
		return runRoot(t, "host", "ssh", "exec", "dev", "--stdin-file", file, "-c", "sh -s; reboot")
	})
	for _, want := range []string{"deletes files (line 2)", "the command itself ", "reboots the server"} {
		if !strings.Contains(said, want) {
			t.Errorf("the question lacks %q:\n%s", want, said)
		}
	}
	if n := strings.Count(said, "to continue: "); n != 1 {
		t.Errorf("%d questions, want one:\n%s", n, said)
	}
}
