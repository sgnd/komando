package out

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestScrubPairs(t *testing.T) {
	for in, want := range map[string]string{
		"bad deploy:PW@10.0.0.5 here":                  "bad [hidden]@10.0.0.5 here",
		"url postgres://u:p/w@db:5432/a?x=1":           "url postgres://[hidden]@db:5432/a?x=1",
		"winrm://adm:PW@10.0.0.9:5985":                 "winrm://[hidden]@10.0.0.9:5985",
		"dsn host=x;Password=PW;port=1":                "dsn host=x;Password=[hidden];port=1",
		"write user@address, or winrm://U@10.0.0.9":    "write user@address, or winrm://U@10.0.0.9",
		"postgres://app@10.0.0.5:5432/shop":            "postgres://app@10.0.0.5:5432/shop",
		"image repo:tag@sha256:abcd is gone":           "image repo:tag@sha256:abcd is gone",
		"port 22: nothing at 10.0.0.5:22 or me@x.test": "port 22: nothing at 10.0.0.5:22 or me@x.test",
		// an empty login name, an @ inside the password, a word that holds a space
		"redis://:PW@c:6379":               "redis://[hidden]@c:6379",
		"deploy:p@ss@h":                    "[hidden]@h",
		"unknown command \"deploy:p w@h\"": "unknown command \"[hidden]\"",
		"no \"redis://:PW@c:6379\" here":   "no \"[hidden]\" here",
		// a time, a drive and a short word before an @ are hidden too: with an @ they have the shape of a login name with a password
		"at 12:30@x":           "at [hidden]@x",
		"path C:\\a@b is gone": "path [hidden]@b is gone",
		"a:/pw@h":              "[hidden]@h",
		"12:34@h":              "[hidden]@h",
		// what holds no @ after a colon stays: an image digest, a quoted name with a port
		"image repo:tag@sha256:abcd": "image repo:tag@sha256:abcd",
		"no server named \"web:1\"":  "no server named \"web:1\"",
	} {
		if got := ScrubPairs(in); got != want {
			t.Errorf("ScrubPairs(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFailScrubsEveryField(t *testing.T) {
	e := &Error{Code: "USAGE", Message: "m deploy:PW@h", Hint: "h deploy:PW@h", Suggestion: "s deploy:PW@h", Details: map[string]any{"x": "deploy:PW@h"}, Exit: ExitUsage}
	got := e.scrubbed()
	b, _ := json.Marshal(got)
	if s := string(b); strings.Contains(s, "PW") {
		t.Errorf("the error keeps the password: %s", s)
	}
	if e.Message != "m deploy:PW@h" {
		t.Error("the original error was changed")
	}
}

// An error, a warning and the stop of a dry run hide the words typed on the
// command line that hold a password, whole, whatever the text around them, and
// the texts Say gave for a person too; a success is not touched.
func TestErrorsWarningsAndStopsHideTheTypedWords(t *testing.T) {
	const word = "deploy:PW1 tokB2@h" // one argument, with a space in the password
	for _, format := range []string{"text", "json"} {
		var w bytes.Buffer
		p := &Printer{Format: format, W: &w}
		p.HideInErrors(word, "PW1 tokB2", "PW1", "tokB2")
		e := Errf(ExitUsage, "USAGE", "hint "+word+" PW1", "message %s then tokB2", word).Say("said "+word, "said hint "+word)
		stderr := captureStderr(t, p, func() {
			p.Warn("warning " + word)
			p.DryRun = true
			p.WouldBlock(e)
			p.Print("x", nil, nil)
			p.Fail("x", e)
		})
		all := w.String() + stderr
		for _, secret := range []string{"PW1", "tokB2", word} {
			if strings.Contains(all, secret) {
				t.Errorf("%s: %q is in the output: %s", format, secret, all)
			}
		}
	}
	var w bytes.Buffer
	p := &Printer{Format: "json", W: &w}
	p.HideInErrors("tokB2")
	p.Print("x", map[string]string{"data": "tokB2"}, nil)
	if !strings.Contains(w.String(), "tokB2") {
		t.Error("a success was changed")
	}
}

// Blocked hands out the stop a dry run recorded with the typed words hidden:
// a command puts it in its data (would_be_blocked) and Print does not scrub data.
func TestBlockedHidesTheTypedWords(t *testing.T) {
	p := &Printer{Format: "json", DryRun: true}
	p.HideInErrors("deploy:PW1@h", "PW1")
	p.WouldBlock(Errf(ExitPolicy, "POLICY_BLOCKED", "hint deploy:PW1@h", "stopped for deploy:PW1@h PW1"))
	b, err := json.Marshal(p.Blocked())
	if err != nil || strings.Contains(string(b), "PW1") {
		t.Errorf("the stop shows the password: %s (%v)", b, err)
	}
	if p.Blocked() == nil || p.Blocked().Code != "POLICY_BLOCKED" {
		t.Errorf("blocked %+v", p.Blocked())
	}
}

// A URL typed on the command line is shown by its scheme and hosts in an
// error's message, hint and details, a URL holding & too (JSON writes it
// &); a copy that goes on into a longer URL is another URL and stays.
func TestTypedURLShownByItsOrigin(t *testing.T) {
	const typed = "https://usrQ@h.example/a?x=1&sig=tokG97"
	var w bytes.Buffer
	p := &Printer{Format: "json", W: &w}
	p.ShowInErrors(typed, "https://h.example/")
	e := Errf(ExitUsage, "USAGE", "hint "+typed, "no %s, see https://h.example/x or https://h.example/", typed)
	e.Details = map[string]any{"url": typed}
	p.Fail("x", e)
	got := w.String()
	if strings.Contains(got, "tokG97") || strings.Contains(got, "usrQ") {
		t.Errorf("the typed URL is in the answer: %s", got)
	}
	if !strings.Contains(got, "see https://h.example/x or https://h.example\"") || !strings.Contains(got, `"url":"https://h.example"`) {
		t.Errorf("the origin is not where the URL was, or a longer URL was cut: %s", got)
	}
}
