package out

import (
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
