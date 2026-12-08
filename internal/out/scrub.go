package out

import (
	"encoding/json"
	"regexp"
	"strings"
)

var schemeLead = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// pairRe is a login name with a password in front of an @, in an address or a
// URL ("user:text@host", "scheme://user:text@host"); the scheme stays.
var pairRe = regexp.MustCompile(`((?:[A-Za-z][A-Za-z0-9+.-]*://)?)[^\s"'/@:` + "`" + `]+:(?:/?[^/\s"'` + "`" + `@][^\s"'` + "`" + `@]*)?@(sha256:|sha512:)?`)

// keyedRe is a password written as a key and a value ("password=text").
var keyedRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|pass)=[^\s;&"']*`)

// ScrubPairs hides in an error's text a password typed with a login name
// (user:password@host, password=text): whatever an error repeats of what was
// typed, this is the last place that keeps such a password out of it.
func ScrubPairs(s string) string {
	s = pairRe.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasSuffix(m, "sha256:") || strings.HasSuffix(m, "sha512:") {
			return m // an image reference, name:tag@sha256:digest
		}
		scheme := schemeLead.FindString(m)
		return scheme + "[hidden]@"
	})
	return keyedRe.ReplaceAllString(s, "${1}=[hidden]")
}

// scrubbed is e with ScrubPairs applied to its message, hint, suggestion and
// details; e itself is not changed.
func (e *Error) scrubbed() *Error {
	if e == nil {
		return nil
	}
	c := *e
	c.Message, c.Hint, c.Suggestion = ScrubPairs(e.Message), ScrubPairs(e.Hint), ScrubPairs(e.Suggestion)
	if e.Details != nil {
		if b, err := json.Marshal(e.Details); err == nil {
			if s := ScrubPairs(string(b)); s != string(b) {
				c.Details = json.RawMessage(s)
			}
		}
	}
	return &c
}
