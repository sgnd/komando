package out

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var schemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// hostPortRe is one host, a name or an address in brackets, and an optional
// port: nothing a login name or a password could be written as.
var hostPortRe = regexp.MustCompile(`^(\[[0-9A-Za-z:.%_-]+\]|[^\s:/@?#;=,\[\]]+)(:[0-9]{1,5})?$`)

// SafeAddress is the part of an address an error may repeat: the scheme, if
// it has one, and the host or hosts after the last @, up to a ? or #. What
// stands before the @ is a login name, or a password typed there, and is never
// repeated. Text that has no host there to show (a login name with a password
// and no @, a text of another shape) comes back as Hidden.
func SafeAddress(s string) string {
	if s == "" {
		return ""
	}
	scheme := schemeRe.FindString(s)
	rest := s[len(scheme):]
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	auth, path := rest, ""
	if scheme != "" {
		if i := strings.Index(rest, "/"); i >= 0 {
			auth, path = rest[:i], rest[i:]
		}
	}
	for _, h := range strings.Split(auth, ",") {
		if !hostPortRe.MatchString(h) {
			return Hidden
		}
	}
	return scheme + auth + path
}

// SchemeOf is the scheme of s with its "://", or "".
func SchemeOf(s string) string { return schemeRe.FindString(s) }

// pairRe is a login name with a password in front of an @, in an address or a
// URL ("user:text@host", "scheme://:text@host"): the login name may be empty,
// the password may hold an @ (the match ends at the last @ of the word), and
// the scheme stays.
var pairRe = regexp.MustCompile("((?:[A-Za-z][A-Za-z0-9+.-]*://)?)([^\\s\"'/@:`]*):((?:/?[^/\\s\"'`][^\\s\"'`]*)?)@(sha256:|sha512:)?")

// quotedRe is a word an error shows quoted (%q).
var quotedRe = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// keyedRe is a password written as a key and a value ("password=text").
var keyedRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|pass)=[^\s;&"']*`)

var (
	timeRe   = regexp.MustCompile(`^\d{1,2}$`)
	minuteRe = regexp.MustCompile(`^\d{2}(:\d{2})?$`)
)

// isSecretPair: user:text before an @ is a login name with a password, unless it
// is a time (12:30@) or a drive (C:\dir@); every other shape is taken for one,
// "system:admin@cluster" too, because it cannot be told apart.
func isSecretPair(user, text string) bool {
	switch {
	case timeRe.MatchString(user) && minuteRe.MatchString(text):
		return false
	case len(user) == 1 && strings.ContainsAny(text[:min(1, len(text))], `\/`):
		return false
	}
	return true
}

// HoldsPairAt: s holds a login name with a password in front of an @, or a
// password written as a key and a value.
func HoldsPairAt(s string) bool {
	if keyedRe.MatchString(s) {
		return true
	}
	rest := s[len(schemeRe.FindString(s)):]
	i := strings.LastIndex(rest, "@")
	if i < 0 {
		return false
	}
	user, text, ok := strings.Cut(rest[:i], ":")
	return ok && isSecretPair(user, text)
}

// ScrubPairs hides in an error's text a password typed with a login name
// (user:password@host, password=text): a word shown quoted that holds one is
// hidden whole, and an unquoted one up to its last @. Whatever an error repeats
// of what was typed, this is the last place that keeps such a password out.
func ScrubPairs(s string) string {
	s = quotedRe.ReplaceAllStringFunc(s, func(q string) string {
		if w, err := strconv.Unquote(q); err == nil && HoldsPairAt(w) {
			return `"` + Hidden + `"`
		}
		return q
	})
	s = pairRe.ReplaceAllStringFunc(s, func(m string) string {
		g := pairRe.FindStringSubmatch(m)
		if g[4] != "" || !isSecretPair(g[2], g[3]) { // an image reference name:tag@sha256:digest, a time, a drive
			return m
		}
		return g[1] + Hidden + "@"
	})
	return keyedRe.ReplaceAllString(s, "${1}=[hidden]")
}

// scrubbed is e with ScrubPairs applied to every text of it; e itself is not
// changed.
func (e *Error) scrubbed() *Error { return e.scrubbedBy(ScrubPairs) }

// scrubbedBy is e with f applied to its message, hint, suggestion, the texts
// Say gave for a person and its details.
func (e *Error) scrubbedBy(f func(string) string) *Error {
	if e == nil {
		return nil
	}
	c := *e
	c.Message, c.Hint, c.Suggestion = f(e.Message), f(e.Hint), f(e.Suggestion)
	c.say, c.sayHint = f(e.say), f(e.sayHint)
	if e.Details != nil {
		if b, err := json.Marshal(e.Details); err == nil {
			if s := f(string(b)); s != string(b) {
				c.Details = json.RawMessage(s)
			}
		}
	}
	return &c
}

// HideInErrors makes the printer hide the words (the arguments of the command
// line that hold a login name with a password, whole) wherever an error, a
// warning or a stop of a dry run repeats them, whatever the text around them.
// It replaces the words of an earlier call; the output of a command that
// succeeded is not touched.
func (p *Printer) HideInErrors(words ...string) {
	p.errHide = slices.Clone(words)
	slices.SortFunc(p.errHide, func(a, b string) int { return len(b) - len(a) })
}

// scrubText is s as an error, a warning or a stop may show it.
func (p *Printer) scrubText(s string) string {
	for _, w := range p.errHide {
		if w != "" {
			s = strings.ReplaceAll(s, w, Hidden)
		}
	}
	return ScrubPairs(s)
}

// scrubErr is e with scrubText applied to every text of it.
func (p *Printer) scrubErr(e *Error) *Error { return e.scrubbedBy(p.scrubText) }
