package out

import (
	"bytes"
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

// SafeOrigin is the part of a URL an error or a record may repeat: its scheme
// and its hosts, without what stands before the last @ (a login name, or a
// password url.Parse reads as a port and a path), the path, the query and the
// fragment. The path goes too: a web hook's or a bot's token is written there,
// and the scheme and the hosts already say what the URL is. A URL with no host
// (a file: sqlite:///var/app.db) is its scheme; text with no scheme, or a host
// part it cannot read, is SafeAddress's.
func SafeOrigin(s string) string {
	scheme := schemeRe.FindString(s)
	if scheme == "" {
		return SafeAddress(s)
	}
	rest := s[len(scheme):]
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if rest == "" {
		return scheme
	}
	for _, h := range strings.Split(rest, ",") {
		if !hostPortRe.MatchString(h) {
			return Hidden
		}
	}
	return scheme + rest
}

// ShownWord is a word an error repeats (a name, a target): the word itself,
// Hidden when it holds a login name with a password, and the scheme and hosts
// (SafeOrigin) of a URL with a login name, a path, a query or a fragment, typed
// where a name goes.
func ShownWord(s string) string {
	if HoldsPairAt(s) {
		return Hidden
	}
	if scheme := schemeRe.FindString(s); scheme != "" && strings.ContainsAny(s[len(scheme):], "@/?#") {
		return SafeOrigin(s)
	}
	return s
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
	_, _, ok := strings.Cut(rest[:i], ":")
	return ok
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
		if g[4] != "" { // an image reference name:tag@sha256:digest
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
			if s := detailsMapped(b, f); s != string(b) {
				c.Details = json.RawMessage(s)
			}
		}
	}
	return &c
}

// detailsMapped is the JSON b with f applied to each text in it, keys too, as
// decoded (a URL's & is \u0026 in JSON's text), and f on the whole text for
// a document that does not decode.
func detailsMapped(b []byte, f func(string) string) string {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return f(string(b))
	}
	var walk func(any) any
	walk = func(x any) any {
		switch x := x.(type) {
		case string:
			return f(x)
		case []any:
			for i, e := range x {
				x[i] = walk(e)
			}
		case map[string]any:
			res := make(map[string]any, len(x))
			for k, e := range x {
				res[f(k)] = walk(e)
			}
			return res
		}
		return x
	}
	nb, err := json.Marshal(walk(v))
	if err != nil {
		return f(string(b))
	}
	if string(nb) == string(b) {
		return string(b)
	}
	return string(nb)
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

// HideMoreInErrors is HideInErrors for words found while the command runs (a
// code a person typed at a login question): it adds them to the words already
// given and keeps the longest first. Words of fewer than MinHidden characters
// are not hidden: they would be cut out of every text that holds the same few
// characters, and a guess finds them anyway.
func (p *Printer) HideMoreInErrors(words ...string) {
	for _, w := range words {
		if len(w) >= MinHidden && !slices.Contains(p.errHide, w) {
			p.errHide = append(p.errHide, w)
		}
	}
	slices.SortFunc(p.errHide, func(a, b string) int { return len(b) - len(a) })
}

// MinHidden is the shortest word HideMoreInErrors hides.
const MinHidden = 4

// ShowInErrors makes the printer show each of the words (URLs of the command
// line with a login name, a path or a query) by its scheme and hosts
// (ShownWord) wherever an error, a warning or a stop of a dry run repeats it,
// whatever the code that wrote the text. It replaces the words of an earlier
// call; the output of a command that succeeded is not touched.
func (p *Printer) ShowInErrors(words ...string) {
	p.errShow = nil
	for _, w := range words {
		if s := ShownWord(w); s != w {
			p.errShow = append(p.errShow, [2]string{w, s})
			// the same word read as a file path: filepath.Clean writes :// as :/
			if c := strings.Replace(w, "://", ":/", 1); c != w {
				p.errShow = append(p.errShow, [2]string{c, s})
			}
		}
	}
	slices.SortFunc(p.errShow, func(a, b [2]string) int { return len(b[0]) - len(a[0]) })
}

// ShowTyped is s with the words ShowInErrors was given shown by their scheme
// and hosts: for a record that keeps what a command was given.
func (p *Printer) ShowTyped(s string) string {
	for _, w := range p.errShow {
		s = replaceWord(s, w[0], w[1])
	}
	return s
}

// replaceWord is s with each copy of w that ends there (at the end of s, or
// before a character no URL goes on with: a space, a quote, a bracket) given
// as by: https://host/ in https://host/x is part of another URL and stays.
func replaceWord(s, w, by string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, w)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		end := i + len(w)
		b.WriteString(s[:i])
		if end == len(s) || !urlGoesOn(s[end]) {
			b.WriteString(by)
		} else {
			b.WriteString(w)
		}
		s = s[end:]
	}
}

// urlGoesOn: a URL may go on with c (RFC 3986's unreserved, delimiter and
// percent characters, without the ones a text puts after a URL: ' ( ) , ; :
// and !, as in "open URL: no such file").
func urlGoesOn(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-._~/?#[@$&*+=%", c) >= 0
}

// ScrubText is s as an error, a warning, a stop or an audit text may show it:
// the words HideInErrors was given and every login name with a password hidden.
func (p *Printer) ScrubText(s string) string { return p.scrubText(s) }

// scrubText is s as an error, a warning or a stop may show it.
func (p *Printer) scrubText(s string) string {
	// the typed URLs first: a pair word's pieces (a login name read as a
	// password after --from=) would cut them before they are found whole
	s = p.ShowTyped(s)
	for _, w := range p.errHide {
		if w != "" {
			s = strings.ReplaceAll(s, w, Hidden)
		}
	}
	return ScrubPairs(s)
}

// scrubErr is e with scrubText applied to every text of it.
func (p *Printer) scrubErr(e *Error) *Error { return e.scrubbedBy(p.scrubText) }
