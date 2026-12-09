package driver

import (
	"errors"
	"regexp"
	"strings"

	"github.com/sgnd/komando/internal/out"
)

var urlScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// secretPieces are the texts of a conn URL that a password typed in it can
// be: what stands between the first colon and the last @ of the part after
// the scheme, whole and in the pieces a slash, a query mark, an ampersand
// or a colon cuts it into. An error repeats none of them.
func secretPieces(raw string) []string {
	rest := raw[len(urlScheme.FindString(raw)):]
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return nil
	}
	_, pw, ok := strings.Cut(rest[:at], ":")
	if !ok || pw == "" {
		return nil
	}
	pieces := []string{pw}
	for _, p := range strings.FieldsFunc(pw, func(r rune) bool { return strings.ContainsRune("/?#&:@%", r) }) {
		if len(p) >= 3 {
			pieces = append(pieces, p)
		}
	}
	return pieces
}

// hideSecret takes from err the pieces of a password typed in raw: a parser
// that repeats a part of the URL it cannot read must not repeat a password.
func hideSecret(err error, raw string) error {
	pieces := secretPieces(raw)
	if err == nil || len(pieces) == 0 {
		return err
	}
	scrub := func(s string) string {
		for _, p := range pieces {
			s = strings.ReplaceAll(s, p, "[hidden]")
		}
		return s
	}
	var e *out.Error
	if errors.As(err, &e) {
		c := *e
		c.Message, c.Hint = scrub(e.Message), scrub(e.Hint)
		return &c
	}
	return errors.New(scrub(err.Error()))
}
