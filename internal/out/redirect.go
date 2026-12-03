package out

import (
	"bytes"
	"regexp"
	"strings"
)

// refusedText is the wording of a refused redirect (transport.DowngradeError).
const refusedText = "refusing a redirect from https"

// refusedURL is the URL net/http names in the error of a refused redirect
// (`Get "URL": refusing a redirect from https ...`), as text and inside a
// JSON string (`\"URL\"`): its scheme and host, then the rest.
var refusedURL = regexp.MustCompile(`(\\?")(https?://[^/"\\?#\s]+)[^"\\\s]*(\\?": ` + refusedText + `)`)

// HideRedirectText cuts each URL in a refused redirect's error to its
// scheme and host: the request it names may be a redirect's target that the
// server chose (an https hop with a signed query, on its way to plain
// http). It runs where any text becomes output or a stored record
// (Redact, redactJSON, Stored), so an error flattened to a string, a
// joined error or a field of the data is covered alike. Other text comes
// back as it is.
func HideRedirectText(s string) string {
	if !strings.Contains(s, refusedText) {
		return s
	}
	return refusedURL.ReplaceAllString(s, "$1$2$3")
}

// hideRedirectJSON is HideRedirectText for a JSON document.
func hideRedirectJSON(b []byte) []byte {
	if !bytes.Contains(b, []byte(refusedText)) {
		return b
	}
	return []byte(HideRedirectText(string(b)))
}
