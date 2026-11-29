package policy

import "testing"

// The tests in this file kill mutants that mutation testing (make mutation,
// docs/design/mutation-testing.md) found alive in policy.go.

func TestNormalizeLinesAndQuotes(t *testing.T) {
	for _, c := range []struct{ in, want, why string }{
		{"a\n\nb", "a ; b", "a blank line adds no separator"},
		{"\n\na\nb", "a ; b", "leading blank lines add nothing"},
		{"a\r\nb", "a ; b", "CRLF is a line break"},
		{`rm "/"`, "rm /", "a wholly double-quoted word loses its quotes"},
		{`rm '/'`, "rm /", "a wholly single-quoted word loses its quotes"},
		{`echo "a"b"`, `echo "a"b"`, "a quote inside is not a whole-word quote"},
		{`echo 'a'b'`, `echo 'a'b'`, "a quote inside is not a whole-word quote"},
		{`echo "a'b"`, `echo a'b`, "the other quote inside is fine"},
		{`echo "` + `x`, `echo "x`, "an unmatched quote stays"},
		{`echo " x`, `echo " x`, "a quote that does not end the word stays"},
		{`echo "" x`, `echo  x`, "an empty quoted word is an empty word"},
		{`echo "`, `echo "`, "one quote character is not a quoted word"},
	} {
		if got := Normalize(c.in); got != c.want {
			t.Errorf("Normalize(%q) = %q, want %q (%s)", c.in, got, c.want, c.why)
		}
	}
}

func TestPatternOfARule(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules() {
		switch r.ID {
		case "db-drop-user":
			if got := Pattern(r); got != dbDropUser {
				t.Errorf("Pattern(db-drop-user) = %q, want %q", got, dbDropUser)
			}
			seen[r.ID] = true
		case "rm-files":
			if got := Pattern(r); got != "" {
				t.Errorf("Pattern(rm-files) = %q, want none: it reads words, not text", got)
			}
			seen[r.ID] = true
		}
	}
	if len(seen) != 2 {
		t.Errorf("rules seen %v, want db-drop-user and rm-files", seen)
	}
	if got := Pattern(Rule{}); got != "" {
		t.Errorf("Pattern of an empty rule = %q", got)
	}
}
