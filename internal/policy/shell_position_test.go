package policy

import "testing"

// A word's Start and End place it in the text Lex read: that slice read
// again is the same one word. Words inside ` ` have no place (-1).
func TestTokensKnowTheirPlace(t *testing.T) {
	for _, s := range []string{
		`X_TOKEN=1; rm -rf /data`,
		`PGPASSWORD='Xy7&Qw9' psql -c "drop table t"`,
		`cd /srv && TOKEN=1 ./deploy.sh; rm -rf /data | tee x 2>err`,
		`echo $(cat /run/pw) "a b"'c'd\ e`,
		"cat <<EOF\n$(id) body\nEOF\necho done",
		"a=$'x\\ty' b",
	} {
		lines, bad := Lex(s)
		if bad != "" {
			t.Fatalf("%q: %s", s, bad)
		}
		for _, line := range lines {
			for _, tok := range line {
				if tok.Op || tok.Start < 0 {
					continue
				}
				again, _ := Lex(s[tok.Start:tok.End])
				if len(again) == 0 || len(again[0]) != 1 || again[0][0].Text != tok.Text {
					t.Errorf("%q: word %q at %d:%d reads again as %+v", s, tok.Text, tok.Start, tok.End, again)
				}
			}
		}
	}
	lines, _ := Lex("echo `id -u`")
	for _, line := range lines[1:] {
		for _, tok := range line {
			if tok.Start != -1 || tok.End != -1 {
				t.Errorf("a word in ` `: %+v", tok)
			}
		}
	}
}
