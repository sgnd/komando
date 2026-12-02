package out

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// seeChars are the characters a value hidden on a line a person approves
// never takes with it.
const seeTestChars = " \t\n;&|<>(){}`$'\""

// stripMarkers replaces each marker komando writes for a hidden value with
// a NUL, so a marker's own blank is not counted and a word cannot match
// across it.
func stripMarkers(s string) string { return markerRe.ReplaceAllString(s, "\x00") }

// For generated words, a line a person approves keeps every listed
// character, in order, and every word that follows a shell operator or a
// line break (of a NAME=value word, the name and its =), whatever the
// patterns would hide.
func TestShownTextKeepsWhatRuns(t *testing.T) {
	r := rand.New(rand.NewPCG(4, 1101))
	pieces := []string{"a", "b", "x", "rm", "-rf", "/data", "1", "=", ":", "-", ".", "@", "/",
		"--password=", "--password", "--token ", "PGPASSWORD=", "token=", "secret: ", "password ", "pass=",
		"$6$abcdefgh", "x://u:", "@h", "PASSWORD ", "$$", "-----BEGIN PRIVATE KEY-----", "requirepass ", "user x >",
		"Bearer ", "abcdefghijklmnop"}
	for _, c := range seeTestChars {
		pieces = append(pieces, string(c))
	}
	for range 20000 {
		var b strings.Builder
		for range 1 + r.IntN(12) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		raw := b.String()
		checkShown(t, raw, ShownText(raw))
	}
}

func checkShown(t *testing.T, raw, shown string) {
	t.Helper()
	s := stripMarkers(shown)
	keep := func(x string) string {
		return strings.Map(func(r rune) rune {
			if strings.ContainsRune(seeTestChars, r) {
				return r
			}
			return -1
		}, x)
	}
	if keep(raw) != keep(s) {
		t.Fatalf("ShownText(%q) = %q: the listed characters differ", raw, shown)
	}
	pos := 0
	for i := 0; i < len(raw); i++ {
		if !strings.ContainsRune(";&|<>(){}`$\n", rune(raw[i])) {
			continue
		}
		j := i + 1
		for j < len(raw) && (raw[j] == ' ' || raw[j] == '\t') {
			j++
		}
		for j < len(raw) && !strings.ContainsRune(seeTestChars, rune(raw[j])) {
			j++
			if raw[j-1] == '=' {
				break // NAME=value: the value may be hidden, the name stays
			}
		}
		want := raw[i:j]
		k := strings.Index(s[pos:], want)
		if k < 0 {
			t.Fatalf("ShownText(%q) = %q: %q (an operator and the word after it) is not shown", raw, shown, want)
		}
		pos += k + 1
	}
}

// The inputs of the audit reads, by name: what runs stays on the line.
func TestShownTextNamedCases(t *testing.T) {
	for _, c := range []struct{ raw, want string }{
		{"PGPASSWORD=x; rm -rf /data", "PGPASSWORD=[hidden]; rm -rf /data"},
		{"PGPASSWORD=|rm -rf /data", "PGPASSWORD=|rm -rf /data"},
		{"PGPASSWORD=`rm${IFS}-rf${IFS}/data`", "PGPASSWORD=`rm${IFS}-rf${IFS}/data`"},
		{"echo $6$abcdefgh;rm${IFS}-rf${IFS}/data", "echo $6$abcdefgh;rm${IFS}-rf${IFS}/data"},
		{"echo x://u:p;cd;rm${IFS}-rf${IFS}*;:@h", "echo x://u:[hidden];cd;rm${IFS}-rf${IFS}*;:@h"},
		{"echo PASSWORD $$x ; rm -rf /data ; echo $$", "echo PASSWORD $$x ; rm -rf /data ; echo $$"},
		{`echo PASSWORD "$(rm -rf /data)"`, `echo PASSWORD "$(rm -rf /data)"`},
		{"echo -----BEGIN PRIVATE KEY----- ; rm -rf /data", "echo [hidden: private key] PRIVATE KEY----- ; rm -rf /data"},
		{`requirepass "$(rm -rf /data)"`, `requirepass "$(rm -rf /data)"`},
		{"user x >$(rm${IFS}-rf${IFS}/data)", "user x >$(rm${IFS}-rf${IFS}/data)"},
		{"if (true --password=x) then (rm -rf /data) fi", "if (true --password=[hidden]) then (rm -rf /data) fi"},
		{"--password-command=rm -rf /data", "--password-command=rm -rf /data"},
		{"restic '--password-command=rm -rf /data' snapshots", "restic '--password-command=rm -rf /data' snapshots"},
		{"--password=pa ss", "--password=[hidden] ss"},
		{"PGPASSWORD='s3cret' psql", "PGPASSWORD='[hidden]' psql"},
		{"mysql --password=s3cret-x app", "mysql --password=[hidden] app"},
		{"plain words", "plain words"},
	} {
		if got := ShownText(c.raw); got != c.want {
			t.Errorf("ShownText(%q) = %q, want %q", c.raw, got, c.want)
		}
		checkShown(t, c.raw, ShownText(c.raw))
	}
	// no next-word hiding on a line a person approves
	if got := ShownWords([]string{"dropdb", "--password", "prod"}); strings.Join(got, " ") != "dropdb --password prod" {
		t.Errorf("ShownWords hides the word after --password: %q", got)
	}
}
