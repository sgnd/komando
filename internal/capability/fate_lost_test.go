package capability

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestGoneHasLostAndChangelog: every removed command in fate.go says what it
// loses, or "none", and the CHANGELOG names the command. fate.go is the one
// place that holds the losses (audit 2026-12-02, root cause 9): a removed
// command with an empty Lost text is a loss nobody wrote down, and a command
// the CHANGELOG never names is a removal no release note announced.
func TestGoneHasLostAndChangelog(t *testing.T) {
	log, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range Gones() {
		if strings.TrimSpace(g.Lost) == "" {
			t.Errorf("%s: Lost is empty: write what the removal loses, or %q", g.Today, LostNone)
		}
		words := strings.Split(g.Today, ".")
		// the command as a code span: `login`, `komando login SERVER`, `host ca revoke`
		re := regexp.MustCompile("`(?:komando )?" + regexp.QuoteMeta(strings.Join(words, " ")) + "[` ]")
		if !re.Match(log) {
			t.Errorf("%s: CHANGELOG.md never names `%s` in a code span", g.Today, strings.Join(words, " "))
		}
	}
}
