package cli

import (
	"slices"
	"strings"
	"testing"
)

// The window's words: a deny-rule reason whose ids and reasons differ in
// number is shown whole; the same reason is listed once; a skipped check
// with no name of its own still has one, listed once; a text with no
// parts is shown as it came; no agent, no "Asked by"; what runs and its
// body are a blank line apart; and the words after the flags stay words.
func TestApprovalWords(t *testing.T) {
	t.Run("risk words", func(t *testing.T) {
		for r, want := range map[string][]string{
			"[rm-root,mkfs] deletes everything":                                     {"[rm-root,mkfs] deletes everything"},
			"[rm-root,rm-cd-root] deletes the root folder; deletes the root folder": {"Deletes the root folder (rm -rf)"},
		} {
			if got := riskWords(r, "en"); !slices.Equal(got, want) {
				t.Errorf("riskWords(%q) = %q, want %q", r, got, want)
			}
		}
		for s, want := range map[string]string{"": "", "émoi": "Émoi", "x": "X"} {
			if got := capitalise(s); got != want {
				t.Errorf("capitalise(%q) = %q, want %q", s, got, want)
			}
		}
	})

	t.Run("skips", func(t *testing.T) {
		for _, c := range []struct {
			flags []string
			want  string
		}{
			{[]string{"--unknown-flag"}, "a safety check"},
			{[]string{"--one", "--two"}, "a safety check"},
			{[]string{"--allow-dangerous", "--allow-dangerous"}, "the dangerous-command check"},
		} {
			v := testView("Codex", c.flags, "", nil, "komando host ssh exec web -- uptime", "")
			if got := v.skips(); got != c.want || !slices.Contains(strings.Split(v.info(), "\n"), "Skips: "+c.want) {
				t.Errorf("flags %q: skips %q, info %q; want %q", c.flags, got, v.info(), c.want)
			}
		}
	})

	t.Run("a text with no parts", func(t *testing.T) {
		v := approvalView{raw: "komando: show the key of db1\n", Lang: "en"}
		if got := v.details(); got != "komando: show the key of db1" {
			t.Errorf("details %q, want the text alone", got)
		}
	})

	t.Run("no agent", func(t *testing.T) {
		v := testView("", nil, "", nil, "komando host ssh exec web -- uptime", "")
		if strings.Contains(v.info(), "Asked by") {
			t.Errorf("info %q names no one as asking", v.info())
		}
	})

	t.Run("command and body", func(t *testing.T) {
		v := testView("Codex", nil, "", nil, "komando host ssh exec web -- uptime", "It also sends a note")
		if got, want := v.shown(), "Command: uptime\n\nIt also sends a note"; got != want {
			t.Errorf("shown %q, want %q", got, want)
		}
	})

	t.Run("words after the flags", func(t *testing.T) {
		v := testView("Codex", nil, "", nil, "komando host ssh exec web --sudo extra word -- id", "")
		if got, want := v.optionLine(), "Options: --sudo, extra, word"; got != want {
			t.Errorf("options %q, want %q", got, want)
		}
	})
}
