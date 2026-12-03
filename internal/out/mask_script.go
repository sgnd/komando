package out

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/sgnd/komando/internal/policy"
)

// A stored or sent copy of a command has two duties: it keeps no secret,
// and it says what ran. A word that is an argument of a program is one
// value, so a secret in it is hidden to the end of the word (maskWord). A
// script, a word a shell will run (the line of exec, the word after sh -c
// as the policy finds it), is read with the shell's grammar instead
// (policy.Lex): each of its words is masked as one value, in place, and
// its operators and the commands after them stay. komando does not guess
// where a value ends.

// scriptDepth is how many scripts inside scripts (sh -c 'sh -c "..."')
// MaskScript reads; a deeper one is hidden whole with ScriptHidden.
const scriptDepth = 3

// ScriptHidden stands in a stored or sent copy for a script of n bytes
// that komando hid whole: one it could not read with the shell's grammar
// (an unclosed quote, another shell's language, a script too deep), and
// that holds what looks like a secret. It differs from Hidden, which
// stands for a value: a reader of the log can tell that commands ran
// there.
func ScriptHidden(n int) string { return fmt.Sprintf("[hidden: a script of %d bytes]", n) }

// MaskScript is the copy komando stores or sends of a shell script it or
// the server runs: the single word of exec, the line of -c, a snippet's
// line. Each word of it is masked as one value (maskWord), the word after
// a secret option (--password VALUE) is Hidden, and a script handed on
// (sh -c '...') is masked the same way inside its quotes. Operators and
// the commands they join stay, so the copy says what ran. A script
// komando cannot read is kept as it is when nothing in it looks like a
// secret, and else hidden whole (HideScript).
func MaskScript(s string) string { return maskScript(s, 0) }

// HideScript is the copy of a script komando has no reader for (a
// PowerShell script): kept as it is when nothing in it looks like a
// secret (holdsSecret), else ScriptHidden. It never keeps part of one.
func HideScript(s string) string {
	if holdsSecret(s) {
		return ScriptHidden(len(s))
	}
	return s
}

// span is one word of a script and what the copy holds in its place.
type span struct {
	start, end int
	text       string
}

func maskScript(s string, depth int) string {
	lines, bad := policy.Lex(s)
	handed, ok := policy.HandedText(s)
	if bad != "" || !ok || depth > scriptDepth {
		return HideScript(s)
	}
	var cuts []span
	for _, line := range lines {
		for i, t := range line {
			if t.Op {
				continue
			}
			if t.Body != "" && holdsSecret(t.Body) {
				return ScriptHidden(len(s)) // a here-document's text has no place of its own
			}
			m, changed := maskToken(s, line, i, handed, depth)
			if !changed {
				continue
			}
			if t.Start < 0 {
				return ScriptHidden(len(s)) // inside ` `: no place in s to put it
			}
			cuts = append(cuts, span{t.Start, t.End, m})
		}
	}
	sort.SliceStable(cuts, func(i, j int) bool { return cuts[i].start < cuts[j].start })
	var b strings.Builder
	at := 0
	for _, c := range cuts {
		if c.start < at {
			continue // inside a word already replaced
		}
		b.WriteString(s[at:c.start])
		b.WriteString(c.text)
		at = c.end
	}
	b.WriteString(s[at:])
	return MaskSecrets(b.String()) // comments, which the reader leaves out
}

// maskToken is what the copy holds for word i of line, read from s, and
// whether that differs from the word as written. A word that holds a
// substitution ($( ), ` `) is kept: the substitution's own line is masked.
func maskToken(s string, line []policy.Token, i int, handed []string, depth int) (string, bool) {
	t := line[i]
	if strings.Contains(t.Text, policy.Sub) {
		return "", false
	}
	if i > 0 && !line[i-1].Op && secretOption(line[i-1].Text) && t.Text != "" && t.Text != "--" {
		return Hidden, true // --password VALUE
	}
	if slices.Contains(handed, t.Text) {
		inner := maskScript(t.Text, depth+1)
		return ShellWord(inner), inner != t.Text
	}
	m := maskWord(t.Text)
	if m == t.Text {
		return "", false
	}
	// NAME=[hidden] reads as the setting it was
	if name, _, ok := strings.Cut(t.Text, "="); ok && m == name+"="+Hidden && strings.HasPrefix(s[max(t.Start, 0):], name+"=") {
		return name + "=" + Hidden, true
	}
	return ShellWord(m), true
}

// maskWord is one word of an argument vector masked as one value.
func maskWord(w string) string { return MaskSecrets(maskWordValues(w)) }

// MaskArgs is MaskWords with the words a shell runs as scripts named by
// the caller too (script[i]): komando's own -c line and the single word
// after --, which no shell in the words hands on.
func MaskArgs(words []string, script map[int]bool) []string {
	script = maps.Clone(script)
	if script == nil {
		script = map[int]bool{}
	}
	for i := range handedWords(words) {
		script[i] = true
	}
	masked := make([]string, len(words))
	for i, w := range words {
		switch {
		case i > 0 && secretOption(words[i-1]) && w != "" && w != "--":
			masked[i] = Hidden // --password VALUE: the next word is the value
		case script[i]:
			masked[i] = maskScript(w, 1)
		default:
			masked[i] = maskWord(w)
		}
	}
	hideSplitKeys(words, masked)
	return masked
}

// handedWords are the words of an argument vector that a program in it
// hands to a shell as a script (sh -c 'X', bash -lc 'X', ssh host 'X',
// eval 'X'), as the policy finds them (policy.HandedText).
func handedWords(words []string) map[int]bool {
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = ShellWord(w)
	}
	texts, _ := policy.HandedText(strings.Join(q, " "))
	found := map[int]bool{}
	for i, w := range words {
		if w != "" && slices.Contains(texts, w) {
			found[i] = true
		}
	}
	return found
}

// holdsSecret says whether s holds what komando would hide in it: a value
// text masking finds, a word that sets or names a secret, or a secret
// option whose value is the next word.
func holdsSecret(s string) bool {
	if MaskSecrets(s) != s {
		return true
	}
	for _, f := range wordSplit.Split(s, -1) {
		if f != "" && (maskWordValues(f) != f || secretOption(f)) {
			return true
		}
	}
	return false
}

// wordSplit splits text where a shell may end a word: blanks, quotes and
// operators.
var wordSplit = regexp.MustCompile("[\\s'\"`;&|<>()]+")

// ShellWord is w as one word for sh: bare when sh reads it as it is, else
// single-quoted.
func ShellWord(w string) string {
	if w != "" && plainShWord.MatchString(w) {
		return w
	}
	return "'" + strings.ReplaceAll(w, "'", `'"'"'`) + "'"
}

var plainShWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)
