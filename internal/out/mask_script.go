package out

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/sgnd/komando/internal/policy"
)

// The text of a stored or sent copy of a command keeps no secret, and it
// fails closed: where komando is not sure where a secret-looking value
// ends, it hides more (to the end of the word, or the whole script), never
// less. What ran is said by the record's other fields, the command names
// and the hash (StoreRun), so hiding more costs the log nothing.
//
// A word that is an argument of a program is one value, so a secret in it
// is hidden to the end of the word (maskWord). A script, a word a shell
// will run (exec's one word, the word after sh -c), is read with the
// shell's grammar (policy.Lex): each of its words is masked as one value,
// in place, and its operators and the commands after them stay.

// scriptDepth is how many scripts inside scripts (sh -c 'sh -c "..."')
// maskScript reads; a deeper one is hidden whole when it looks secret.
// scriptLimit is the longest script it reads.
const (
	scriptDepth = 3
	scriptLimit = 64 << 10
)

// ScriptHidden stands in a stored or sent copy for a script of n bytes
// that komando hid whole: one it could not read with the shell's grammar
// (an unclosed quote, another shell's language, a script too deep or too
// long, a here-document, an expansion it splits) and that holds what looks
// like a secret, or a program of another language (python3 -c) that does.
// It differs from Hidden, which stands for a value: a reader of the log
// can tell that commands ran there.
func ScriptHidden(n int) string { return fmt.Sprintf("[hidden: a script of %d bytes]", n) }

// hideScript is the copy of a script komando has no reader for (a
// PowerShell script): kept as it is when nothing in it looks like a secret
// (holdsSecret), else ScriptHidden. It never keeps part of one.
func hideScript(s string) string {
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

// maskScript is the copy of the script s, read depth levels down: each
// word masked as one value in place (maskToken), a comment that looks
// secret hidden, and the rest as written.
func maskScript(s string, depth int) string {
	if depth > scriptDepth || len(s) > scriptLimit {
		return hideScript(s)
	}
	lines, bad := policy.Lex(s)
	handed, ok := policy.HandedText(s)
	if bad != "" || !ok || splitExpansion(s, lines) {
		return hideScript(s)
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
	cuts = append(cuts, commentCuts(s, lines)...)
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
	return MaskSecrets(b.String())
}

// maskToken is what the copy holds for word i of line, read from s, and
// whether that differs from the word as written. A word that holds a
// substitution is masked like any other ($(...) stands for it); the
// substitution's own line is masked in its place.
func maskToken(s string, line []policy.Token, i int, handed []string, depth int) (string, bool) {
	t := line[i]
	before := commandWords(line, i)
	prev, prog := "", programBefore(before)
	if len(before) > 0 {
		prev = before[len(before)-1]
	}
	switch {
	case hidesNext(before, t.Text) && t.Text != "" && t.Text != "--", inputPassword(line, i, before):
		return Hidden, true // --password VALUE, echo VALUE | sudo -S
	case encodedOption(prog, prev) && t.Text != "":
		return ShellWord(ScriptHidden(len(t.Text))), true
	case readsText(prog, prev): // before a handed script: cmd /c's text is not sh's
		if m := programTextValue(prog, t.Text); m != t.Text {
			return ShellWord(m), true
		}
		return "", false
	case slices.Contains(handed, t.Text) || shellText(before):
		inner := maskScript(t.Text, depth+1)
		return ShellWord(inner), inner != t.Text
	}
	if name, v, found := strings.Cut(t.Text, "="); found && t.Expands && expansionOnly.MatchString(v) && !strings.Contains(name, "$") {
		return "", false // NAME=$X, NAME=$(cmd): no value in the text; the substitution's line is masked in its place
	}
	m, ok := programValue(prog, before, t.Text)
	if !ok {
		m = maskWord(t.Text)
	}
	if m == t.Text {
		return "", false
	}
	// NAME=[hidden] reads as the setting it was
	if name, _, ok := strings.Cut(t.Text, "="); ok && m == name+"="+Hidden && strings.HasPrefix(s[max(t.Start, 0):], name+"=") {
		return name + "=" + Hidden, true
	}
	return ShellWord(m), true
}

// commandWords are the words of the command that word i of line is in,
// before it: from the last ; | && || & ( ) or line break, without the
// files of redirects.
func commandWords(line []policy.Token, i int) []string {
	start := 0
	for j := i - 1; j >= 0; j-- {
		if line[j].Op && !redirectOp(line[j].Text) {
			start = j + 1
			break
		}
	}
	var words []string
	for j := start; j < i; j++ {
		if line[j].Op {
			j++ // a redirect's file
			continue
		}
		words = append(words, line[j].Text)
	}
	return words
}

func redirectOp(op string) bool {
	return op[0] == '<' || op[0] == '>' || strings.HasPrefix(op, "&>")
}

// hidesNext says that w, after the words before, is a secret: the word
// before is a secret option that takes its value as the next word
// (--password VALUE) or --from-literal, whose values are a Kubernetes
// secret's; or a secret's name and its = or : stand in words of their own
// before it (API_TOKEN = x, $env:TOKEN= x, password: x, API_TOKEN =x), as
// in another shell's language or a text komando reads as sh. A sh setting
// with no value (PGPASSWORD= psql) is not one: the next word is the
// command.
func hidesNext(before []string, w string) bool {
	if len(before) == 0 {
		return false
	}
	prev := before[len(before)-1]
	switch {
	case prev == "":
		return false
	case secretOption(prev) || prev == "--from-literal":
		return true
	case (prev == "=" || prev == ":" || prev == "+=") && len(before) > 1:
		return secretName(strings.TrimSuffix(before[len(before)-2], ":"))
	case strings.HasPrefix(w, "=") || strings.HasPrefix(w, ":"):
		return secretName(prev)
	case searchCommand(before[:len(before)-1]):
		return false // grep password: FILE: the pattern names a secret, the next word is a file
	case strings.HasSuffix(prev, ":"):
		return secretName(strings.TrimSuffix(prev, ":"))
	case strings.HasSuffix(prev, "=") && !shAssignment.MatchString(prev):
		return secretName(strings.TrimSuffix(prev, "="))
	}
	return false
}

// searchTools read a pattern and then files: a pattern that ends with a
// secret's name and its separator (grep 'password:' FILE) holds no value.
var searchTools = map[string]bool{"grep": true, "egrep": true, "fgrep": true, "zgrep": true, "rg": true, "ag": true, "ack": true}

// searchCommand says that words, a command's words so far, run a search
// tool (also after a wrapper: sudo grep, git grep).
func searchCommand(words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return searchTools[programName(w)] })
}

// patternSpans are the places in s of the search patterns that end with a
// secret's name and its separator (searchTools): no value is in them.
func patternSpans(s string) [][2]int {
	lines, _ := policy.Lex(s)
	var spans [][2]int
	for _, line := range lines {
		var words []string
		for _, t := range line {
			if t.Op {
				if !redirectOp(t.Text) {
					words = nil
				}
				continue
			}
			if name := strings.TrimRight(t.Text, ":="); t.Start >= 0 && name != t.Text && searchCommand(words) && secretName(name) {
				spans = append(spans, [2]int{t.Start, t.End})
			}
			words = append(words, t.Text)
		}
	}
	return spans
}

// shAssignment is a word sh reads as a variable setting with no value.
var shAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=$`)

// shells are the shells whose -c word is a script, read with sh's grammar
// even where the policy hands no text (a lone \r makes it give up).
var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true, "mksh": true, "rbash": true}

// shellText says that the word after before is a shell's -c script: the
// last word is a short option group that ends in c (-c, -lc, -ec) and an
// earlier one names a shell.
func shellText(before []string) bool {
	if len(before) < 2 || !shellCOption.MatchString(before[len(before)-1]) {
		return false
	}
	return slices.ContainsFunc(before[:len(before)-1], func(w string) bool { return shells[programName(w)] })
}

var shellCOption = regexp.MustCompile(`^-[A-Za-z]*c$`)

// programTextValue is the copy of w, a program of its own language read by
// prog (python3 -c, mysql -e, powershell -Command): one value, kept when
// nothing in it looks secret, else hidden whole as a script.
func programTextValue(prog, w string) string {
	if prog == "powershell" || prog == "pwsh" || prog == "cmd" {
		return hideScript(w)
	}
	if holdsSecret(w) {
		return ScriptHidden(len(w))
	}
	return maskWord(w)
}

// expansionOnly is a value that is one expansion and nothing else: $X,
// ${X}, or a substitution (policy.Sub stands for its text).
var expansionOnly = regexp.MustCompile(`^(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$\(\.\.\.\))$`)

// splitExpansion says that the reader split a ${ } that bash reads as one
// word (${PW:-a&b}): a word of s that opens an unquoted ${ and does not
// close it. komando cannot tell where its value ends.
func splitExpansion(s string, lines [][]policy.Token) bool {
	for _, line := range lines {
		for _, t := range line {
			raw := t.Text
			if t.Start >= 0 {
				raw = s[t.Start:t.End]
			}
			if !t.Op && openBrace(raw) {
				return true
			}
		}
	}
	return false
}

// openBrace says that raw, a word as written, has an unquoted ${ without
// its closing } in the same word.
func openBrace(raw string) bool {
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '"': // bash keeps a ${ } inside "..." whole
			i = dquoteEnd(raw, i+1)
		case '\\':
			i++
		case '\'':
			if j := strings.IndexByte(raw[i+1:], '\''); j >= 0 {
				i += j + 1
			}
		case '$':
			if i+1 < len(raw) && raw[i+1] == '{' {
				if closeAt := braceEnd(raw, i+2); closeAt < 0 {
					return true
				} else {
					i = closeAt
				}
			}
		}
	}
	return false
}

// dquoteEnd is the index of the " that closes a "..." whose text starts at
// raw[i], or the last index.
func dquoteEnd(raw string, i int) int {
	for ; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return len(raw) - 1
}

// braceEnd is the index of the } that closes a ${ whose text starts at
// raw[i], or -1.
func braceEnd(raw string, i int) int {
	depth := 1
	for ; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			i++
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// braceRegions are the spans of the line s inside an unquoted ${ }, which
// bash reads as one word and the policy's reader may split (${PW:-a&b}):
// a name the reader found only there is part of a value.
func braceRegions(s string) [][2]int {
	var regions [][2]int
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"': // bash keeps a ${ } inside "..." whole
			i = dquoteEnd(s, i+1)
		case '\\':
			i++
		case '\'':
			if j := strings.IndexByte(s[i+1:], '\''); j >= 0 {
				i += j + 1
			}
		case '$':
			if i+1 < len(s) && s[i+1] == '{' {
				end := braceEnd(s, i+2)
				if end < 0 {
					end = len(s) - 1
				}
				regions = append(regions, [2]int{i, end + 1})
				i = end
			}
		}
	}
	return regions
}

// commentCuts hide, in the script s, each comment that looks secret: a #
// that starts a word outside every word of lines, to the end of its line.
func commentCuts(s string, lines [][]policy.Token) []span {
	var words []span
	for _, line := range lines {
		for _, t := range line {
			if !t.Op && t.Start >= 0 {
				words = append(words, span{start: t.Start, end: t.End})
			}
		}
	}
	sort.Slice(words, func(i, j int) bool { return words[i].start < words[j].start })
	var cuts []span
	w := 0
	for i := 0; i < len(s); i++ {
		for w < len(words) && words[w].end <= i {
			w++
		}
		if w < len(words) && words[w].start <= i {
			i = words[w].end - 1
			continue
		}
		if s[i] != '#' || i > 0 && !strings.ContainsRune(" \t\n;&|()", rune(s[i-1])) {
			continue
		}
		end := strings.IndexByte(s[i:], '\n')
		if end < 0 {
			end = len(s)
		} else {
			end += i
		}
		if holdsSecret(s[i+1 : end]) {
			cuts = append(cuts, span{i + 1, end, " " + Hidden})
		}
		i = end
	}
	return cuts
}

// maskWord is one word of an argument vector masked as one value. A word
// of several words (a quoted text) that looks secret where no rule of
// maskWordValues hides it to its end (--password VALUE inside one word)
// is hidden whole: komando is not sure where the value ends.
func maskWord(w string) string {
	v := maskWordValues(w)
	if v == w && strings.ContainsAny(w, " \t\r\n") && holdsSecret(w) {
		return Hidden
	}
	return MaskSecrets(v)
}

// maskArgs masks each word of an argument vector, for the stored copy:
// a word a program in the words hands to a shell (sh -c 'X', as the
// policy finds it, or after a shell's -c) is a script (maskScript); a
// program's own language (python3 -c, mysql -e) is one value, hidden whole
// when it looks secret; any other word is one argument, so whatever it
// holds belongs to it: a secret's value is hidden to the end of its word,
// with no stop at a blank, a quote, ; & | < >, a backquote, $( or a line
// break (a password may hold any of them).
//
// The word after a secret option given without = (--password VALUE) is
// its value, whatever it starts with. Without the program's flags komando
// cannot tell an option that takes no value, so the next option's name
// (--password --verbose) is hidden too; -- itself is kept. Short options
// count only for the programs komando knows (mysql -pVALUE, sshpass -p,
// curl -u USER:PASSWORD: mask_programs.go).
func maskArgs(words []string) []string {
	script := handedWords(words)
	masked := make([]string, len(words))
	for i, w := range words {
		masked[i] = maskArg(words[:i], w, script[i])
	}
	hideSplitKeys(words, masked)
	return masked
}

// maskArg is word w of an argument vector, after the words before, as a
// stored copy holds it; handed says the policy found it handed to a shell.
func maskArg(before []string, w string, handed bool) string {
	prev, prog := "", programBefore(before)
	if len(before) > 0 {
		prev = before[len(before)-1]
	}
	switch {
	case hidesNext(before, w) && w != "" && w != "--":
		return Hidden
	case encodedOption(prog, prev) && w != "":
		return ScriptHidden(len(w))
	case readsText(prog, prev): // before a handed script: cmd /c's text is not sh's
		return programTextValue(prog, w)
	case handed || shellText(before):
		return maskScript(w, 1)
	}
	if m, ok := programValue(prog, before, w); ok {
		return m
	}
	return maskWord(w)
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

// holdsSecret says whether s holds what komando would hide in it, read as
// loosely as it can be: a value text masking finds, a secret's name with
// its separator whatever the value starts with (PGPASSWORD=&x,
// $env:TOKEN = 'x', "password": "x", Authorization:), a word the
// word-by-word rules would mask (maskArg over the words s splits into: a
// secret option, mysql -pVALUE, PowerShell's -EncodedCommand), a URL with
// a user and password, or PowerShell's plain-text secure string. It is
// the test for a script komando cannot read, so it is at least as wide as
// the rules for one it can.
func holdsSecret(s string) bool {
	if MaskSecrets(s) != s || psSecret.MatchString(s) || urlUserinfo.MatchString(s) {
		return true
	}
	for _, m := range secretSep.FindAllStringSubmatchIndex(s, -1) {
		if !notSecretKey.MatchString(s[m[2]:m[3]]) {
			return true
		}
	}
	var words []string
	for _, f := range wordSplit.Split(s, -1) {
		if f != "" {
			words = append(words, f)
		}
	}
	for i, f := range words {
		if secretOption(f) || maskArg(words[:i], f, false) != f {
			return true
		}
	}
	// the same words as sh reads them (-p'VALUE' is one word there)
	lines, _ := policy.Lex(s)
	for _, line := range lines {
		for i, t := range line {
			if t.Op {
				continue
			}
			before := commandWords(line, i)
			if maskArg(before, t.Text, false) != t.Text || inputPassword(line, i, before) {
				return true
			}
		}
	}
	return false
}

var (
	// wordSplit splits text where a shell may end a word: blanks, quotes
	// and operators.
	wordSplit = regexp.MustCompile("[\\s'\"`;&|<>()]+")
	// psSecret: PowerShell's ways of writing a secret in plain text
	psSecret = regexp.MustCompile(`(?i)\bConvertTo-SecureString\b|-AsPlainText\b|\bPSCredential\b`)
	// urlUserinfo: a URL with a user and a password, read loosely
	urlUserinfo = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s/@:]*:[^\s]*@`)
)

// ShellWord is w as one word for sh: bare when sh reads it as it is, else
// single-quoted.
func ShellWord(w string) string {
	if w != "" && plainShWord.MatchString(w) {
		return w
	}
	return "'" + strings.ReplaceAll(w, "'", `'"'"'`) + "'"
}

var plainShWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)
