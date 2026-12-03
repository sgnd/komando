package out

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/sgnd/komando/internal/policy"
)

// StoredRun is the record komando keeps or sends of a command it or a
// server ran: the audit log and its syslog copy, a session's record, an AI
// agent's or a script's JSON result, a hint that names the command. Its
// three fields split the two duties of a copy. Text keeps no secret and
// fails closed: it hides more where komando is not sure (mask_script.go).
// Names say what ran: the program names the policy's reader finds. SHA256
// is the hash of the bytes that ran. StoreRun is its one builder: no
// other code masks a command for a copy, and only StoreRun makes a record
// that holds anything.
type StoredRun struct {
	text  string
	names []string
	sha   string
	words []string
}

// RunKind is what reads the words of a run.
type RunKind int

const (
	// RunSh: a POSIX shell. One word is its line (exec's one word, -c, a
	// snippet's line); two or more are a program and its arguments, quoted
	// for sh.
	RunSh RunKind = iota
	// RunPowerShell: a Windows server's PowerShell, the same way. komando
	// has no reader for PowerShell, so a line of it is hidden whole when
	// anything in it looks secret.
	RunPowerShell
	// RunArgv: an argument vector run with no shell (a pod's exec, kubectl,
	// a program on this computer): each word is one argument.
	RunArgv
)

// StoreRun builds the record of words run by kind.
//
// Text: a line is masked as a script (sh) or hidden whole when it looks
// secret (PowerShell); an argument vector is masked word by word and
// quoted as it ran.
//
// Names: the program names in the line that ran (policy.CommandNames, or
// policy.PSCommandNames), best effort. A name that looks secret, holds =
// or a control character, or is over 64 bytes is "?"; a last "?" says
// the reader could not read all of it.
//
// SHA256: of RanLine, the bytes the server's shell got (for exec: before
// komando's own --env, --dir and --sudo, which are not the command and may
// carry a vault value), or the line an argument vector reads back from.
// It is left out when the text hid anything: beside the masked text, an
// unkeyed hash would let a reader try candidates for the hidden value. A
// command line is never only a secret, so the hash is never one of a
// secret alone; it is unkeyed, so a short command can be found from it,
// which the names already give.
func StoreRun(words []string, kind RunKind) StoredRun {
	if len(words) == 0 {
		return StoredRun{}
	}
	ran := RanLine(words, kind)
	var r StoredRun
	switch {
	case len(words) == 1 && kind == RunPowerShell:
		r.text = hideScript(words[0])
	case len(words) == 1 && kind == RunSh:
		r.text = maskScript(words[0], 0)
	default:
		r.words = maskArgs(words)
		r.text = RanLine(r.words, kind)
	}
	joined := r.text
	r.text = MaskSecrets(r.text) // what text masking still finds across words
	if residualSecret(r.text) {
		r.text = ScriptHidden(len(ran)) // a secret's name with a value komando kept: not sure, so all of it
	}
	switch {
	case r.words == nil:
		r.words = []string{r.text}
	case r.text != joined:
		r.words = wordsOf(r.text, len(r.words), kind) // one record, one truth: the words hide what the text hides
	}
	r.names = runNames(ran, kind == RunPowerShell, hiddenValues(ran, words, kind))
	if r.text == ran {
		sum := sha256.Sum256([]byte(ran))
		r.sha = hex.EncodeToString(sum[:])
	}
	return r
}

// wordsOf are the n words of an argument vector as text, a record's text
// after the passes over the whole line changed it: read back with sh's
// grammar, as ArgvLine wrote them. When that does not give n plain words
// (PowerShell's quoting, the script marker, a pass that joined two words),
// each word is Hidden.
func wordsOf(text string, n int, kind RunKind) []string {
	if kind != RunPowerShell && !strings.HasPrefix(text, "[hidden: a script") {
		if lines, bad := policy.Lex(text); bad == "" && len(lines) == 1 && len(lines[0]) == n &&
			!slices.ContainsFunc(lines[0], func(t policy.Token) bool { return t.Op || t.Expands }) {
			words := make([]string, n)
			for i, t := range lines[0] {
				words[i] = t.Text
			}
			return words
		}
	}
	words := make([]string, n)
	for i := range words {
		words[i] = Hidden
	}
	return words
}

// RanLine is the line words run by kind are: one word as it is (a line
// for the shell), else each word quoted for the shell that reads it back
// (ArgvLine, PSArgvLine). exec sends it, and the checks read it.
func RanLine(words []string, kind RunKind) string {
	switch {
	case len(words) == 1 && kind != RunArgv:
		return words[0]
	case kind == RunPowerShell:
		return PSArgvLine(words)
	}
	return ArgvLine(words)
}

// Text is the record's text: what ran, its secrets hidden.
func (r StoredRun) Text() string { return r.text }

// Names are the program names of what ran.
func (r StoredRun) Names() []string { return slices.Clone(r.names) }

// SHA256 is the hash of the bytes that ran, "" when the text hid anything.
func (r StoredRun) SHA256() string { return r.sha }

// Words are the run's words as the text holds them: each masked, for a
// copy that names or quotes a word (a note, a hint, a komando line that
// holds the command); a line is one word.
func (r StoredRun) Words() []string { return slices.Clone(r.words) }

// IsZero says the record holds nothing.
func (r StoredRun) IsZero() bool { return r.text == "" && r.names == nil }

// Through is the record as a printer stores or sends it (p: Printer.Stored):
// its text through p, a name p would change "?", and no hash when p hid
// more of the text.
func (r StoredRun) Through(p func(string) string) StoredRun {
	t := p(r.text)
	names := make([]string, len(r.names))
	for i, n := range r.names {
		if n != "?" && p(n) != n {
			n = "?"
		}
		names[i] = n
	}
	sha := r.sha
	if t != r.text {
		sha = ""
	}
	return StoredRun{text: t, names: names, sha: sha, words: r.words}
}

// Labelled is the record with label as its text: a name komando shows
// instead of a long line it built (snippet NAME, script NAME). The names
// of what ran stay; the hash goes, as the label hides the line.
func (r StoredRun) Labelled(label string) StoredRun {
	return StoredRun{text: MaskSecrets(label), names: r.names, words: []string{label}}
}

// runNames are the program names in line, as a record lists them. A name
// found inside one of hidden, the values the text hides, is "?": a
// substitution in a password ("a`b`c") runs, but its name is part of the
// value.
func runNames(line string, ps bool, hidden []string) []string {
	var found []string
	var whole bool
	if ps {
		found, whole = policy.PSCommandNames(line)
	} else {
		found, whole = policy.CommandNames(line)
	}
	var regions [][2]int
	if !ps {
		regions = braceRegions(line)
	}
	names := make([]string, 0, len(found)+1)
	for _, n := range found {
		if len(regions) > 0 && !outside(line, n, regions) || insideHidden(n, hidden) {
			n = "?" // found only inside a ${ } the reader split, or inside a hidden value
		}
		names = append(names, storedName(n))
	}
	if !whole {
		names = append(names, "?")
	}
	return names
}

// hiddenValues are the texts of ran (the words run by kind) that a
// record's text hides, read loosely: each value after a secret's name and
// separator (to its closing quote, else to a blank or a line end), each
// word the word-by-word rules mask (maskArg, over the words as sh reads
// them and over the words of an argument vector), and each here-document
// that looks secret.
func hiddenValues(ran string, words []string, kind RunKind) []string {
	var hidden []string
	for _, m := range secretSep.FindAllStringSubmatchIndex(ran, -1) {
		if !notSecretKey.MatchString(ran[m[2]:m[3]]) {
			hidden = append(hidden, valueSpan(ran[m[4]:m[5]], ran[m[1]:]))
		}
	}
	if len(words) > 1 || kind == RunArgv {
		for i, w := range words {
			hidden = appendHidden(hidden, w, maskArg(words[:i], w, false))
		}
	}
	lines, _ := policy.Lex(ran)
	for _, line := range lines {
		var texts []string
		for _, t := range line {
			if t.Op {
				texts = nil
				continue
			}
			if t.Body != "" && holdsSecret(t.Body) {
				hidden = append(hidden, t.Body)
			}
			hidden = appendHidden(hidden, t.Text, maskArg(texts, t.Text, false))
			texts = append(texts, t.Text)
		}
	}
	return hidden
}

// appendHidden adds to hidden what masked, the copy of the word w, hides
// of it: what follows the kept start of a word masked to its end
// (--password=[hidden]), the whole word for a word hidden whole or a
// program hidden as a script. A script masked in place adds nothing: the
// values in it are found by their names.
func appendHidden(hidden []string, w, masked string) []string {
	switch {
	case masked == w:
	case masked == Hidden || strings.HasPrefix(masked, "[hidden: a script"):
		hidden = append(hidden, w)
	case strings.HasSuffix(masked, Hidden) && strings.HasPrefix(w, strings.TrimSuffix(masked, Hidden)):
		hidden = append(hidden, w[len(masked)-len(Hidden):])
	}
	return hidden
}

// valueSpan is the value at the start of rest, after a secret's separator
// sep: to the quote that closes the one sep or rest opens, else to a
// blank, a quote, a backslash or a line end.
func valueSpan(sep, rest string) string {
	q := byte(0)
	switch {
	case strings.HasSuffix(sep, "'") || strings.HasSuffix(sep, `"`):
		q = sep[len(sep)-1]
	case rest != "" && (rest[0] == '\'' || rest[0] == '"'):
		q, rest = rest[0], rest[1:]
	}
	if q != 0 {
		if i := strings.IndexByte(rest, q); i >= 0 {
			return rest[:i]
		}
		return rest
	}
	if i := strings.IndexAny(rest, " \t\r\n\"'\\"); i > 0 {
		return rest[:i]
	} else if i == 0 {
		return ""
	}
	return rest
}

// insideHidden says that the name n is part of one of hidden: a whole
// word of a hidden value as written, split at blanks, quotes, backslashes
// and the shell's operators (a`b`c gives b), or a whole word the shell's
// reader makes of it ($'\x41' is A there). A name that only occurs inside
// a longer word (cat in certificate) is not.
func insideHidden(n string, hidden []string) bool {
	if n == "" {
		return false
	}
	for _, h := range hidden {
		if slices.Contains(valueWords.Split(h, -1), n) || slices.Contains(lexedWords(h), n) {
			return true
		}
	}
	return false
}

// valueWords splits a hidden value where a shell may end a word.
var valueWords = regexp.MustCompile("[\\s'\"`\\\\;&|<>()]+")

// lexedWords are the words the shell's reader makes of s, substitutions
// included.
func lexedWords(s string) []string {
	lines, _ := policy.Lex(s)
	var words []string
	for _, line := range lines {
		for _, t := range line {
			if !t.Op {
				words = append(words, t.Text)
			}
		}
	}
	return words
}

// outside says that n occurs in line outside every one of regions.
func outside(line, n string, regions [][2]int) bool {
	for at := 0; ; {
		i := strings.Index(line[at:], n)
		if i < 0 {
			return false
		}
		i += at
		if !slices.ContainsFunc(regions, func(r [2]int) bool { return i >= r[0] && i < r[1] }) {
			return true
		}
		at = i + 1
	}
}

// residualSecret says that s, a record's text, still holds a secret's
// name and separator followed by something komando did not hide and does
// not keep as a reference (PGPASSWORD = x across words, a PowerShell
// line read as sh): the copy is not sure where that value ends. A kept
// reference may end where a shell ends a word: the masker read the words.
func residualSecret(s string) bool {
	patterns := patternSpans(s)
	for _, m := range secretSep.FindAllStringSubmatchIndex(s, -1) {
		if slices.ContainsFunc(patterns, func(p [2]int) bool { return m[2] >= p[0] && m[2] < p[1] }) {
			continue // grep 'DB_PASSWORD=' FILE: a search pattern that ends at the separator
		}
		name, sep, rest := s[m[2]:m[3]], s[m[4]:m[5]], s[m[1]:]
		v := valueHead(rest)
		kept := keepValue(name, v) && !opaqueValue(v) && !strings.HasPrefix(v, "[hidden") && (len(v) == len(rest) || strings.IndexByte(",}\"' \t\r\n;&|()<>", rest[len(v)]) >= 0)
		if rest == "" || notSecretKey.MatchString(name) || strings.HasPrefix(rest, Hidden) && hiddenEndsWord(s, m[1], 0) || strings.HasPrefix(rest, "[hidden:") ||
			(rest[0] == '$' || rest[0] == '`') && !strings.HasSuffix(sep, `\`) || credentialRef(name, strings.Trim(sep, "\"'\\ \t"), v) || kept {
			continue // hidden, a reference, or an expansion the masker read: no value in the text
		}
		return true
	}
	return false
}

// hiddenEndsWord says that the Hidden at s[at:] ends its word as the
// shell reads s ('[hidden]', PGPASSWORD=[hidden];), also inside a word a
// shell runs (bash -lc 'X=[hidden]; rm y'), read depth levels down: text
// masking that hid only the start of a quoted value ('[hidden];rest') did
// not.
func hiddenEndsWord(s string, at, depth int) bool {
	lines, _ := policy.Lex(s)
	handed, _ := policy.HandedText(s)
	for _, line := range lines {
		for i, t := range line {
			if t.Op || t.Start < 0 || at < t.Start || at >= t.End {
				continue
			}
			raw := s[t.Start:t.End]
			if strings.Trim(raw[min(at-t.Start+len(Hidden), len(raw)):], `'"`) == "" {
				return true
			}
			if depth > scriptDepth || !slices.Contains(handed, t.Text) && !shellText(commandWords(line, i)) {
				return false
			}
			for k := 0; ; {
				j := strings.Index(t.Text[k:], Hidden)
				if j < 0 {
					return true
				}
				if !hiddenEndsWord(t.Text, k+j, depth+1) {
					return false
				}
				k += j + len(Hidden)
			}
		}
	}
	return false
}

// storedName is a program name as a record holds it: "?" for one that
// looks secret, holds = or a control character, or is over 64 bytes.
func storedName(n string) string {
	if n == "" || len(n) > 64 || strings.Contains(n, "=") || strings.ContainsFunc(n, unicode.IsControl) || holdsSecret(n) || maskWord(n) != n {
		return "?"
	}
	return n
}

// ArgvLine is a command that runs as an argument vector (a pod's exec, a
// kubeconfig login program, a kubectl or docker command line, exec's
// words after --), written as the shell line that reads back into the
// same words. The policy reads this line, so it judges the words the
// program gets: a script given to sh -c as one word is read as that
// script, and a word that only holds text (grep 'rm -rf /') stays one
// argument. A first word with = in it is quoted too: the shell would read
// it as a variable setting.
func ArgvLine(words []string) string {
	q := make([]string, len(words))
	for i, w := range words {
		if q[i] = ShellWord(w); i == 0 && q[i] == w && strings.Contains(w, "=") {
			q[i] = "'" + w + "'"
		}
	}
	return strings.Join(q, " ")
}

// PSArgvLine is ArgvLine for PowerShell: a word PowerShell reads as it is
// stays bare (Get-ChildItem -Path C:\logs), any other is a single-quoted
// string (PSQ), and a quoted command name is called with &.
func PSArgvLine(words []string) string {
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = psWord(w)
	}
	line := strings.Join(q, " ")
	if len(q) > 0 && q[0] != words[0] {
		line = "& " + line
	}
	return line
}

// psWord is w as one argument for PowerShell: bare when PowerShell reads
// it as it is, else single-quoted.
func psWord(w string) string {
	if w != "" && plainPSWord.MatchString(w) {
		return w
	}
	return PSQ(w)
}

// plainPSWord is a word PowerShell reads as it is in a command's
// arguments: no quote, blank, $, @, (, {, comma, ;, |, &, <, >, #, `
// or %, and nothing outside ASCII (PowerShell reads the typographic
// quotes and dashes as quotes and dashes).
var plainPSWord = regexp.MustCompile(`^[A-Za-z0-9_./:\\=-]+$`)

// PSQ quotes s as a PowerShell string literal: in single quotes nothing is
// expanded, and a quote is doubled. PowerShell also reads the typographic
// single quotes (U+2018 to U+201B) as quotes, so they are doubled too.
func PSQ(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\'', '‘', '’', '‚', '‛':
			b.WriteRune(r)
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}
