package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// komandoWordHarmless says whether a word w of line that ends in /komando
// may stay: nothing is at its path p (no file, link or folder), and line
// cannot create it (harmlessKomandoLine). A repo slug (gh -R sgnd/komando),
// a URL and a loop over repo slugs name no file.
func komandoWordHarmless(line, p string) bool {
	if _, err := os.Lstat(p); err == nil || p == "" {
		return false
	}
	return harmlessKomandoLine(line)
}

// harmlessKomandoLine is a line that creates no file by a name it holds:
// no redirect, no command or process substitution, no variable set, no
// word the shell changes before its program sees it (wordExpands: the
// guard reads a word as written, so a flag or a command group could hide
// in it), and every command a reader, a for loop's list, or gh or git in
// a form that only reads (ghReadsOnly, gitReadsOnly). A for loop over
// plain words may stand for each of them as a whole later word (for n in
// 1 2; do gh pr view $n -R sgnd/komando; done; not down$n, which can spell
// a word the guard refuses), but not in the program of sed or awk, which
// the guard reads as code.
func harmlessKomandoLine(line string) bool {
	if len(redirectFiles(line)) > 0 || strings.ContainsAny(line, "`") || strings.Contains(line, "$(") ||
		strings.Contains(line, "<(") || strings.Contains(line, ">(") {
		return false
	}
	loopVars := map[string]bool{}
	for _, seg := range splitShell(line) {
		raw := rawWords(seg) // <in may stand before the program
		words := shellWords(strings.Join(raw, " "))
		if len(words) > 0 && words[0] == "for" {
			// for NAME in WORDS: a list, not a command
			if !noteLoop(words, loopVars) {
				return false
			}
			continue
		}
		if slices.ContainsFunc(words, envAssign.MatchString) {
			return false
		}
		prog, args := program(words)
		base := filepath.Base(prog)
		refs := loopVars
		if _, code := readerSpecs[base]; code {
			refs = nil // a loop's word in a sed or awk program is code the guard does not read
		}
		if slices.ContainsFunc(raw, func(w string) bool { return wordExpands(w, refs) }) {
			return false
		}
		if len(setNames(base, args)) > 0 {
			return false // printf -v NAME, read, mapfile: a later word reads the value
		}
		switch {
		case prog == "" || readsOnly(base, args):
		case base == "gh" && ghReadsOnly(args):
		case base == "git" && gitReadsOnly(args):
		case base == "orca" && orcaNamesNoFile(args):
		default:
			return false
		}
	}
	return true
}

// noteLoop reads the words of a for loop's head (for NAME in WORDS) and
// notes NAME as a variable of plain words when every word of the list is
// plain (plainLoopWord); any other loop takes NAME off the list, as it
// sets NAME again. It is false when the head holds an expansion.
func noteLoop(words []string, loopVars map[string]bool) bool {
	if len(words) > 1 {
		delete(loopVars, words[1])
	}
	if slices.ContainsFunc(words, func(w string) bool { return strings.Contains(w, "$") || strings.Contains(w, unknownOutput) }) {
		return false
	}
	if len(words) >= 4 && words[2] == "in" && varName.MatchString(words[1]) &&
		!slices.ContainsFunc(words[3:], func(w string) bool { return !plainLoopWord(w) }) {
		loopVars[words[1]] = true
	}
	return true
}

// plainLoopWord is a word of a for loop's list that cannot stand for a
// flag, a path or a gh form that writes a file: one word (no space, so the
// shell cannot split it), no glob, brace or ~, no leading -, and not a
// word ghReadsOnly refuses.
func plainLoopWord(w string) bool {
	return w != "" && !strings.ContainsAny(w, "*?[{~ \t\n") && !strings.HasPrefix(w, "-") && !ghWritesLocal(w)
}

// loopRef is a plain reference to a variable: $NAME or ${NAME}.
var loopRef = regexp.MustCompile(`^\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})`)

// wordExpands says whether the shell changes the word w, written with its
// quotes, before its program sees it: a $ outside single quotes that is
// not a plain reference to a name of loopVars (loopRef) that is the whole
// word (wholeWord), or outside quotes
// a glob (*, ?, a [ ] list) or a {a,b} or {a..b} list. A lone [ (the test
// command) and a $ that ends a word or a double quote stay as written. The
// output of a command (unknownOutput, which stands in a line for what the
// guard cannot read) changes the word too.
func wordExpands(w string, loopVars map[string]bool) bool {
	if strings.Contains(w, unknownOutput) {
		return true // the output of a command: the guard does not know what it is
	}
	var q byte
	for i := 0; i < len(w); i++ {
		c := w[i]
		switch {
		case c == '\\' && q != '\'':
			i++ // the next character is plain
		case q == '\'':
			if c == '\'' {
				q = 0
			}
		case c == '$':
			if !dollarExpands(w[i+1:], q) {
				continue
			}
			m := loopRef.FindStringSubmatch(w[i:])
			if m == nil || !loopVars[m[1]+m[2]] || !wholeWord(w[:i], w[i+len(m[0]):]) {
				return true
			}
			i += len(m[0]) - 1
		case q == '"':
			if c == '"' {
				q = 0
			}
		case c == '\'' || c == '"':
			q = c
		case c == '*' || c == '?':
			return true
		case c == '[' && strings.IndexByte(w[i+1:], ']') >= 0:
			return true
		case c == '{':
			end := strings.IndexByte(w[i+1:], '}')
			if end >= 0 && (strings.Contains(w[i+1:i+1+end], ",") || strings.Contains(w[i+1:i+1+end], "..")) {
				return true
			}
		}
	}
	return false
}

// wholeWord says whether a reference with before and after around it is the
// whole word, alone or in one pair of double quotes. Stuck to other text a
// loop variable can spell a word the guard refuses (down$n, -$m).
func wholeWord(before, after string) bool {
	return before == "" && after == "" || before == `"` && after == `"`
}

// dollarExpands says whether a $ followed by rest starts an expansion: a
// name, a digit, a special parameter, ${, $(, $[, $' or $". A $ at the end,
// before a blank or before the " that closes a double quote is a plain $.
func dollarExpands(rest string, q byte) bool {
	if rest == "" {
		return false
	}
	c := rest[0]
	if c == '"' {
		return q != '"'
	}
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("@*#?$!-{(['", c) >= 0
}

// lineExpands says whether a word of line changes before its program sees
// it (wordExpands with no loop), or the line holds a backquote.
func lineExpands(line string) bool {
	if strings.ContainsRune(line, '`') {
		return true
	}
	for _, seg := range splitShell(line) {
		if slices.ContainsFunc(rawWords(seg), func(w string) bool { return wordExpands(w, nil) }) {
			return true
		}
	}
	return false
}
