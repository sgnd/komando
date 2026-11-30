package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// ghRepoSlug is a repository as gh's -R takes it, written out:
// [HOST/]OWNER/REPO, each part starting with a letter or a digit and made
// of letters, digits, dot, dash and underscore. A part that starts with a
// dash is another flag, and a part of dots only is a path.
var ghRepoSlug = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*/){1,2}[A-Za-z0-9][A-Za-z0-9._-]*$`)

// literalWord says whether the shell hands the word w, written with its
// quotes, to its program as it stands: no $, backtick, backslash, glob
// character, brace, ~ or !, so only plain text and quotes around it.
func literalWord(w string) bool {
	return !strings.ContainsAny(w, "$`\\*?[]{}~!")
}

// ghRepoValues are the words of line, as komandoPathWord finds them, that
// are the value of the -R or --repo flag of the program gh (-R V, -RV,
// -R=V, --repo V, --repo=V) written out as ghRepoSlug. Each flag gives its
// value once, by its place on the line. With readOnly the gh command must
// also have its group and verb written out and write no local file
// (ghReadsOnly). Another program's -R is a flag of its own.
func ghRepoValues(line string, readOnly bool) []string {
	var found []string
	for _, seg := range splitShell(line) {
		raw := rawWords(seg)
		words := shellWords(strings.Join(raw, " "))
		if len(raw) != len(words) {
			continue
		}
		prog, args := program(words)
		first := len(words) - len(args)
		if prog != "gh" || first < 1 || !literalWord(raw[first-1]) {
			continue
		}
		if readOnly && (len(args) < 2 || !literalWord(raw[first]) || !literalWord(raw[first+1]) || !ghReadsOnly(args)) {
			continue
		}
		for i := 0; i < len(args); i++ {
			a := args[i]
			at, v := -1, ""
			switch {
			case (a == "-R" || a == "--repo") && i+1 < len(args):
				i++ // the next word is this flag's value, not a flag
				at, v = first+i, args[i]
			case strings.HasPrefix(a, "--repo="):
				at, v = first+i, a[len("--repo="):]
			case strings.HasPrefix(a, "-R") && len(a) > 2:
				at, v = first+i, strings.TrimPrefix(a[2:], "=")
			}
			if at < 0 || !literalWord(raw[at]) || !ghRepoSlug.MatchString(v) {
				continue
			}
			for _, m := range komandoPathWord.FindAllStringSubmatch(raw[at], -1) {
				found = append(found, m[1])
			}
		}
	}
	return found
}

// ghSlugWords are the repositories of line that name no file: the -R and
// --repo values of a gh command that writes no local file.
func ghSlugWords(line string) []string { return ghRepoValues(line, true) }

// ghRepoValue says whether w is the -R or --repo value of a gh command of
// line, whether or not that command writes a file.
func ghRepoValue(line, w string) bool { return slices.Contains(ghRepoValues(line, false), w) }

// ghSlugOnly says whether every word w of line that komandoPathWord finds
// is a repository given to gh (ghSlugWords), so w names no file.
func ghSlugOnly(line, w string) bool {
	slugs := 0
	for _, s := range ghSlugWords(line) {
		if s == w {
			slugs++
		}
	}
	named := 0
	for _, m := range komandoPathWord.FindAllStringSubmatch(line, -1) {
		if m[1] == w {
			named++
		}
	}
	return slugs > 0 && named <= slugs
}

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
