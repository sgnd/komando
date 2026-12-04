package cli

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// globOptions are shell options that change what a glob matches: hidden
// files too (dotglob, GLOB_DOTS, GLOBIGNORE), names in any case
// (nocaseglob, CASE_GLOB), more pattern forms (extglob, EXTENDED_GLOB,
// KSH_GLOB, globstar) or a glob in a variable's value (GLOB_SUBST).
var globOptions = regexp.MustCompile(`(?i)dot_?glob|glob_?dots|globignore|ext_?glob|extended_?glob|ksh_?glob|sh_?glob|glob_?subst|glob_?star|bare_?glob_?qual|case_?glob`)

// checkGlobForms refuses a line whose globs the guard cannot read: a glob
// qualifier or group (globGroup), or a glob on a line that changes how
// globs match (globOptions).
func checkGlobForms(line string) guardDecision {
	if globGroup(dropHeredocs(line, true)) {
		return deny("the line has a glob qualifier or a ( ) group in a word, which komando's guard does not read (zsh's *(D) also matches hidden files, *(e:...:) runs code); name the files plainly")
	}
	if globOptions.MatchString(line) {
		for _, seg := range splitShell(line) {
			if _, globs := shellWordsGlob(seg); slices.Contains(globs, true) {
				return deny("the line changes how globs match and uses a glob, which komando's guard cannot follow; name the files plainly")
			}
		}
	}
	for _, seg := range splitShell(dropHeredocs(line, true)) {
		words, globs := shellWordsGlob(seg)
		for i, w := range words {
			if globs[i] && bracketDiffers(w) {
				return deny("%s has a [ ] list that komando's guard does not read the way the shell does ([!x], [[:alpha:]], [a-]); name the files plainly", w)
			}
		}
	}
	return allow()
}

// bracketDiffers says whether the glob word w holds a [ ] list the shell
// and filepath.Match read differently: [!x] (to Go, ! is a letter), a class,
// collating symbol or equivalence ([[:alpha:]], [[.a.]], [[=a=]]), or a - or
// ] where Go wants a letter ([a-], [-a], []a]). Without its closing ] the
// shell reads [ as a letter.
func bracketDiffers(w string) bool {
	for rest := w; ; {
		i := strings.IndexByte(rest, '[')
		if i < 0 {
			return false
		}
		rest = rest[i+1:]
		start := 0
		if strings.HasPrefix(rest, "!") || strings.HasPrefix(rest, "^") {
			start = 1
		}
		end := strings.IndexByte(rest[min(start+1, len(rest)):], ']')
		if end < 0 {
			continue
		}
		list := rest[start : end+min(start+1, len(rest))]
		if strings.HasPrefix(rest, "!") || strings.Contains(list, "[:") || strings.Contains(list, "[.") || strings.Contains(list, "[=") || goRangeRejects(list) {
			return true
		}
	}
}

// goRangeRejects says whether filepath.Match rejects the [ ] list list: a
// range may not start or end with - or ], which the shell takes as letters.
func goRangeRejects(list string) bool {
	for k := 0; k < len(list); k++ {
		if list[k] == '-' || list[k] == ']' {
			return true
		}
		if k+1 < len(list) && list[k+1] == '-' {
			k += 2
			if k >= len(list) || list[k] == '-' || list[k] == ']' {
				return true
			}
		}
	}
	return false
}

// globGroup says whether line has an unquoted ( inside a word: a zsh glob
// qualifier or group (*(D), *(e:...:), a(b|c)) or an extended glob of bash
// (@(...), !(...)). A ( after $, <, > or = starts a command or an array,
// NAME() defines a function, and (( )) and $(( )) count.
func globGroup(line string) bool {
	var q byte
	word := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
			}
		case c == '\\':
			i++
			word = true
		case c == '$' && strings.HasPrefix(line[i:], "$(("), !word && strings.HasPrefix(line[i:], "(("):
			i = arithEnd(line, i) // arithmetic: no globs
			word = q == '"'
		case c == '`' || c == '$' && i+1 < len(line) && line[i+1] == '(':
			end, bodyEnd := outputEnd(line, i)
			from := i + 2
			if c == '`' {
				from = i + 1
			}
			if globGroup(line[min(from, bodyEnd):bodyEnd]) {
				return true
			}
			i, word = end-1, true
		case q == '"':
			if c == '"' {
				q = 0
			}
		case c == '\'' || c == '"':
			q, word = c, true
		case c == '(':
			if word && !strings.ContainsRune("$<>=(", rune(line[i-1])) && (i+1 >= len(line) || line[i+1] != ')') {
				return true
			}
			word = false
		case strings.ContainsRune(" \t\n;&|)<>", rune(c)):
			word = false
		default:
			word = true
		}
	}
	return false
}

// arithEnd is the index of the last ) of the (( )) or $(( )) that starts
// at line[i], or the line's last index.
func arithEnd(line string, i int) int {
	depth := 0
	for j := i; j < len(line); j++ {
		switch line[j] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return j
			}
		}
	}
	return len(line) - 1
}

// shellWords splits a simple command into words, removing quotes and
// redirections' operators.
func shellWords(s string) []string {
	w, _ := shellWordsGlob(s)
	return w
}

// shellWordsGlob is shellWords, and for each word whether the shell expands
// it as a glob: it has *, ?, [ or a {a,b} list outside quotes. `cat .e*`
// does, `grep -o '.*' f` and `cat ${HOME}/notes` do not.
func shellWordsGlob(s string) ([]string, []bool) {
	words, globs, _ := shellWordsFlags(s)
	return words, globs
}

// shellWordsFlags is shellWordsGlob, and for each word whether it has a $,
// a backquote or a command output outside quotes: the shell splits such a
// value into more words.
func shellWordsFlags(s string) (words []string, globs, bare []bool) {
	var cur strings.Builder
	var q rune
	glob, brace, inWord, expands := false, false, false, false
	// a quote or a backslash ends a $NAME, as it does for the shell: the
	// names it ended are braced at the end of the word when a name
	// character follows ("$x"y is ${x}y, not one name xy)
	nameAt, dollarAt := 0, 0 // one past where a $NAME, or a $, starts in cur
	var names [][2]int
	ends := func() {
		if nameAt > 0 {
			names = append(names, [2]int{nameAt - 1, cur.Len()})
		}
		nameAt, dollarAt = 0, 0
	}
	track := func(r rune) { // r is written next, at cur.Len()
		switch {
		case dollarAt > 0 && (r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z'):
			nameAt, dollarAt = dollarAt, 0
		case nameAt > 0 && (r == '_' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z'):
		case r == '$':
			nameAt, dollarAt = 0, cur.Len()+1
		default:
			nameAt, dollarAt = 0, 0
		}
	}
	flush := func() {
		if cur.Len() > 0 || inWord {
			words = append(words, bracedNames(cur.String(), names))
			globs = append(globs, glob || brace && strings.Contains(cur.String(), ","))
			bare = append(bare, expands)
			cur.Reset()
		}
		glob, brace, inWord, expands = false, false, false, false
		nameAt, dollarAt, names = 0, 0, nil
	}
	escaped, redirect := false, false
	for _, r := range s {
		after := redirect
		redirect = false
		switch {
		case escaped: // \x is a plain x, as in the shell: \" opens no quote
			nameAt, dollarAt = 0, 0
			cur.WriteRune(r)
			escaped = false
		case r == '\\' && q != '\'':
			ends()
			escaped = true
			inWord = true
		case q != 0:
			switch {
			case r == q:
				ends()
				q = 0
			case q == '"':
				track(r)
				cur.WriteRune(r)
			default:
				nameAt, dollarAt = 0, 0
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			ends()
			q = r
			inWord = true
		case r == '&' && after: // >&FILE writes FILE; 2>&1 names no file
		case r == ' ' || r == '\t' || r == '<' || r == '>':
			redirect = r != ' ' && r != '\t'
			flush()
		default:
			if strings.ContainsRune("*?[", r) {
				glob = true
			}
			if r == '{' {
				brace = true
			}
			expands = expands || r == '$' || r == '`' || string(r) == unknownOutput
			track(r)
			cur.WriteRune(r)
			inWord = true
		}
	}
	flush()
	return words, globs, bare
}

// bracedNames writes each $NAME a quote or a backslash ended in the word
// w, when a name character follows it, as ${NAME}.
func bracedNames(w string, names [][2]int) string {
	for i := len(names) - 1; i >= 0; i-- {
		from, to := names[i][0], names[i][1]
		if from < to && to < len(w) && w[from] == '$' {
			if c := w[to]; c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
				w = w[:from] + "${" + w[from+1:to] + "}" + w[to:]
			}
		}
	}
	return w
}

// dropRedirects is the simple command seg without its redirects (2>/dev/null,
// >out, <in, <<<text, <<EOF): the words its program is given. A file
// descriptor written right before the operator goes with it. No blank
// follows the last word: in NAME="$(...) the segment ends inside a quote.
func dropRedirects(seg string) string {
	return strings.Join(rawWords(seg), " ")
}

// rawWords are the words of dropRedirects, quotes and all.
func rawWords(seg string) []string {
	spans := rawWordSpans(seg)
	words := make([]string, len(spans))
	for i, sp := range spans {
		words[i] = seg[sp[0]:sp[1]]
		if !utf8.ValidString(words[i]) {
			words[i] = string([]rune(words[i])) // read rune by rune, as before
		}
	}
	return words
}

// rawWordSpans are where the words of rawWords stand in seg, as the lexer
// reads them: a word is placed in the line by these positions, never by a
// search for its text, which a redirect's word may hold too.
func rawWordSpans(seg string) [][2]int {
	words, _ := segWordSpans(seg)
	return words
}

// redirectWords are the words of seg's redirects with their globs: the
// file of <, > and the like, a here-string's text, a here-document's word,
// each where the lexer places it (segWordSpans), never paired with its
// glob by its text, which a word of the program may hold too.
func redirectWords(seg string) ([]string, []bool) {
	_, spans := segWordSpans(seg)
	var out []string
	var globs []bool
	for _, sp := range spans {
		w, g := shellWordsGlob(seg[sp[0]:sp[1]])
		out, globs = append(out, w...), append(globs, g...)
	}
	return out, globs
}

// segWordSpans are where seg's words stand (rawWordSpans) and where the
// words of its redirects do.
func segWordSpans(seg string) (words, redirects [][2]int) {
	var q byte
	start := -1 // where the word being read starts; -1 before one does
	escaped, skip, quoted := false, false, false
	end := func(at int) {
		switch {
		case start < 0:
		case skip:
			redirects = append(redirects, [2]int{start, at})
		default:
			words = append(words, [2]int{start, at})
		}
		start, skip, quoted = -1, false, false
	}
	for i := 0; i < len(seg); i++ {
		c, cur := seg[i], ""
		if start >= 0 {
			cur = seg[start:i]
		} else if !strings.ContainsRune(" \t<>", rune(c)) {
			start = i // a byte of the word: every case below but these keeps it
		}
		switch {
		case escaped:
			escaped = false
		case c == '\\' && q != '\'':
			escaped = true
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '\'' || c == '"':
			q, quoted = c, true
		case c == '<' || c == '>':
			if !quoted && strings.Trim(cur, "0123456789") == "" || cur == "&" {
				start = -1 // 2>, &>: part of the operator
			} else {
				end(i)
			}
			for i+1 < len(seg) && strings.IndexByte("<>&|!-", seg[i+1]) >= 0 {
				i++
			}
			for i+1 < len(seg) && (seg[i+1] == ' ' || seg[i+1] == '\t') {
				i++
			}
			skip = true // the operator's word
		case c == ' ' || c == '\t':
			end(i)
		}
	}
	end(len(seg))
	return words, redirects
}

// definesFunction says whether line may define a function named name: as
// the shell reads one (name ( ) or function name, blanks, quotes and \
// aside: zsh defines f from \f, 'f' and "f"), or a copy of name() or
// function name anywhere, as eval may build one there. A copy that defines
// nothing only makes the check refuse more.
func definesFunction(line, name string) bool {
	if strings.Contains(line, name+"()") || strings.Contains(line, "function "+name) {
		return true
	}
	return slices.Contains(functionNames(line), name)
}

// functionNames are the names line may define functions under, as the
// shell reads a definition (definesFunction): every word before ( ) (zsh's
// f g () defines both; a word that starts with - ends them, as in
// python3 -c 'main()'), the word after function, and NAME of a value
// BASH_FUNC_NAME%%=() {...}, which a bash the line starts takes as a
// function.
func functionNames(line string) []string {
	var out []string
	for _, m := range functionDef.FindAllStringSubmatch(line, -1) {
		for _, w := range strings.Fields(m[1] + " " + m[2]) {
			w = unquoted.Replace(w)
			if f, ok := strings.CutPrefix(w, "BASH_FUNC_"); ok {
				w = strings.TrimSuffix(f, "%%=")
			}
			out = append(out, w)
		}
	}
	return out
}

// onlyLookup says whether the shell line raw is one simple command and
// nothing else: as its program word, $(command -v NAME) or $(which NAME),
// quoted or not, with NAME one of lookupLanguages written plainly, then
// that program's code option and one text. It reads the lexer's own cuts
// and words: no other command, separator, keyword, wrapper, assignment,
// redirect or command output may stand on the line.
func onlyLookup(raw string) bool {
	line := strings.TrimSpace(prepareLine(raw).text)
	outs := commandOutputs(line)
	if len(outs) != 1 || !strings.HasPrefix(line[outs[0].start:], "$(") {
		return false
	}
	o, after := outs[0], outs[0].end
	switch {
	case !o.quoted && o.start == 0:
	case o.quoted && o.start == 1 && after < len(line) && line[after] == '"':
		after++
	default:
		return false
	}
	var name string
	switch f := oneCommand(o.body); {
	case len(f) == 3 && f[0] == "command" && f[1] == "-v":
		name = f[2]
	case len(f) == 2 && f[0] == "which":
		name = f[1]
	}
	option, lang := lookupLanguages[name]
	words := oneCommand("P" + line[after:]) // P stands for the lookup
	if !lang || len(words) != 3 {
		return false
	}
	opt := shellWords(words[1])
	return words[0] == "P" && len(opt) == 1 && opt[0] == option
}

// oneCommand are the words of text as written, quotes and all, when the
// lexer reads it as one simple command with no redirect that ends at the
// end of text (shellCuts, segWordSpans: only a blank or a tab parts two
// words); else nil.
func oneCommand(text string) []string {
	segs, ends, _ := shellCuts(text)
	if len(segs) != 1 || ends == nil || ends[0] != 0 {
		return nil
	}
	spans, redirects := segWordSpans(segs[0])
	if len(redirects) != 0 {
		return nil
	}
	words := make([]string, len(spans))
	for i, sp := range spans {
		words[i] = segs[0][sp[0]:sp[1]]
	}
	return words
}

var (
	functionDef = regexp.MustCompile(`((?:[^\s;&|()<>` + "`" + `-][^\s;&|()<>` + "`" + `]*[ \t]+)*[^\s;&|()<>` + "`" + `]+)[ \t]*\([ \t]*\)|\bfunction[ \t]+([^\s;&|()<>{` + "`" + `]+)`)
	unquoted    = strings.NewReplacer(`\`, "", `'`, "", `"`, "")
)

// patternWord says whether w, a word with unquoted glob characters
// (glob), is a pattern the shell turns into other words: *, ?, a [...]
// class with its closing ], or a {a,b} list. A lone [ (test) is not one.
func patternWord(w string, glob bool) bool {
	if !glob {
		return false
	}
	if strings.ContainsAny(w, "*?") {
		return true
	}
	if i := strings.IndexByte(w, '['); i >= 0 && strings.IndexByte(w[i+1:], ']') >= 0 {
		return true
	}
	names, whole := expandBraces(w)
	return !whole || len(names) != 1 || names[0] != w
}

// checkProgramWord refuses a program word the shell turns into another:
// a glob or a {a,b} list (glob says it has unquoted glob characters), or
// zsh's =NAME, a path zsh looks up.
func checkProgramWord(prog string, glob bool) guardDecision {
	switch {
	case patternWord(prog, glob):
		return plainFormDeny(fmt.Sprintf("the program word %s is a glob or a {a,b} list, which the shell turns into other words", prog), writeProgramName)
	case len(prog) > 1 && prog[0] == '=':
		return plainFormDeny(fmt.Sprintf("the program word %s is a path zsh looks up", prog), writeProgramName)
	}
	return allow()
}

// arithSpans are the spans of line that are arithmetic as the shell reads
// them: a $(( outside single quotes, and a (( where a command starts,
// outside quotes and comments, each up to its )). One that does not close
// so (arithClose) holds subshells or a command output: no span.
func arithSpans(line string) [][2]int {
	var spans [][2]int
	var q byte
	word := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
			}
		case c == '\\':
			i++
			word = true
		case c == '$' && strings.HasPrefix(line[i:], "$(("), q == 0 && !word && strings.HasPrefix(line[i:], "(("):
			open := i
			if c == '$' {
				open++
			}
			if end, ok := arithClose(line, open); ok {
				spans = append(spans, [2]int{i, end + 1})
				i, word = end, true
			}
		case q == '"':
			if c == '"' {
				q = 0
			}
		case c == '\'' || c == '"':
			q, word = c, true
		case c == '#' && !word:
			for i+1 < len(line) && line[i+1] != '\n' {
				i++ // a comment
			}
		case strings.IndexByte(" \t\n;&|()<>`", c) >= 0:
			word = false
		default:
			word = true
		}
	}
	return spans
}

// arithClose is the last ) of the (( whose first ( is at open, and whether
// it is arithmetic: it closes with )) and holds no ;, &, |, line break,
// quote or backquote.
func arithClose(line string, open int) (int, bool) {
	depth := 0
	for j := open; j < len(line); j++ {
		switch line[j] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return j, j > open+2 && line[j-1] == ')'
			}
		case ';', '&', '|', '\n', '\'', '"', '`':
			return 0, false
		}
	}
	return 0, false
}

// closesOutput says whether the ) at line[at] closes a command output or a
// process substitution ($(, <(, >(): the word goes on after it. A ) that
// closes a subshell, the () of a function or a case pattern is followed by
// a command, and so is an output assigned in front of a command (A=$(x)
// prog) when a blank follows it.
func closesOutput(line string, at int) bool {
	type frame struct {
		output, assigned bool
		q                byte
	}
	var stack []frame
	var q byte
	for i := 0; i < at; i++ {
		c := line[i]
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
			}
		case c == '\\':
			i++
		case c == '(' && (q == 0 || q == '"' && i > 0 && line[i-1] == '$'):
			out := i > 0 && strings.IndexByte("$<>", line[i-1]) >= 0
			stack = append(stack, frame{out, out && q == 0 && assignsInFront(line[:i-1]), q})
			q = 0
		case c == ')' && q == 0:
			if n := len(stack); n > 0 {
				q, stack = stack[n-1].q, stack[:n-1]
			}
		case q == '"':
			if c == '"' {
				q = 0
			}
		case c == '\'' || c == '"':
			q = c
		}
	}
	if n := len(stack); n > 0 && stack[n-1].assigned && at+1 < len(line) && (line[at+1] == ' ' || line[at+1] == '\t') {
		return false
	}
	return len(stack) > 0 && stack[len(stack)-1].output
}

// assignsInFront says whether before, the text of a line up to a $(, ends
// in NAME= with only assignments before it in its command: the output is a
// value in front of the command's program.
func assignsInFront(before string) bool {
	start := strings.LastIndexAny(before, ";&|(\n") + 1
	words := strings.Fields(before[start:])
	if len(words) == 0 || !strings.HasSuffix(words[len(words)-1], "=") {
		return false
	}
	for _, w := range words {
		if !envAssign.MatchString(w) {
			return false
		}
	}
	return true
}
