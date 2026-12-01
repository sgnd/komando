package cli

import (
	"regexp"
	"slices"
	"strings"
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
