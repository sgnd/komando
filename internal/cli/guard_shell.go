package cli

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// splitShell cuts a shell line into simple commands at ; | & && || newlines
// and parentheses, but not inside quotes: `grep 'a|ssh' f` is one command.
// $( and ` start a command even inside double quotes, because they run.
func splitShell(line string) []string {
	segs, _, _ := shellCuts(line)
	return segs
}

// shellCuts is splitShell, and for each command the byte that ended it:
// ; | & a newline ( ) ` $ (for $(), or 0 at the end of the line, and where
// it starts in line: a command is placed in the line by these positions,
// never by a search for its text. The command of a command output has
// quotes of its own, also inside "..." (lineScan). The & of >& and <&
// (2>&1, >&FILE) is part of a redirect, not a command's end, and so is
// the | of >| (a write even when noclobber is set) and of zsh's >>| and
// >&|. ends is nil when a quote is left open.
func shellCuts(line string) (segs []string, ends []byte, starts []int) {
	var cur strings.Builder
	start := 0
	cut := func(end byte, next int) {
		segs, ends, starts = append(segs, cur.String()), append(ends, end), append(starts, start)
		cur.Reset()
		start = next
	}
	var s lineScan
	redirect := false // the byte before was an unquoted, unescaped > or <
	output := false   // ... and it was > or the & of >&
	for i := 0; i < len(line); i++ {
		c := line[i]
		after, afterOut := redirect, output
		redirect, output = false, false
		switch {
		case s.q == '\'':
			if c == '\'' {
				s.q = 0
			}
			cur.WriteByte(c)
		case c == '\\' && i+1 < len(line):
			if line[i+1] == '"' && s.inQuotedTick() {
				s.q ^= '"' // opens or closes a quote of the backquote output's command
			}
			cur.WriteByte(c)
			cur.WriteByte(line[i+1])
			i++
		case s.q == '"' && c == '"':
			s.q = 0
			cur.WriteByte(c)
		case c == '`' || c == '$' && i+1 < len(line) && line[i+1] == '(':
			i += s.output(line, i) - 1
			cut(c, i+1) // a command output: its own command, quoted or not
		case s.q == '"':
			cur.WriteByte(c)
		case c == '\'' || c == '"':
			s.q = c
			cur.WriteByte(c)
		case c == '&' && after:
			output = afterOut
			cur.WriteByte(c)
		case c == '|' && afterOut:
			cur.WriteByte(c)
		case c == ';' || c == '|' || c == '&' || c == '\n' || c == '(' || c == ')':
			s.code(line, i)
			cut(c, i+1)
		default:
			s.code(line, i) // a case or esac word
			redirect, output = c == '>' || c == '<', c == '>'
			cur.WriteByte(c)
		}
	}
	cut(0, len(line))
	if s.q != 0 || slices.ContainsFunc(s.stack, func(f scanFrame) bool { return f.q != 0 }) {
		// an unclosed quote: the shell refuses the line, but be strict and
		// look at every part of it
		starts = []int{0}
		for _, m := range anyOperator.FindAllStringIndex(line, -1) {
			starts = append(starts, m[1])
		}
		return anyOperator.Split(line, -1), nil, starts
	}
	return segs, ends, starts
}

var anyOperator = regexp.MustCompile(`[;|&\n()` + "`" + `"']`)

// stripQuotedHeredocs drops the bodies of <<'EOF' heredocs: the shell does
// not expand them, so they are data (a file's content, a script for python),
// not commands. Unquoted heredocs stay: $(...) in them runs. So does the
// body a shell reads as its script (`bash <<'EOF'`).
func stripQuotedHeredocs(line string) string {
	return applyEdits(line, quotedBodies(line))
}

// quotedBodies are the edits of stripQuotedHeredocs.
func quotedBodies(line string) []textEdit {
	var out []textEdit
	for _, h := range heredocs(line) {
		if h.quoted && !h.script {
			out = append(out, textEdit{start: h.body, end: h.end})
		}
	}
	return out
}

// joinContinuedLines drops each \ and the line break after it, as the
// shell does before it reads words, outside '...': ~/.koma\<newline>ndo
// is ~/.komando. The command of a command output has quotes of its own,
// also inside "..." (lineScan).
func joinContinuedLines(line string) string {
	return applyEdits(line, lineJoins(line))
}

// lineJoins are the edits of joinContinuedLines.
func lineJoins(line string) []textEdit {
	if !strings.Contains(line, "\\\n") {
		return nil
	}
	var out []textEdit
	var s lineScan
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case s.q == '\'':
			if c == '\'' {
				s.q = 0
			}
		case c == '\\' && i+1 < len(line):
			switch {
			case line[i+1] == '\n':
				out = append(out, textEdit{start: i, end: i + 2})
			case line[i+1] == '"' && s.inQuotedTick():
				s.q ^= '"'
			}
			i++
		case c == '`' || c == '$' && i+1 < len(line) && line[i+1] == '(':
			i += s.output(line, i) - 1
		case s.q == '"':
			if c == '"' {
				s.q = 0
			}
		case c == '\'' || c == '"':
			s.q = c
		default:
			s.code(line, i)
		}
	}
	return out
}

// heredoc is a here-document of a shell line: its body is line[body:end],
// quoted says its word is quoted (the shell expands nothing in it), and
// script that a shell reads the body as its script. line[cmd:cmdEnd] is
// the line of commands that holds its <<, as the lexer read it. strip
// marks <<-, and odd a here-document the shells end in different places
// (heredocWord, endHeredocs).
type heredoc struct {
	body, end, cmd, cmdEnd     int
	quoted, script, strip, odd bool
}

// dropHeredocs is line without the bodies of its here-documents that are
// data: the quoted ones, or every one when all is set (the shell globs no
// body). A body a shell reads as its script stays, and so do the command
// outputs of a body whose word is not quoted, which run.
func dropHeredocs(line string, all bool) string {
	var b strings.Builder
	at := 0
	for _, h := range heredocs(line) {
		if h.script || !h.quoted && !all {
			continue
		}
		b.WriteString(line[at:h.body])
		if !h.quoted {
			for _, s := range bodyOutputs(line[h.body:h.end]) {
				b.WriteString(s + "\n")
			}
		}
		at = h.end
	}
	b.WriteString(line[at:])
	return b.String()
}

// bodyOutputs are the command outputs ($(...) and `...`) of a here-document
// body whose word is not quoted: there \ makes the next character text, and
// quotes are text.
func bodyOutputs(body string) []string {
	var out []string
	body = joinBody(body)
	for i := 0; i < len(body); i++ {
		switch c := body[i]; {
		case c == '\\':
			i++
		case c == '`' || c == '$' && i+1 < len(body) && body[i+1] == '(':
			end, _ := outputEnd(body, i)
			out = append(out, body[i:end])
			i = end - 1
		}
	}
	return out
}

// bodyExpands says whether the shell changes the body of a here-document
// whose word is not quoted before a program reads it: a backquote, or a $
// that starts an expansion, without a \ before it.
func bodyExpands(body string) bool {
	body = joinBody(body)
	for i := 0; i < len(body); i++ {
		switch c := body[i]; {
		case c == '\\':
			i++
		case c == '`':
			return true
		case c == '$' && i+1 < len(body):
			if n := body[i+1]; strings.IndexByte("_{([@*#?$!-0123456789", n) >= 0 || 'a' <= n|0x20 && n|0x20 <= 'z' {
				return true
			}
		}
	}
	return false
}

// heredocs are the here-documents of line as the shell reads them: an <<
// outside quotes, comments and arithmetic, not <<<, and its word; the body
// runs from the next line to the line that holds the word alone (tabs in
// front of it allowed), or to the end of the line. $( and ` start over
// inside "...", as the shell runs them. ${...}, $[...] and $'...' hold no
// here-document: inside the first two, quotes and command outputs are
// read, and an open brace or bracket nests, as zsh reads them.
func heredocs(line string) []heredoc {
	out, _, _, _ := scanHeredocs(line)
	return out
}

// scanHeredocs is heredocs, and whether the shells may end a command
// output of line at different places: at a ) of its own (lineScan.paren),
// for a comment or a here-document in it (lexerUnsure, bodiesUnsure),
// which macOS sh and bash read as code of the output, or where the shells
// read a part of the line in ways of their own (readApart, arithUnsure,
// lineScan.tickEndMissed, a $'...' with a \' before its end). comments
// are the comments outside ${...} and the command outputs those shells
// read so, each from its # to its line break. oddHash says a # outside
// quotes, ${...}, $[...] and arithmetic stands where the shells do not
// agree whether it starts a comment (hashOdd).
func scanHeredocs(line string) (out []heredoc, unsure bool, comments []textEdit, oddHash bool) {
	var pending []heredoc
	var words []string
	var at []int // for each pending here-document, the depth of frames of the output it starts in, or -1
	var s lineScan
	lineStart, word := 0, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		s.unsure = s.unsure || readApart(&s, line, i, word) || s.tickEndMissed(i)
		switch {
		case s.q == '\'':
			if c == '\'' {
				s.q = 0
			}
		case c == '\\':
			i++
			word = true
		case strings.HasPrefix(line[i:], "$(("), s.q == 0 && !word && strings.HasPrefix(line[i:], "(("):
			e := arithEnd(line, i) // arithmetic: << shifts
			s.unsure = s.unsure || arithUnsure(line[i:e+1])
			i, word = e, line[i] == '$' // after the )) of a command a # starts a comment
		case c == '`' || c == '$' && i+1 < len(line) && line[i+1] == '(':
			word = c == '`' && s.tickCloses() // the word an output stands in goes on after it
			i += s.output(line, i) - 1
		case c == '$' && i+1 < len(line) && (line[i+1] == '{' || line[i+1] == '['):
			f := scanFrame{close: '}'}
			if line[i+1] == '[' {
				f.close = ']'
			}
			s.push(f)
			s.depth, word = 1, true
			i++
		case s.q == '"':
			if c == '"' {
				s.q = 0
			}
		case c == '$' && i+1 < len(line) && line[i+1] == '\'':
			e := dollarQuoteEnd(line, i) // dash, which has no $'...', ends it at its first '
			s.unsure = s.unsure || e != i+2+strings.IndexByte(line[i+2:], '\'')
			i, word = e, true
		case c == '\'' || c == '"':
			s.q, word = c, true
		case s.in() == '}' && c == '{', s.in() == ']' && c == '[':
			s.depth++
		case s.in() != 0 && c == s.in():
			if s.depth--; s.depth == 0 {
				s.pop()
			}
			word = true
		case s.in() != 0 && strings.HasPrefix(line[i:], "<<"):
			i++ // text in ${...} or $[...]
		case c == '#' && !word:
			oddHash = oddHash || hashOdd(line, i, false)
			from := i
			for i+1 < len(line) && line[i+1] != '\n' {
				i++ // a comment
			}
			s.unsure = s.unsure || s.inOutput() && lexerUnsure(line, from, i+1)
			if !slices.ContainsFunc(s.stack, func(f scanFrame) bool { return f.proc || !f.sub && (!f.tick || f.q == '"') }) {
				comments = append(comments, textEdit{start: from, end: i + 1})
			}
		case c == '(' || c == ')':
			word = s.paren(line, i) // after an output's ), the word it stands in goes on
		case strings.HasPrefix(line[i:], "<<<"):
			i, word = i+2, false
		case strings.HasPrefix(line[i:], "<<"):
			h, w, k := heredocAt(line, i, lineStart)
			pending, words, at = append(pending, h), append(words, w), append(at, -1)
			if s.inOutput() {
				at[len(at)-1] = len(s.stack)
			}
			i, word = k-1, false
		case c == '\n':
			done, pos := endHeredocs(line, i+1, pending, words)
			out, s.unsure = append(out, done...), s.unsure || bodiesUnsure(line, done, at, len(s.stack))
			pending, words, at = nil, nil, nil
			i, lineStart, word = pos-1, pos, false
		case strings.ContainsRune(" \t;&|<>", rune(c)):
			word = false
		default:
			if !word {
				s.word(line, i)
			}
			oddHash = oddHash || c == '#' && s.in() == 0 && hashOdd(line, i, true)
			word = true
		}
	}
	return out, s.unsure, comments, oddHash
}

// hashOdd says whether the shells may not agree that the # at i of line
// starts a comment, or not, where the guard reads it inside a word or
// not. Every shell starts one after a blank, a line break, ;, & or | (bash
// reads a word after ), < or >) and reads one as part of the word after a
// letter, a digit or one of $_./:=@%+,~ (zsh starts a comment after its
// &!, macOS sh and bash after >&- and <&-).
func hashOdd(line string, i int, inWord bool) bool {
	if inWord {
		return strings.IndexByte(alnum+"$_./:=@%+,~", line[i-1]) < 0
	}
	return i > 0 && strings.IndexByte(" \t\n;&|", line[i-1]) < 0
}

// dollarQuoteEnd is where the $'...' at i of line ends: there \ makes the
// next character text, a \' too.
func dollarQuoteEnd(line string, i int) int {
	for i += 2; i < len(line) && line[i] != '\''; i++ {
		if line[i] == '\\' {
			i++
		}
	}
	return i
}

// heredocAt reads the << at i of line, in the command that starts at
// lineStart: the here-document, its word (heredocWord), and where the word
// ends. A word that is not plain (plainHeredocWord, plainAfterWord) is odd.
func heredocAt(line string, i, lineStart int) (heredoc, string, int) {
	j := i + 2
	strip := j < len(line) && line[j] == '-'
	if strip {
		j++
	}
	for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	w, k, quoted := heredocWord(line, j)
	odd := !plainHeredocWord(line[j:k]) || !plainAfterWord(line[k:])
	segs := splitShell(line[lineStart:i])
	prog, _ := program(shellWords(segs[len(segs)-1]))
	h := heredoc{cmd: lineStart, quoted: quoted, strip: strip, odd: odd, script: isShell(filepath.Base(prog))}
	return h, w, k
}

// alnum are the letters and digits.
const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// plainHeredocWord says whether raw, the word of a here-document as
// written, is plain: letters, digits, _ and -, bare, in '...', in "..." or
// after one \. Bare digits are not: before < or > bash reads them as a
// file descriptor.
func plainHeredocWord(raw string) bool {
	switch {
	case len(raw) > 2 && (raw[0] == '\'' || raw[0] == '"') && raw[len(raw)-1] == raw[0]:
		raw = raw[1 : len(raw)-1]
	case strings.HasPrefix(raw, `\`):
		raw = raw[1:]
	case strings.Trim(raw, "0123456789") == "":
		return false
	}
	return raw != "" && strings.Trim(raw, alnum+"_-") == ""
}

// plainAfterWord says whether rest, the line right after the word of a
// here-document, ends the word in every shell: it is empty or starts with
// a blank, a line break or operators with no ( after them (bash and zsh
// take a <(F) or >(F) glued to the word into it).
func plainAfterWord(rest string) bool {
	ops := strings.TrimLeft(rest, ";&|)<>")
	return rest == "" || strings.IndexByte(" \t\n", rest[0]) >= 0 || len(ops) < len(rest) && !strings.HasPrefix(ops, "(")
}

// heredocWord reads the word of a here-document at line[j:] as the shells
// read it: to a blank or an operator outside quotes, with its quotes and
// \ removed (in "..." a \ goes only before $ ` " \), and a \ and line
// break dropped first, which quotes nothing. quoted says a quote or \
// stood in it.
func heredocWord(line string, j int) (w string, k int, quoted bool) {
	var b strings.Builder
	var q byte
	for k = j; k < len(line); k++ {
		c := line[k]
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
				continue
			}
		case c == '\\' && k+1 < len(line):
			if k++; line[k] == '\n' {
				continue
			}
			quoted = true
			if q == '"' && !strings.ContainsRune("$`\"\\", rune(line[k])) {
				b.WriteByte('\\')
			}
			c = line[k]
		case q == '"':
			if c == '"' {
				q = 0
				continue
			}
		case c == '\'' || c == '"':
			q, quoted = c, true
			continue
		case strings.IndexByte(wordStops, c) >= 0:
			return b.String(), k, quoted
		}
		b.WriteByte(c)
	}
	return b.String(), k, quoted
}

// wordStops end a word outside quotes.
const wordStops = " \t\n;&|<>()"

// endHeredocs gives the here-documents pending, whose words are words, with
// their bodies read from line[pos:], the text after the line break that
// ends their line; and where the line goes on after the last body. A body
// ends at a line that is its word (docLine, bodyEnds), with tabs in front of it
// only for <<-; one v0.33.0 ended at another line (oldBodyEnds) is odd.
func endHeredocs(line string, pos int, pending []heredoc, words []string) ([]heredoc, int) {
	var out []heredoc
	cmdEnd := pos - 1 // the line break that ends the line of the <<s
	for n, h := range pending {
		h.body, h.end, h.cmdEnd = pos, len(line), cmdEnd
		for pos < len(line) {
			next, parts := docLine(line, pos, !h.quoted)
			if bodyEnds(parts, words[n], h.strip) {
				h.end, h.odd, pos = pos, h.odd || len(parts) > 1, next
				break
			}
			h.odd, pos = h.odd || oldBodyEnds(parts, words[n]), next
		}
		pos = min(pos, len(line))
		out = append(out, h)
	}
	return out, pos
}

var (
	// reading the passphrase's value; setting it (KOMANDO_VAULT_PASS=...) is fine
	procEnviron    = regexp.MustCompile(`/proc/[^\s'"]*environ\b`)
	readsVaultPass = regexp.MustCompile(`\$\{?KOMANDO_VAULT_PASS\b|printenv\s+KOMANDO_VAULT_PASS\b`)
	envAssign      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=`)
	remoteSpec     = regexp.MustCompile(`^([A-Za-z0-9_.-]+@)?[A-Za-z0-9_.-]+:`)
)

// checkShell looks at each simple command of a shell line, keeping track of
// `cd` so relative paths are read from the right folder. Arguments of
// komando itself pass: komando checks the local files it reads itself
// (readLocalFile), and the rest are paths on servers, which it masks. cwd,
// before any cd of the line, is the project in use.
func checkShell(cl *call, line, home, cwd string) guardDecision {
	if strings.Contains(line, outerName) {
		return deny("the line uses the name %s..., which komando's guard keeps for itself; name the variable otherwise", outerName)
	}
	if strings.ContainsAny(prepareLine(line).text, unknownOutput+literalDollar+literalTilde) {
		return deny("the line holds a character of Unicode's private use area (U+E000 to U+E002) that komando's guard keeps for itself; write the line without it")
	}
	vars := lineVars{startVar: {cwd, realPath(cwd)}}
	if dirs := agentFoldersInUse(cwd); dirs != nil {
		vars[inUseVar] = dirs
	}
	if onlyLookup(line) {
		vars[onlyLookupVar] = nil // decided once, for the whole line
	}
	d := checkShellIn(cl, line, home, cwd, 0, vars)
	d.Reason = unmark(d.Reason)
	return d
}

// guardDepth is how many shells, evals and command outputs inside each
// other the guard reads; a line that goes deeper is refused.
const guardDepth = 3

func tooDeep() guardDecision {
	return deny("the line nests shells, evals or command outputs more than %d deep, deeper than komando's guard reads; run the inner command on its own", guardDepth)
}

// checkSimple checks the simple command seg, read one way its wrappers may
// read (wrapperReadings), and gives the working folder after it. rline is
// the line without its command outputs. own collects the texts its
// program runs that checkProgram reads where the line is (not in another
// folder: env -C DIR).
func checkSimple(cl *call, rline, seg string, vars lineVars, home, cwd string, depth int, own ownTexts, cmd bool) (string, guardDecision) {
	// a script the program runs has its own variables (commandView)
	seg, vars, child := commandView(cl, seg, vars, home, cwd)
	// a redirect can stand before the program (>out bash -c ...): the
	// program and its arguments are the words without the redirects
	mwords, mglobs := shellWordsGlob(dropRedirects(seg))
	mprog, margs := program(mwords)
	rseg := strings.ReplaceAll(seg, unknownOutput, "")
	words, globs := shellWordsGlob(dropRedirects(rseg))
	// the same words with each $ and ~ the shell gives as text marked
	// (literalMarks), for the checks of the files they name
	lwords, lmwords := shellWords(dropRedirects(literalMarks(rseg, true))), shellWords(dropRedirects(literalMarks(seg, true)))
	if d := checkShellVars(words, rline, depth); d.Deny {
		return cwd, d
	}
	if d := checkStartFiles(cl, words, vars, home, cwd); d.Deny {
		return cwd, d
	}
	prog, args := program(words)
	if cmd && prog != "" && !hasNote(vars, splitOutputsVar) {
		if d := checkProgramWord(prog, globs[len(words)-len(args)-1]); d.Deny {
			return cwd, d
		}
	}
	if prog == "" && mprog != "" {
		prog = unknownOutput // "$(...)": a program the guard cannot name
	}
	base := filepath.Base(prog)
	if d := firstDeny(checkRunLaterSettings(cl, base, margs, vars, home, cwd), checkContainerMounts(cl, base, margs, vars, home, cwd), checkOutputVars(filepath.Base(mprog), margs, seg, vars), checkParallelValues(base, margs), checkFrontInstall(cl, base, mwords, margs, vars, home, cwd)); d.Deny {
		return cwd, d
	}
	// env -C DIR and sudo -D DIR run the program in DIR; the shell stays
	run, chdir := wrapperCwd(cl, lmwords, vars, home, cwd)
	if d := checkGuardFiles(cl, rline, rseg, prog, args, home, cwd, run); d.Deny {
		return cwd, d
	}
	if d := checkWrites(cl, seg, vars, home, cwd, run); d.Deny {
		return cwd, d
	}
	// the files the shell opens for the redirects, for every program:
	// komando reads the files its own words name itself, not those
	tw, tg := redirectWords(literalMarks(rseg, true))
	if d := checkReadWords(cl, base, tw, tg, nil, vars, home, cwd); d.Deny {
		return cwd, d
	}
	if d := checkLostRedirects(cl, tw, vars, home, cwd); d.Deny {
		return cwd, d
	}
	if prog == "" && envWithoutProgram(words) {
		return cwd, dumpRefusal()
	}
	if prog == "" || base == "komando" {
		// the wrappers' own words, whatever they run: xargs -a FILE gives
		// FILE's words to komando, or prints them with no program; an
		// assignment reads no file, an option's value shaped NAME=value does
		assigns := readWrappers(words, nil).assigns
		var ww []string
		var wg []bool
		for j, w := range lwords[:len(words)-len(args)] {
			if !slices.Contains(assigns, j) {
				ww, wg = append(ww, w), append(wg, globs[j])
			}
		}
		if d := checkReadWords(cl, base, ww, wg, nil, vars, home, run); d.Deny {
			return cwd, d
		}
		return cwd, allow()
	}
	if run != cwd {
		own = nil
	}
	pvars := programVars(prefixVars(cl, mwords, vars, home, cwd), vars)
	if shellDirCommands[base] || base == "find" {
		margs = lmwords[len(lmwords)-len(margs):] // the folders cd and find go to: a quoted ~ or $ is text
	}
	next, d := checkProgram(cl, base, args, margs, mglobs, pvars, child, home, run, depth, own)
	if d.Deny {
		return cwd, d
	}
	if d := checkSplitArgs(cl, base, rseg, args, pvars, child, home, run, depth); d.Deny {
		return cwd, d
	}
	if shellDirCommands[base] {
		next = wrappedDir(words, len(words)-len(args)-1, next, cwd)
	}
	if d := checkReadWords(cl, base, lwords, globs, lwords[len(lwords)-len(args):], vars, home, next); d.Deny {
		return cwd, d
	}
	next, d = checkValuePrograms(cl, seg, vars, child, home, next, depth, cmd)
	if d.Deny || chdir {
		return cwd, d
	}
	return next, allow()
}

// checkProgram checks what the program base does beyond the files it
// names: a cd, a script it runs, a command it refuses outright. args are
// its arguments with command outputs left out, margs with them in
// (mglobs are margs' globs and those before). vars are the line's
// variables, child the ones a script base runs now has (commandView; nil:
// vars). It gives the working folder after it, and adds each text it reads
// as a line to own (nil: none).
func checkProgram(cl *call, base string, args, margs []string, mglobs []bool, vars, child lineVars, home, cwd string, depth int, own ownTexts) (string, guardDecision) {
	if child == nil {
		child = vars
	}
	switch {
	case base == "cd" || base == "chdir" || base == "pushd": // chdir is zsh's cd
		cwd = cdTarget(cl, base, margs, vars, home, cwd)
		if why := secretPath(cl, cwd, home); cwd != "" && why != "" {
			return cwd, deny("%s is %s. komando keeps it away from AI agents; ask the user if you need something from it%s", cwd, why, viaKomando(why))
		}
	case base == "popd":
		cwd = lostDir
	case isShell(base) || base == "eval" || base == "trap":
		// the script of `bash -c '...'`, `bash -lc '...'`, `eval '...'`
		// and `trap '...' SIGNAL` is a shell line too
		script := shellScript(margs)
		switch base {
		case "eval":
			script = strings.Join(margs, " ")
		case "trap":
			script = trapScript(margs)
		}
		if script != "" && depth >= guardDepth {
			return cwd, tooDeep()
		}
		if script != "" {
			own.add(script)
			// the script's variables: the child's, or for trap the line's
			sv := child
			if base == "trap" {
				sv = withoutCdHome(vars)
			}
			if d := checkShellIn(cl, script, home, cwd, depth+1, sv); d.Deny {
				return cwd, d
			}
		}
		if base == "eval" {
			cwd = lostDir // the script may cd
		}
	case base == "source" || base == ".":
		cwd = lostDir
	case base == "alias":
		// an alias's text runs where a later command names it
		for _, a := range margs {
			if _, text, ok := strings.Cut(a, "="); ok && text != "" {
				if depth >= guardDepth {
					return cwd, tooDeep()
				}
				own.add(text)
				if d := checkShellIn(cl, text, home, cwd, depth+1, withoutCdHome(vars)); d.Deny {
					return cwd, d
				}
			}
		}
	case base == "find":
		if d := checkFind(cl, margs, mglobs[len(mglobs)-len(margs):], child, home, cwd, depth); d.Deny {
			return cwd, d
		}
	case base == "watch" || scriptOption[base]:
		// watch runs its words, and script, su, runuser and flock
		// their -c text, as a shell line
		if script := commandScript(base, margs); script != "" {
			if depth >= guardDepth {
				return cwd, tooDeep()
			}
			own.add(script)
			if d := checkShellIn(cl, script, home, cwd, depth+1, child); d.Deny {
				return cwd, d
			}
		}
	case base == "ssh" || base == "scp" || base == "sftp" || base == "mosh" || base == "sshpass":
		return cwd, deny("use komando for servers (`komando host ssh exec`, `komando copy`), not %s: komando checks every command, hides secrets and keeps an audit log", base)
	case base == "rsync":
		for _, a := range args {
			if !strings.HasPrefix(a, "-") && !strings.Contains(a, "://") && remoteSpec.MatchString(a) {
				return cwd, deny("use `komando copy` for servers, not rsync")
			}
		}
	case variableRefusal(base, args, margs).Deny:
		return cwd, variableRefusal(base, args, margs)
	case base == "security":
		for _, a := range args {
			if a == "-w" || a == "-g" || a == "dump-keychain" || a == "export" {
				return cwd, deny("reading passwords from the keychain is for the user only")
			}
		}
	}
	return cwd, allow()
}

// checkReadWords refuses a command whose words name a secret path, or that
// reads all of a folder holding one (recursiveReader): words and globs are
// the command's, args its arguments.
func checkReadWords(cl *call, base string, words []string, globs []bool, args []string, vars lineVars, home, cwd string) guardDecision {
	names := false
	switch base {
	case "echo", "printf", "touch", "mkdir", "ls", "test", "[":
		// they name files without reading them; a wrapper before them
		// may read one (xargs -a FILE echo)
		if args == nil {
			return allow()
		}
		names = true
	}
	recursive := recursiveReader(base, args)
	first := len(words) - len(args) // where the arguments start
	operands, paths := fileOperands(base, args)
	wcwd := cwd
	for j := 0; j < len(words); j++ {
		w := words[j]
		if names && j >= first {
			break
		}
		if j >= first {
			isDir, dw := dirOptionAt(base, w)
			switch {
			case isDir:
				// tar -C DIR, git -C DIR, make --directory=DIR, tar -CDIR: the
				// words after it are read from DIR
				if dw == "" {
					if j+1 == len(words) {
						continue
					}
					j++
					dw = words[j]
				}
				var why string
				if wcwd, why = optionDir(cl, dw, vars, home, wcwd); why != "" {
					return deny("%s is %s. komando keeps it away from AI agents; ask the user if you need something from it%s", dw, why, viaKomando(why))
				}
				continue
			case base == "find" && findPattern[w]:
				j++ // a name pattern: find lists names; -exec, which reads, is checked
				continue
			}
		}
		values, _ := vars.expand(cl, w, home, wcwd)
		for _, v := range values {
			if _, val, ok := strings.Cut(v, "="); ok && j >= first && strings.HasPrefix(v, "--") {
				v = val // git --work-tree=DIR names DIR
			}
			glob := globs[j] && !strings.HasPrefix(w, "-") || v != w && v != unmark(w) && wordHasGlob(v)
			name, operand := lostOperand(v, wcwd, j-first, operands)
			if !wordIsPath(cl, v, home, wcwd) && !glob && v != "environ" && !operand { // environ: /proc/PID/environ from a cd
				continue
			}
			// read from a folder the guard cannot know, as checkWritten reads a write there
			if wcwd == lostDir && !filepath.IsAbs(guardPath(cl, name, home)) && lostRead(cl, name, home, recursive) {
				return deny(lostReadWhy, w)
			}
			if why := vars.unknownFolderRead(cl, w, v, home, wcwd, glob, recursive && j >= first); why != "" {
				return deny("%s", why)
			}
			if why := secretWord(cl, v, home, wcwd, glob); why != "" {
				return secretDeny(w, why, spaceTextHint(v), removingPrograms[base])
			}
			if recursive && j >= first && !strings.HasPrefix(v, "-") {
				if d := checkWholeRead(cl, w, v, base, glob, home, wcwd); d.Deny {
					return d
				}
			}
		}
	}
	if recursive && args != nil && !paths && wcwd == lostDir && readsHere[base] {
		return deny("%s with no folder word reads all of the folder a cd on this line moved to, which komando's guard cannot know before the line runs; name the folder by its full path, or - to read a pipe", base)
	}
	return allow()
}

// findPattern are find's tests that take a name pattern.
var findPattern = map[string]bool{"-name": true, "-iname": true, "-path": true, "-ipath": true, "-wholename": true, "-iwholename": true, "-regex": true, "-iregex": true, "-lname": true, "-ilname": true}
