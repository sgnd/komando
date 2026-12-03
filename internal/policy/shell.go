package policy

import (
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Token is one word of a shell command line, with its quotes removed, or an
// operator: ; | || & && ( ) or a redirect (> >> >| &> &>> <> >& < << <<< <&).
// A line break and ;; are both ";".
type Token struct {
	Text   string
	Op     bool
	Quoted bool // the word had quotes or backslashes in it
	// Expands: the word has a $ or ` the shell expands when it runs (a
	// variable, $1, a command substitution), so its value is not Text
	Expands bool
	// Brace: the word has an unquoted {a,b} or {1..3}, which bash expands
	// into several words before the command runs
	Brace bool
	// Code: the word has an expansion bash may evaluate as code: anything
	// in ${ } but a plain name (${x@P}, ${x:=v}, ${a[i]}, ${x:n}) or $[ ]
	Code bool
	// Body is, on the word after <<, the text of the here-document as the
	// program reads it: in an unquoted one, \$ \` \\ and line joins undone
	Body string
	// Proc is, on a word that is one substitution ($( ), "$( )" or <( )),
	// its line
	Proc *SubLine
	// Fd is, on a redirect, the descriptor word before it: 2 in 2>f
	Fd string
	// Read is Text as the expansion readers take it (expansionOnly,
	// withoutExpansions, programVariable): each $NAME that a quote, a
	// backslash or a substitution ended is written ${NAME} when a name
	// character follows ("$x"rm is ${x}rm); "" when it is Text. Text stays
	// the shell's literal word for every other reader: a here-document's
	// delimiter, the read-only list, Plain, the approval text.
	Read string
}

// read is the word as the expansion readers take it (Token.Read).
func (t Token) read() string {
	if t.Read != "" {
		return t.Read
	}
	return t.Text
}

// SubLine is the line in a substitution that is a whole word. What it
// prints is worked out once, however many readers ask (subScript).
type SubLine struct {
	Toks []Token
	File bool // <( ): the word names a file that holds the output
	text string
	done bool
}

// Sub stands in a word for a command substitution: $( ), ` `, <( ) or >( ).
const Sub = "$(...)"

// Tokens splits a shell command line the way bash reads it, closely enough
// for the safety checks: quotes and backslashes are removed, $'...' is
// decoded, and the text of each command substitution is a command line of
// its own, returned after the first one (the word that held it shows Sub).
// Comments are left out, and so is the body of a here-document (only the
// $( ) and ` ` in an unquoted one are kept, as lines of their own; the
// word after << holds the body).
// It never fails: text it cannot read stays words, which the checks treat
// with suspicion; Lex says what it could not read.
func Tokens(s string) [][]Token {
	lines, _ := Lex(s)
	return lines
}

// Lex is Tokens, and also says what it could not read: an unclosed quote,
// ` or $( ). Bash refuses such a line, or reads it in a way the checks may
// not, so a check that must be sure treats it as unknown.
func Lex(s string) (lines [][]Token, bad string) {
	defer func() {
		if recover() != nil { // a reader that crashes reads nothing: the text stays one word
			lines, bad = [][]Token{{{Text: s}}}, lexFailed
		}
	}()
	l := &lexer{s: s}
	first := readLine(l)
	return append([][]Token{first}, l.subs...), l.bad
}

// lexFailed is what Lex says when its reader crashed on the text.
const lexFailed = "a line the reader failed on"

// readLine reads the first line; a test replaces it to make it crash. It
// is set in init: the lexer calls Lex again for ` ` text.
var readLine func(l *lexer) []Token

func init() { readLine = func(l *lexer) []Token { return l.line(false) } }

type lexer struct {
	s        string
	i        int
	subs     [][]Token
	bad      string    // the first thing it could not read
	heredocs []heredoc // started on this line; the bodies come after it
	docAt    int       // just after the last <<
	dq       []Token   // the line of the last $( ) in the last "..."
	// nameAt is one past where an unbraced $NAME of an expansion starts in
	// the word being read (0: none); names are the ones a quote, a
	// backslash or a substitution ended, as [start, end) in the word
	// (trackName, partEnds, braceNames)
	nameAt int
	names  [][2]int
}

// trackName follows an unbraced $NAME that an expansion writes at at in
// the word: c is the character written there, next the one after it.
func (l *lexer) trackName(at int, c, next byte) {
	switch {
	case c == '$' && (next == '_' || next >= 'A' && next <= 'Z' || next >= 'a' && next <= 'z'):
		l.nameAt = at + 1
	case l.nameAt > 0 && (c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'):
	default:
		l.nameAt = 0
	}
}

// partEnds is a quote, a backslash or a substitution at at in the word:
// it ends a $NAME before it, as it does for bash ("$x"rm is $x and rm).
func (l *lexer) partEnds(at int) {
	if l.nameAt > 0 {
		l.names = append(l.names, [2]int{l.nameAt - 1, at})
		l.nameAt = 0
	}
}

// braceNames writes each $NAME that a part ended, and that a name
// character follows, as ${NAME}, so the word's text says where the name
// ends: "$x"rm is ${x}rm, not $xrm.
func (l *lexer) braceNames(w string) string {
	for i := len(l.names) - 1; i >= 0; i-- {
		from, to := l.names[i][0], l.names[i][1]
		if to < len(w) && from < to && w[from] == '$' && nameChar(w[to]) {
			w = w[:from] + "${" + w[from+1:to] + "}" + w[to:]
		}
	}
	return w
}

func nameChar(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

type heredoc struct {
	delim         string
	quoted, strip bool // <<'EOF': no substitutions; <<-: leading tabs go
	toks          *[]Token
	at            int  // toks[at] is the word after <<, which gets the body
	unsure        bool // a \r before the word: the shell's delimiter starts with it
}

func (l *lexer) fail(what string) {
	if l.bad == "" || what == lexFailed { // a crash wins: Check must stop on it
		l.bad = what
	}
}

// cmdKeywords come before a command, so the word after them is in command
// position (case is a keyword only there).
var cmdKeywords = map[string]bool{"then": true, "do": true, "else": true, "elif": true, "if": true,
	"while": true, "until": true, "{": true, "!": true, "time": true}

// line reads tokens up to the end, or in a $( ) up to its closing ).
func (l *lexer) line(inSub bool) []Token {
	var toks []Token
	var cur strings.Builder
	inWord, quoted, expands, marks, proc := false, false, false, wordMarks{}, (*SubLine)(nil) // marks: {a,b}, ${x@P}; proc: a substitution word
	depth := 0                                                                                // ( opened in this line
	cases := 0                                                                                // case ... esac open in this line: its ) end patterns
	delim, strip := false, false                                                              // the next word ends a here-document; <<-
	word := func() {
		if inWord {
			t := Token{Text: cur.String(), Quoted: quoted, Expands: expands, Brace: marks.brace == 3, Code: marks.code, Proc: proc}
			if r := l.braceNames(t.Text); r != t.Text {
				t.Read = r
			}
			start := len(toks) == 0 || toks[len(toks)-1].Op || cmdKeywords[toks[len(toks)-1].Text]
			switch {
			case delim:
				l.heredocs = append(l.heredocs, l.heredoc(t.Text, quoted, strip, &toks))
				delim = false
			case !quoted && t.Text == "case" && start:
				cases++
			case !quoted && t.Text == "esac" && cases > 0:
				cases--
			}
			toks = append(toks, t)
		}
		cur.Reset()
		inWord, quoted, expands, proc = false, false, false, nil
		marks = wordMarks{}
		l.nameAt, l.names = 0, nil
	}
	op := func(o string, n int) {
		word()
		toks = append(toks, Token{Text: o, Op: true})
		l.i += n
	}
	s := l.s
	for l.i < len(s) {
		c := s[l.i]
		next := byte(0)
		if l.i+1 < len(s) {
			next = s[l.i+1]
		}
		switch {
		case c == '#' && !inWord: // a comment, to the end of the line
			for l.i < len(s) && s[l.i] != '\n' {
				l.i++
			}
		case c == '\'':
			l.partEnds(cur.Len())
			j := strings.IndexByte(s[l.i+1:], '\'')
			if j < 0 {
				l.fail("an unclosed '")
				j = len(s) - l.i - 1
			}
			cur.WriteString(s[l.i+1 : l.i+1+j])
			inWord, quoted = true, true
			l.i = min(l.i+j+2, len(s)) // past the closing ', or the end when there is none
		case c == '"':
			l.partEnds(cur.Len())
			l.i++
			e, code := l.dquote(&cur)
			l.partEnds(cur.Len())
			expands, marks.code, proc = expands || e, marks.code || code, l.dqSub(proc)
			inWord, quoted = true, true
		case c == '\\' && next == '\n': // a line continuation
			l.i += 2
		case c == '\\':
			l.partEnds(cur.Len())
			if l.i+1 < len(s) {
				cur.WriteByte(next)
			}
			inWord, quoted = true, true
			l.i = min(l.i+2, len(s)) // a \ at the very end escapes nothing
		case c == '$' && next == '\'':
			l.partEnds(cur.Len())
			l.i += 2
			cur.WriteString(l.ansiC())
			inWord, quoted = true, true
		case c == '$' && next == '"':
			l.partEnds(cur.Len())
			l.i += 2
			e, code := l.dquote(&cur)
			l.partEnds(cur.Len())
			expands, marks.code, proc = expands || e, marks.code || code, l.dqSub(proc)
			inWord, quoted = true, true
		case c == '$' && next == '(', (c == '<' || c == '>') && next == '(':
			l.partEnds(cur.Len())
			l.i += 2
			l.subs = append(l.subs, l.subLine())
			proc = l.lastSub(!inWord, c == '<')
			cur.WriteString(Sub)
			inWord, expands = true, true
		case c == '`':
			l.partEnds(cur.Len())
			l.i++
			l.backquote()
			cur.WriteString(Sub)
			inWord, expands = true, true
		case c == ' ' || c == '\t' || c == '\r':
			word()
			l.i++
		case c == '\n':
			op(";", 1)
			l.heredocBodies()
		case c == ';':
			n := 1
			for n < 3 && l.i+n < len(s) && (s[l.i+n] == ';' || s[l.i+n] == '&') {
				n++
			}
			op(";", n)
		case c == '|' || c == '&':
			op(pipeOp(s[l.i:]))
		case c == '(':
			depth++
			op("(", 1)
		case c == ')':
			word() // esac) closes the case first
			if inSub && depth == 0 && cases == 0 {
				l.i++
				return toks
			}
			depth = max(depth-1, 0)
			op(")", 1)
		case c == '<' || c == '>':
			fd := ""
			if inWord && !quoted && fdWord(cur.String()) { // 2>file, {fd}>file: the word before is the descriptor
				fd, inWord = cur.String(), false
				cur.Reset()
			}
			o := redirectOp(s[l.i:])
			n, doc := len(o), o == "<<" || o == "<<-"
			if doc {
				o = "<<"
			}
			op(o, n)
			toks[len(toks)-1].Fd = fd
			if doc {
				delim, strip, l.docAt = true, n == 3, l.i
			}
		default:
			if c == '$' && next != 0 && strings.IndexByte(" \t\n;&|()<>", next) < 0 {
				expands = true // $NAME, ${NAME}, $1, $@ ...
			}
			marks.see(s, l.i)
			l.trackName(cur.Len(), c, next)
			cur.WriteByte(c)
			inWord = true
			l.i++
		}
	}
	word()
	if inSub {
		l.fail("an unclosed $(")
	}
	return toks
}

// pipeOp is the operator that starts s, which starts with | or &, and
// its length: || |& | && &>> &> &. |& is written |, as the pipe it is.
func pipeOp(s string) (string, int) {
	for _, o := range []string{"||", "&&", "&>>", "&>"} {
		if strings.HasPrefix(s, o) {
			return o, len(o)
		}
	}
	if strings.HasPrefix(s, "|&") {
		return "|", 2
	}
	return s[:1], 1
}

// wordMarks follows, through the unquoted characters of a word, what bash
// does to it before the command runs. brace is 1 after a {, 2 once a , or
// .. is in it, 3 when it closes: {a,b} or {1..3}, which bash expands into
// several words. code is an expansion bash evaluates (see codeExpansion).
type wordMarks struct {
	brace int
	code  bool
}

// see looks at the unquoted character s[i].
func (m *wordMarks) see(s string, i int) {
	c, next := s[i], byte(0)
	if i+1 < len(s) {
		next = s[i+1]
	}
	switch {
	case c == '$':
		m.code = m.code || next == '[' || next == '{' && !plainParam.MatchString(s[i:])
	case c == '{' && (i == 0 || s[i-1] != '$') && m.brace == 0:
		m.brace = 1
	case m.brace == 1 && (c == ',' || c == '.' && next == '.'):
		m.brace = 2
	case m.brace == 2 && c == '}':
		m.brace = 3
	}
}

var plainParam = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!-])\}`)

// codeExpansion: s (the inside of a "..." word) has a ${ } that is more
// than a plain name, or a $[ ]. Bash
// evaluates such a thing: ${x@P} runs the $( ) in x's value, ${a[i]} and
// ${x:n} do arithmetic, which runs the $( ) in a subscript, ${x:=v} sets x.
func codeExpansion(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == '$' && s[i+1] == '[':
			return true
		case s[i] == '$' && s[i+1] == '{' && !plainParam.MatchString(s[i:]):
			return true
		}
	}
	return false
}

// lastSub is the line of the substitution just read, when it starts a
// word, else nil. file says it is a <( ).
func (l *lexer) lastSub(starts, file bool) *SubLine {
	if !starts {
		return nil
	}
	return &SubLine{Toks: l.subs[len(l.subs)-1], File: file}
}

// dqSub is the line of the $( ) in the "..." just read, else proc.
func (l *lexer) dqSub(proc *SubLine) *SubLine {
	if l.dq == nil {
		return proc
	}
	return &SubLine{Toks: l.dq}
}

func redirectOp(s string) string {
	for _, o := range []string{"<<<", "<<-", "<<", "<>", "<&", ">>", ">|", ">&"} {
		if strings.HasPrefix(s, o) {
			return o
		}
	}
	return s[:1]
}

// fdWord: 2 in 2>file, {fd} in {fd}>file. Only digits or a {name} are a
// descriptor: in echo hi>file the word hi is an argument.
func fdWord(w string) bool {
	if n := len(w); n > 2 && w[0] == '{' && w[n-1] == '}' {
		for i := 1; i < n-1; i++ {
			if c := w[i]; !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 1 && c >= '0' && c <= '9') {
				return false
			}
		}
		return true
	}
	return w != "-" && IsDescriptor(w)
}

// dquote reads a "..." string after its opening quote. In it, \ escapes
// only $ ` " \ and a line break, and $( ) and ` ` still run commands. It
// says whether the string has something the shell expands.
func (l *lexer) dquote(cur *strings.Builder) (expands, code bool) {
	s := l.s
	from := l.i
	l.dq = nil
	defer func() { code = codeExpansion(s[from:l.i]) }()
	for l.i < len(s) {
		c := s[l.i]
		switch {
		case c == '"':
			l.i++
			return expands, false
		case c == '\\' && l.i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[l.i+1]) >= 0:
			l.partEnds(cur.Len())
			if s[l.i+1] != '\n' {
				cur.WriteByte(s[l.i+1])
			}
			l.i += 2
		case c == '$' && l.i+1 < len(s) && s[l.i+1] == '(':
			l.partEnds(cur.Len())
			l.i += 2
			l.subs = append(l.subs, l.subLine())
			l.dq = l.subs[len(l.subs)-1]
			cur.WriteString(Sub)
			expands = true
		case c == '`':
			l.partEnds(cur.Len())
			l.i++
			l.backquote()
			cur.WriteString(Sub)
			expands = true
		default:
			if c == '$' && l.i+1 < len(s) && s[l.i+1] != '"' && s[l.i+1] != ' ' {
				expands = true
			}
			next := byte(0)
			if l.i+1 < len(s) {
				next = s[l.i+1]
			}
			l.trackName(cur.Len(), c, next)
			cur.WriteByte(c)
			l.i++
		}
	}
	l.fail(`an unclosed "`)
	return expands, false
}

// backquote reads a `...` substitution after its opening quote: the text up
// to the closing one, with \$ \` and \\ unescaped, is a command line.
func (l *lexer) backquote() {
	s := l.s
	var b strings.Builder
	for l.i < len(s) && s[l.i] != '`' {
		if s[l.i] == '\\' && l.i+1 < len(s) && strings.IndexByte("$`\\", s[l.i+1]) >= 0 {
			l.i++
		}
		b.WriteByte(s[l.i])
		l.i++
	}
	if l.i >= len(s) {
		l.fail("an unclosed `")
	} else {
		l.i++ // the closing `
	}
	lines, bad := Lex(b.String())
	l.subs = append(l.subs, lines...)
	if bad != "" {
		l.fail(bad)
	}
}

// ansiC decodes a $'...' string after its opening quote: $'\x72m' is rm.
func (l *lexer) ansiC() string {
	s := l.s
	var b strings.Builder
	digits := func(base, most int) (rune, bool) {
		v, n := 0, 0
		for n < most && l.i < len(s) {
			d := strings.IndexByte("0123456789abcdef", s[l.i]|0x20)
			if d < 0 || d >= base {
				break
			}
			v = v*base + d
			l.i++
			n++
		}
		return rune(v), n > 0
	}
	for l.i < len(s) && s[l.i] != '\'' {
		c := s[l.i]
		l.i++
		if c != '\\' || l.i >= len(s) {
			b.WriteByte(c)
			continue
		}
		e := s[l.i]
		l.i++
		if r := strings.IndexByte("abtnvfr", e); r >= 0 {
			b.WriteByte(byte(7 + r)) // \a=7 \b=8 \t=9 \n=10 \v=11 \f=12 \r=13
			continue
		}
		switch e {
		case 'e', 'E':
			b.WriteByte(27)
		case 'c':
			if l.i < len(s) {
				b.WriteByte(s[l.i] & 0x1f)
				l.i++
			}
		case 'x', 'u', 'U':
			most := map[byte]int{'x': 2, 'u': 4, 'U': 8}[e]
			if r, ok := digits(16, most); !ok {
				b.WriteString("\\" + string(e))
			} else if e == 'x' {
				b.WriteByte(byte(r))
			} else if utf8.ValidRune(r) {
				b.WriteRune(r)
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			l.i--
			r, _ := digits(8, 3)
			b.WriteByte(byte(r))
		case '\\', '\'', '"', '?':
			b.WriteByte(e)
		default:
			b.WriteByte('\\')
			b.WriteByte(e)
		}
	}
	if l.i >= len(s) {
		l.fail("an unclosed $'")
	} else {
		l.i++ // the closing '
	}
	return b.String()
}

// IsShell: sh, bash, su ... run the text after -c (or a flag group with c
// in it) as commands, and otherwise a script from a file or their input.
func IsShell(name string) bool { return shells[name] }

// shells run the text after -c (or a flag group with c in it) as commands.
var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ash": true, "ksh": true,
	"mksh": true, "fish": true, "csh": true, "tcsh": true, "rbash": true, "su": true, "runuser": true}

// Plain is the command line as the shell runs it, for matching: quotes and
// backslashes removed, every redirect that writes a file shown as >,
// absolute paths cleaned (//etc, /./etc and /tmp/../etc are /etc), and the
// text of command substitutions, sh -c '...' and eval as lines of their
// own. A word with blanks or operators in it keeps quotes, so text in an
// argument (grep "rm -rf /") does not look like a command.
func Plain(cmd string) string {
	budget := readBudget(len(cmd))
	return strings.Join(plainLines(cmd, 0, &budget), " ; ")
}

// plainLines reads text handed on as commandsIn does, in the same order
// and with the same budget, so both stop at the same text.
func plainLines(cmd string, depth int, budget *int) []string {
	var lines []string
	for _, toks := range Tokens(cmd) {
		parts := make([]string, 0, len(toks))
		for i, t := range toks {
			switch {
			case t.Op && (t.Text == ">>" || t.Text == ">|" || t.Text == "&>" || t.Text == "&>>" || t.Text == "<>"):
				parts = append(parts, ">")
			case t.Op && t.Text == ">&" && i+1 < len(toks) && !toks[i+1].Op && !IsDescriptor(toks[i+1].Text):
				parts = append(parts, ">")
			case t.Op:
				parts = append(parts, t.Text)
			default:
				parts = append(parts, plainWord(t.Text))
			}
		}
		lines = append(lines, strings.Join(parts, " "))
		if words, ok := braceWords(toks); ok {
			for i, w := range words {
				words[i] = plainWord(w)
			}
			lines = append(lines, strings.Join(words, " "))
		}
		if depth < readingDepth { // commandsIn stops at the same level and says so: Check refuses the rest
			for _, s := range scripts(toks) {
				if !strings.Contains(s, unreadableMark) && spend(budget, s) {
					lines = append(lines, plainLines(s, depth+1, budget)...)
				}
			}
		}
	}
	return lines
}

func plainWord(w string) string {
	if strings.HasPrefix(w, "/") && !strings.ContainsAny(w, " \t\n") {
		w = path.Clean(w)
	}
	if w == "" || strings.ContainsAny(w, " \t\n;&|()<>") {
		return "'" + w + "'"
	}
	return w
}

// IsDescriptor: the 2 in >&2, or - (close).
func IsDescriptor(w string) bool {
	if w == "-" {
		return true
	}
	if w == "" {
		return false
	}
	for i := 0; i < len(w); i++ {
		if w[i] < '0' || w[i] > '9' {
			return false
		}
	}
	return true
}

// IsCFlag is -c or a group of short flags with c in it (-ec, -lc).
func IsCFlag(w string) bool {
	if len(w) < 2 || w[0] != '-' || w[1] == '-' {
		return false
	}
	for _, r := range w[1:] {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return strings.ContainsRune(w[1:], 'c')
}

// ShellScript reads the arguments of a shell (sh, bash, su ...): the text
// it runs after -c, and the words after that text, which the script gets
// as $0, $1 ... Options may come before and after -c (bash -c -e 'x',
// bash -o pipefail -c -- 'x'). ok is false when there is no -c: the shell
// runs a script from a file or its input.
func ShellScript(name string, args []string) (script string, params []string, ok bool) {
	if name == "su" || name == "runuser" {
		return suScript(args)
	}
	c, opts := false, true
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case opts && a == "--":
			opts = false
		case opts && (a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" || a == "--init-file"):
			i++ // -o pipefail, --rcfile FILE
		case opts && len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			c = c || IsCFlag(a)
		default:
			if !c {
				return "", nil, false // bash FILE ARGS
			}
			return a, args[i+1:], true
		}
	}
	return "", nil, c
}

// suScript: su [-] [USER] -c TEXT. The words that are not options are the
// user and, after it, arguments for the shell.
func suScript(args []string) (script string, params []string, ok bool) {
	var words []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-c" || a == "--command" || a == "--session-command":
			if i+1 < len(args) {
				script, ok = args[i+1], true
			}
			i++
		case strings.HasPrefix(a, "--command=") || strings.HasPrefix(a, "--session-command="):
			_, script, _ = strings.Cut(a, "=")
			ok = true
		case a == "-s" || a == "--shell" || a == "-g" || a == "--group" || a == "-G" || a == "--supp-group" ||
			a == "-w" || a == "--whitelist-environment" || a == "-u" || a == "--user":
			i++
		case IsCFlag(a) && !strings.HasPrefix(a, "--"):
			if i+1 < len(args) {
				script, ok = args[i+1], true
			}
			i++
		case len(a) > 1 && a[0] == '-':
		case a == "-":
		default:
			words = append(words, a)
		}
	}
	if len(words) > 1 {
		params = words[1:]
	}
	return script, params, ok
}

var paramRe = regexp.MustCompile(`"\$(@|\{@\})"|\$(\{([0-9]+|[@*])\}|[0-9@*])`)

// FillParams puts the arguments a script gets ($0, $1, ${2}, $@, $*) into
// its text, for checking it as it runs. A missing one is empty. "$@" is
// one single-quoted word per argument, as sh makes it. Text that grows
// past the reading budget of the script and its arguments is
// unreadableMark: the readers refuse it, and it is not built first.
func FillParams(script string, params []string) string {
	all, each := "", ""
	if len(params) > 1 {
		all = strings.Join(params[1:], " ")
		q := make([]string, len(params)-1)
		for i, p := range params[1:] {
			q[i] = "'" + strings.ReplaceAll(p, "'", `'"'"'`) + "'"
		}
		each = strings.Join(q, " ")
	}
	size, limit := len(script), readBudget(len(script)+len(strings.Join(params, " ")))
	filled := paramRe.ReplaceAllStringFunc(script, func(m string) string {
		if size > limit {
			return ""
		}
		v := each // "$@"
		if !strings.HasPrefix(m, `"`) {
			v = param(m, params, all)
		}
		if size += len(v) - len(m); size > limit {
			return ""
		}
		return v
	})
	if size > limit {
		return unreadableMark
	}
	return filled
}

// param is the value of the parameter m ($1, ${2}, $@) of a script that
// gets params; all is what $@ and $* give.
func param(m string, params []string, all string) string {
	k := strings.Trim(m, "${}")
	if k == "@" || k == "*" {
		return all
	}
	n := 0
	for _, d := range k {
		if n = n*10 + int(d-'0'); n >= len(params) {
			return "" // also before ${99999999999999999999} wraps around
		}
	}
	return params[n]
}

// braceWords expands a simple brace list in each word that has one:
// {rm,-rf,/} is rm -rf /, as bash runs it. ok is false when there is none.
func braceWords(toks []Token) (words []string, ok bool) {
	for _, t := range toks {
		open := strings.IndexByte(t.Text, '{')
		close := strings.IndexByte(t.Text, '}')
		if t.Op || t.Quoted || open < 0 || close < open || !strings.Contains(t.Text[open:close], ",") {
			words = append(words, t.Text)
			continue
		}
		ok = true
		for _, alt := range strings.Split(t.Text[open+1:close], ",") {
			words = append(words, t.Text[:open]+alt+t.Text[close+1:])
		}
	}
	return words, ok
}
