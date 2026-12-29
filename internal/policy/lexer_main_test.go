package policy

// The lexer as it is on main (a774c77d, internal/policy/shell.go and
// shell_heredoc.go, with the line break after |, && or || read as a blank),
// copied with its type and its entry renamed: the
// oracle of TestLexerMatchesMain. Do not change it; when main's lexer
// changes on purpose, copy it again.

import (
	"fmt"
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

// Lex is Tokens, and also says what it could not read: an unclosed quote,
// ` or $( ). Bash refuses such a line, or reads it in a way the checks may
// not, so a check that must be sure treats it as unknown.
func mainLex(s string) (lines [][]Token, bad string) {
	defer func() {
		if recover() != nil { // a reader that crashes reads nothing: the text stays one word
			lines, bad = [][]Token{{{Text: s}}}, lexFailed
		}
	}()
	l := &mainLexer{s: s}
	first := l.line(false)
	return append([][]Token{first}, l.subs...), l.bad
}

type mainLexer struct {
	s        string
	i        int
	subs     [][]Token
	bad      string    // the first thing it could not read
	heredocs []heredoc // started on this line; the bodies come after it
	docAt    int       // just after the last <<
	dq       []Token   // the line of the last $( ) in the last "..."
}

func (l *mainLexer) fail(what string) {
	if l.bad == "" || what == lexFailed { // a crash wins: Check must stop on it
		l.bad = what
	}
}

// line reads tokens up to the end, or in a $( ) up to its closing ).
func (l *mainLexer) line(inSub bool) []Token {
	var toks []Token
	var cur strings.Builder
	inWord, quoted, expands, marks, proc := false, false, false, wordMarks{}, (*SubLine)(nil) // marks: {a,b}, ${x@P}; proc: a substitution word
	depth, wordAt := 0, 0                                                                     // ( opened in this line; where the word being read started
	cases := 0                                                                                // case ... esac open in this line: its ) end patterns
	delim, strip := false, false                                                              // the next word ends a here-document; <<-
	word := func() {
		if inWord {
			t := Token{Text: cur.String(), Quoted: quoted, Expands: expands, Brace: marks.brace == 3, Code: marks.code, Proc: proc, Start: wordAt, End: l.i}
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
	}
	op := func(o string, n int) {
		word()
		toks = append(toks, Token{Text: o, Op: true})
		l.i += n
	}
	s := l.s
	for l.i < len(s) {
		c, next := l.peek()
		if !inWord {
			wordAt = l.i
		}
		switch {
		case c == '#' && !inWord: // a comment, to the end of the line
			for l.i < len(s) && s[l.i] != '\n' {
				l.i++
			}
		case c == '\'':
			j := strings.IndexByte(s[l.i+1:], '\'')
			if j < 0 {
				l.fail("an unclosed '")
				j = len(s) - l.i - 1
			}
			cur.WriteString(s[l.i+1 : l.i+1+j])
			inWord, quoted = true, true
			l.i = min(l.i+j+2, len(s)) // past the closing ', or the end when there is none
		case c == '"':
			l.i++
			e, code := l.dquote(&cur)
			expands, marks.code, proc = expands || e, marks.code || code, l.dqSub(proc)
			inWord, quoted = true, true
		case c == '\\' && next == '\n': // a line continuation
			l.i += 2
		case c == '\\':
			if l.i+1 < len(s) {
				cur.WriteByte(next)
			}
			inWord, quoted = true, true
			l.i = min(l.i+2, len(s)) // a \ at the very end escapes nothing
		case c == '$' && next == '\'':
			l.i += 2
			cur.WriteString(l.ansiC())
			inWord, quoted = true, true
		case c == '$' && next == '"':
			l.i += 2
			e, code := l.dquote(&cur)
			expands, marks.code, proc = expands || e, marks.code || code, l.dqSub(proc)
			inWord, quoted = true, true
		case c == '$' && next == '(', (c == '<' || c == '>') && next == '(':
			l.i += 2
			l.subs = append(l.subs, l.subLine())
			proc = l.lastSub(!inWord, c == '<')
			cur.WriteString(Sub)
			inWord, expands = true, true
		case c == '`':
			l.i++
			l.backquote()
			cur.WriteString(Sub)
			inWord, expands = true, true
		case c == ' ' || c == '\t' || c == '\r':
			word()
			l.i++
		case c == '\n':
			// after |, && or || the command goes on past the line break
			if word(); len(toks) > 0 && toks[len(toks)-1].Op && (toks[len(toks)-1].Text == "|" || toks[len(toks)-1].Text == "&&" || toks[len(toks)-1].Text == "||") {
				l.i++
			} else {
				op(";", 1)
			}
			l.heredocBodies()
		case c == ';':
			n := 1
			for n < 3 && l.i+n < len(s) && (s[l.i+n] == ';' || s[l.i+n] == '&') {
				n++
			}
			op(";", n)
		case c == '|':
			switch next {
			case '|':
				op("||", 2)
			case '&':
				op("|", 2)
			default:
				op("|", 1)
			}
		case c == '&':
			switch {
			case next == '&':
				op("&&", 2)
			case next == '>' && l.i+2 < len(s) && s[l.i+2] == '>':
				op("&>>", 3)
			case next == '>':
				op("&>", 2)
			default:
				op("&", 1)
			}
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

// peek is the character the lexer is at, and the one after it (0 at the
// end).
func (l *mainLexer) peek() (c, next byte) {
	if l.i+1 < len(l.s) {
		next = l.s[l.i+1]
	}
	return l.s[l.i], next
}

// lastSub is the line of the substitution just read, when it starts a
// word, else nil. file says it is a <( ).
func (l *mainLexer) lastSub(starts, file bool) *SubLine {
	if !starts {
		return nil
	}
	return &SubLine{Toks: l.subs[len(l.subs)-1], File: file}
}

// dqSub is the line of the $( ) in the "..." just read, else proc.
func (l *mainLexer) dqSub(proc *SubLine) *SubLine {
	if l.dq == nil {
		return proc
	}
	return &SubLine{Toks: l.dq}
}

// dquote reads a "..." string after its opening quote. In it, \ escapes
// only $ ` " \ and a line break, and $( ) and ` ` still run commands. It
// says whether the string has something the shell expands.
func (l *mainLexer) dquote(cur *strings.Builder) (expands, code bool) {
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
			if s[l.i+1] != '\n' {
				cur.WriteByte(s[l.i+1])
			}
			l.i += 2
		case c == '$' && l.i+1 < len(s) && s[l.i+1] == '(':
			l.i += 2
			l.subs = append(l.subs, l.subLine())
			l.dq = l.subs[len(l.subs)-1]
			cur.WriteString(Sub)
			expands = true
		case c == '`':
			l.i++
			l.backquote()
			cur.WriteString(Sub)
			expands = true
		default:
			if c == '$' && l.i+1 < len(s) && s[l.i+1] != '"' && s[l.i+1] != ' ' {
				expands = true
			}
			cur.WriteByte(c)
			l.i++
		}
	}
	l.fail(`an unclosed "`)
	return expands, false
}

// backquote reads a `...` substitution after its opening quote: the text up
// to the closing one, with \$ \` and \\ unescaped, is a command line.
func (l *mainLexer) backquote() {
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
	lines, bad := mainLex(b.String())
	for _, line := range lines {
		for i := range line {
			line[i].Start, line[i].End = -1, -1 // other text: its backslashes undone
		}
	}
	l.subs = append(l.subs, lines...)
	if bad != "" {
		l.fail(bad)
	}
}

// ansiC decodes a $'...' string after its opening quote: $'\x72m' is rm.
func (l *mainLexer) ansiC() string {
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

// heredocBodies reads the bodies of the here-documents started on the line
// that just ended. A body is data; in an unquoted one, $( ) and ` ` still
// run, so those are kept as lines of their own.
func (l *mainLexer) heredocBodies() {
	docs := l.heredocs
	l.heredocs = nil
	for _, d := range docs {
		start := l.i
		end := len(l.s)
		for l.i < len(l.s) {
			check, next := l.docLine(!d.quoted)
			if d.strip {
				check = strings.TrimLeft(check, "\t")
			}
			if check == d.delim {
				end = l.i
				l.i = next
				break
			}
			l.i = next
		}
		(*d.toks)[d.at].Body = heredocText(l.s[start:end], d)
		if d.unsure {
			(*d.toks)[d.at].Body = unreadableMark
		}
		if d.quoted {
			continue
		}
		b := &mainLexer{s: l.s[start:end]}
		for b.i < len(b.s) {
			switch c := b.s[b.i]; {
			case c == '\\':
				b.i += 2
			case c == '$' && b.i+1 < len(b.s) && b.s[b.i+1] == '(':
				b.i += 2
				b.subs = append(b.subs, b.line(true))
			case c == '`':
				b.i++
				b.backquote()
			default:
				b.i++
			}
		}
		for _, line := range b.subs {
			for i := range line {
				if line[i].Start >= 0 { // read from l.s[start:end]
					line[i].Start, line[i].End = line[i].Start+start, line[i].End+start
				}
			}
		}
		l.subs = append(l.subs, b.subs...)
		if b.bad != "" {
			l.fail(b.bad)
		}
	}
}

// subLine reads the line of a $( ), <( ) or >( ). The here-documents the
// outer line started stay pending: bash, dash and zsh read their bodies
// after the outer line, not at a line break inside the substitution. One
// started in the substitution and still pending when it closes has no
// body the shells agree on, so it is unreadable.
func (l *mainLexer) subLine() []Token {
	outer := l.heredocs
	l.heredocs = nil
	toks := l.line(true)
	for _, d := range l.heredocs {
		(*d.toks)[d.at].Body = unreadableMark
	}
	l.heredocs = outer
	return toks
}

// heredoc starts the here-document whose delimiter is the word w, which
// ended at l.i. The shell reads a \r as part of a word where komando's
// reader sees a blank: one right after the word is part of the delimiter,
// and one before it makes the end unknown.
func (l *mainLexer) heredoc(w string, quoted, strip bool, toks *[]Token) heredoc {
	cr := len(l.s[l.i:]) - len(strings.TrimLeft(l.s[l.i:], "\r"))
	gap := l.s[l.docAt:]
	gap = gap[:len(gap)-len(strings.TrimLeft(gap, " \t\r"))]
	return heredoc{delim: w + l.s[l.i:l.i+cr], quoted: quoted, strip: strip, toks: toks, at: len(*toks), unsure: strings.Contains(gap, "\r")}
}

// docLine is the line of a here-document body at l.i as the shell
// compares it with the delimiter, and where the next one starts. In an
// unquoted body a \ before the line break joins the next line first.
func (l *mainLexer) docLine(join bool) (string, int) {
	var b strings.Builder
	i := l.i
	for {
		nl := strings.IndexByte(l.s[i:], '\n')
		if nl < 0 {
			b.WriteString(l.s[i:])
			return b.String(), len(l.s)
		}
		line := l.s[i : i+nl]
		if !join || (len(line)-len(strings.TrimRight(line, "\\")))%2 == 0 {
			b.WriteString(line)
			return b.String(), i + nl + 1
		}
		b.WriteString(line[:len(line)-1])
		i += nl + 1
	}
}

// lexView is what a reader of the lexer sees in a line, but Token.Read:
// every word's text, flags, body, place and substitution, as text.
func lexView(lines [][]Token, bad string, withRead bool) string {
	var b strings.Builder
	var tok func(t Token, depth int)
	tok = func(t Token, depth int) {
		fmt.Fprintf(&b, "%q op=%v q=%v e=%v br=%v c=%v body=%q fd=%q at=%d-%d", t.Text, t.Op, t.Quoted, t.Expands, t.Brace, t.Code, t.Body, t.Fd, t.Start, t.End)
		if withRead {
			fmt.Fprintf(&b, " read=%q", t.Read)
		}
		if t.Proc != nil && depth < 4 {
			fmt.Fprintf(&b, " proc(file=%v)[", t.Proc.File)
			for _, s := range t.Proc.Toks {
				tok(s, depth+1)
				b.WriteString("; ")
			}
			b.WriteString("]")
		}
	}
	for _, line := range lines {
		for _, t := range line {
			tok(t, 0)
			b.WriteString("\n")
		}
		b.WriteString("--\n")
	}
	return b.String() + "bad=" + bad
}

// lexPieces are what the generated lines are made of: words, quotes,
// operators, redirects, here-documents, comments, escapes and line breaks,
// with and without expansions.
var lexPieces = []string{"ls", "rm", "-rf", "/app/data", "EOF", "x", "a b", " ", " ", " ", "\t", "\n", ";", "&&", "||", "|", "&", "|&",
	"(", ")", "{", "}", ">", ">>", "<", "2>&1", "&>", "<<", "<<-", "<<<", "'", "'", "\"", "\"", "\\", "#", "=", "X=1", "*", "?", "[a]",
	"{a,b}", "~", "%", ",", "..", "\\\n", "\r", "é",
	"$", "$x", "${x}", "${x:-y}", "$(", "$(id)", "`", "`id`", "$((1))", "$'a\\n'", "$\"a\"", "$@", "$1", "$?", "<(", ">(",
	"\x00", "\x01", "\x1b", "\x7f", "\v", "\f", "<<\"$x\"EOF\n", "$xEOF\n", "<<$x\\EOF"}

// lexExpands: the line holds text an expansion reader may read differently.
var lexExpands = regexp.MustCompile("[$`]")

// The lexer reads every line as main's lexer does: the same words, flags,
// bodies and places. Only Token.Read is new, and only for a line with a $
// or a backquote in it; for any other line the tokens are the same, byte
// for byte.
func TestLexerMatchesMain(t *testing.T) {
	r := rand.New(rand.NewSource(20261204))
	fails := 0
	for n := 0; n < 20000 && fails < 10; n++ {
		var line strings.Builder
		k := r.Intn(14) + 1
		if n%50 == 0 {
			k = 200 + r.Intn(400) // a long line
		}
		for ; k > 0; k-- {
			line.WriteString(lexPieces[r.Intn(len(lexPieces))])
		}
		s := line.String()
		gotLines, gotBad := Lex(s)
		wantLines, wantBad := mainLex(s)
		got, want := lexView(gotLines, gotBad, false), lexView(wantLines, wantBad, false)
		if !lexExpands.MatchString(s) {
			got = lexView(gotLines, gotBad, true)
			want = lexView(wantLines, wantBad, true)
		}
		if got != want {
			fails++
			t.Errorf("%q:\n got %s\nwant %s", s, got, want)
		}
	}
}
