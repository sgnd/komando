package policy

import "strings"

// heredocBodies reads the bodies of the here-documents started on the line
// that just ended. A body is data; in an unquoted one, $( ) and ` ` still
// run, so those are kept as lines of their own.
func (l *lexer) heredocBodies() {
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
		b := &lexer{s: l.s[start:end]}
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
func (l *lexer) subLine() []Token {
	outer, names := l.heredocs, l.names // the word around the $( ) goes on after it
	l.heredocs, l.names, l.nameAt = nil, nil, 0
	toks := l.line(true)
	for _, d := range l.heredocs {
		(*d.toks)[d.at].Body = unreadableMark
	}
	l.heredocs, l.names, l.nameAt = outer, names, 0
	return toks
}

// heredoc starts the here-document whose delimiter is the word w, which
// ended at l.i. The shell reads a \r as part of a word where komando's
// reader sees a blank: one right after the word is part of the delimiter,
// and one before it makes the end unknown.
func (l *lexer) heredoc(w string, quoted, strip bool, toks *[]Token) heredoc {
	cr := len(l.s[l.i:]) - len(strings.TrimLeft(l.s[l.i:], "\r"))
	gap := l.s[l.docAt:]
	gap = gap[:len(gap)-len(strings.TrimLeft(gap, " \t\r"))]
	return heredoc{delim: w + l.s[l.i:l.i+cr], quoted: quoted, strip: strip, toks: toks, at: len(*toks), unsure: strings.Contains(gap, "\r")}
}

// docLine is the line of a here-document body at l.i as the shell
// compares it with the delimiter, and where the next one starts. In an
// unquoted body a \ before the line break joins the next line first.
func (l *lexer) docLine(join bool) (string, int) {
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

// heredocText is the body of the here-document d as its program reads
// it: leading tabs gone after <<-, and in an unquoted one \$ \` \\ and
// line joins undone. Its variables and $( ) are left as written.
func heredocText(body string, d heredoc) string {
	if d.strip {
		lines := strings.Split(body, "\n")
		for i, line := range lines {
			lines[i] = strings.TrimLeft(line, "\t")
		}
		body = strings.Join(lines, "\n")
	}
	if d.quoted {
		return body
	}
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		if body[i] == '\\' && i+1 < len(body) && strings.IndexByte("$`\\\n", body[i+1]) >= 0 {
			if body[i+1] != '\n' {
				b.WriteByte(body[i+1])
			}
			i++
			continue
		}
		b.WriteByte(body[i])
	}
	return b.String()
}
