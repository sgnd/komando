package policy

// Where a shell variable's name ends: a quote, a backslash or a
// substitution ends an unbraced $NAME, as it does for bash. The lexer
// keeps Token.Text the shell's literal word and gives the expansion
// readers Token.Read, with such a name braced.

// read is the word as the expansion readers take it (Token.Read).
func (t Token) read() string {
	if t.Read != "" {
		return t.Read
	}
	return t.Text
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
// character follows, as ${NAME}, so the word as the expansion readers take
// it (Token.Read) says where the name ends: "$x"rm is ${x}rm, not $xrm.
func (l *lexer) braceNames(w string) string {
	for i := len(l.names) - 1; i >= 0; i-- {
		from, to := l.names[i][0], l.names[i][1]
		if to < len(w) && from < to && w[from] == '$' && nameChar(w[to]) {
			w = w[:from] + "${" + w[from+1:to] + "}" + w[to:]
		}
	}
	return w
}

// nameChar is a character of a shell variable's name.
func nameChar(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}
