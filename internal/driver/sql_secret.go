package driver

import (
	"regexp"
	"sort"
	"strings"
)

// The approval window shows SQL in clear, except a plain string literal in
// two positions komando recognises with certainty:
//
//  1. the password of a user, role or login statement: PostgreSQL's
//     CREATE|ALTER ROLE|USER ... PASSWORD 'x'; MySQL's and ClickHouse's
//     CREATE|ALTER USER ... IDENTIFIED [WITH plugin] BY 'x' (MySQL: and
//     REPLACE 'x'); MySQL's SET PASSWORD [FOR account] = 'x'; SQL Server's
//     CREATE|ALTER LOGIN|USER ... PASSWORD = 'x' and OLD_PASSWORD = 'x';
//     Snowflake's CREATE|ALTER USER ... PASSWORD = 'x'.
//  2. the whole value of a column whose name holds a secret word, in an
//     UPDATE, INSERT, DELETE or SELECT with no call, CASE, subquery,
//     variable, parameter sign or ||: name = 'x', and an INSERT ... VALUES
//     item.
//
// A plain literal is '...' with no prefix (N'...' on SQL Server), and the
// mask covers only what is inside its quotes. Anything else shows as it
// is; so does SQL komando cannot read, and SQL with a backslash anywhere,
// whose literals servers read in different ways.

// secretWord in a column name says its value is secret.
var secretWord = regexp.MustCompile(`(?i)password|passwd|pwd|secret|token|api_?key|passphrase`)

// notCall are the keywords a "(" may follow without a call.
var notCall = map[string]bool{"VALUES": true, "VALUE": true, "IN": true, "WHERE": true, "AND": true, "OR": true, "NOT": true, "SET": true, "ON": true, "USING": true}

// HideSecrets is sql with the content of each literal in those two
// positions replaced by mask.
func HideSecrets(kind, sql, mask string) string {
	d, ok := dialects[kind]
	if !ok || strings.Contains(sql, `\`) {
		return sql
	}
	_, stmts, err := splitSQL(sql, d)
	if err != nil {
		return sql
	}
	h := &hider{src: sql, kind: kind}
	for _, ts := range stmts {
		h.password(ts)
		h.columns(ts)
	}
	return h.apply(mask)
}

type hider struct {
	src, kind string
	hidden    []token // literals whose content is masked
}

// password masks position 1 in the statement ts.
func (h *hider) password(ts []token) {
	if len(ts) < 3 || ts[0].word != "CREATE" && ts[0].word != "ALTER" {
		if h.kind == "mysql" && len(ts) > 3 && ts[0].word == "SET" && ts[1].word == "PASSWORD" {
			h.setPassword(ts)
		}
		return
	}
	switch second := ts[1].word; {
	case h.kind == "postgres" && (second == "ROLE" || second == "USER") && ts[2].word != "MAPPING":
		for k := range ts {
			if ts[k].word == "PASSWORD" {
				h.userValue(ts, k+1)
			}
		}
	case (h.kind == "mysql" || h.kind == "clickhouse") && second == "USER":
		for k := range ts {
			if ts[k].word != "IDENTIFIED" {
				continue
			}
			j := k + 1
			if j < len(ts) && ts[j].word == "WITH" {
				j += 2 // the plugin
			}
			if j < len(ts) && ts[j].word == "BY" && h.userValue(ts, j+1) && h.kind == "mysql" &&
				j+2 < len(ts) && ts[j+2].word == "REPLACE" {
				h.userValue(ts, j+3)
			}
		}
	case h.kind == "sqlserver" && (second == "LOGIN" || second == "USER"),
		h.kind == "snowflake" && second == "USER":
		for k := range ts {
			if (ts[k].word == "PASSWORD" || ts[k].word == "OLD_PASSWORD" && h.kind == "sqlserver") &&
				k+1 < len(ts) && ts[k+1].punct == '=' {
				h.userValue(ts, k+2)
			}
		}
	}
}

// setPassword masks MySQL's SET PASSWORD [FOR account] = 'x', the literal
// being the last token.
func (h *hider) setPassword(ts []token) {
	for k := 2; k+1 < len(ts); k++ {
		if ts[k].punct == '=' && ts[k].depth == 0 {
			if v := h.literal(ts, k+1); v == len(ts)-1 {
				h.hidden = append(h.hidden, ts[v])
			}
			return
		}
	}
}

// userValue masks the plain literal at k of a user statement when it is
// the whole value: what follows is the end, a comma, ")" or a keyword
// that is no prefix of another literal.
func (h *hider) userValue(ts []token, k int) bool {
	v := h.literal(ts, k)
	if v < 0 {
		return false
	}
	if n := v + 1; n < len(ts) && ts[n].punct != ',' && ts[n].punct != ')' &&
		(!isWordTok(ts[n]) || strings.HasPrefix(ts[n].word, "_") || n+1 < len(ts) && ts[n+1].at == ts[n].end) {
		return false
	}
	h.hidden = append(h.hidden, ts[v])
	return true
}

// columns masks position 2 in the statement ts.
func (h *hider) columns(ts []token) {
	switch ts[0].word {
	case "UPDATE", "INSERT", "DELETE", "SELECT":
	default:
		return
	}
	cols := -1 // the "(" of INSERT INTO t (columns)
	for k, t := range ts {
		switch {
		case t.word == "CASE", k > 0 && (t.word == "SELECT" || t.word == "WITH"),
			t.punct != 0 && strings.IndexByte("@$:|?", t.punct) >= 0:
			return
		case k+1 < len(ts) && isName(t) && ts[k+1].punct == '(':
			switch {
			case notCall[t.word]:
			case ts[0].word == "INSERT" && cols < 0:
				cols = k + 1
			default:
				return // a call
			}
		}
	}
	for k := 2; k+1 < len(ts); k++ {
		if ts[k].punct == '=' && h.secretColumn(ts, k-1) {
			if v := h.literal(ts, k+1); v >= 0 && h.wholeValue(ts, v) {
				h.hidden = append(h.hidden, ts[v])
			}
		}
	}
	if cols >= 0 {
		h.values(ts, cols)
	}
}

// secretColumn reports whether ts[k] is a column (bare, quoted or
// table.column) whose name holds a secret word, after SET, a comma,
// WHERE, AND, OR or "(".
func (h *hider) secretColumn(ts []token, k int) bool {
	if !isName(ts[k]) || !secretWord.MatchString(nameOf(ts[k])) {
		return false
	}
	b := k
	for b >= 2 && ts[b-1].punct == '.' && isName(ts[b-2]) {
		b -= 2
	}
	if b < 1 {
		return false
	}
	p := ts[b-1]
	return p.punct == ',' || p.punct == '(' || p.word == "SET" || p.word == "WHERE" || p.word == "AND" || p.word == "OR"
}

// wholeValue reports whether the literal at v is a whole value: what
// follows is the end, a comma, ")", WHERE, AND, OR or RETURNING.
func (h *hider) wholeValue(ts []token, v int) bool {
	if v+1 >= len(ts) {
		return true
	}
	switch n := ts[v+1]; {
	case n.punct == ',' || n.punct == ')':
		return true
	case isWordTok(n):
		return n.word == "WHERE" || n.word == "AND" || n.word == "OR" || n.word == "RETURNING"
	}
	return false
}

// values masks the VALUES items of secret-named columns of INSERT INTO t
// (columns) VALUES (...), ... whose "(" of columns is at open: an item
// that is exactly one plain literal.
func (h *hider) values(ts []token, open int) {
	base := ts[open].depth
	var secret []bool
	k := open + 1
	for ; k < len(ts) && ts[k].depth > base; k += 2 {
		if !isName(ts[k]) || k+1 >= len(ts) || ts[k+1].punct != ',' && ts[k+1].punct != ')' {
			return // a column is one name
		}
		secret = append(secret, secretWord.MatchString(nameOf(ts[k])))
		if ts[k+1].punct == ')' {
			k += 2
			break
		}
	}
	if k >= len(ts) || ts[k].word != "VALUES" && ts[k].word != "VALUE" {
		return
	}
	for k++; k < len(ts) && ts[k].punct == '(' && ts[k].depth == base; k++ {
		start, col := k+1, 0
		for k++; k < len(ts) && !(ts[k].punct == ')' && ts[k].depth == base); k++ {
			if ts[k].punct == ',' && ts[k].depth == base+1 {
				h.item(ts, start, k, col < len(secret) && secret[col])
				start, col = k+1, col+1
			}
		}
		h.item(ts, start, k, col < len(secret) && secret[col])
		if k+1 >= len(ts) || ts[k+1].punct != ',' {
			return
		}
		k++
	}
}

// item masks the VALUES item ts[from:to] of a secret column when it is
// exactly one plain literal.
func (h *hider) item(ts []token, from, to int, secret bool) {
	if v := h.literal(ts, from); secret && v >= 0 && v == to-1 {
		h.hidden = append(h.hidden, ts[v])
	}
}

// literal is the index of the plain literal at k ('...', or N'...' on SQL
// Server), or -1: not E”, U&”, $$...$$, "...", r”, ”'...”' or a
// literal with a character set or other prefix written next to it.
func (h *hider) literal(ts []token, k int) int {
	if h.kind == "sqlserver" && k+1 < len(ts) && ts[k].word == "N" && ts[k].end == ts[k+1].at {
		k++
	} else if k > 0 && k < len(ts) && ts[k-1].end == ts[k].at && (isWordTok(ts[k-1]) || ts[k-1].punct == '&') {
		return -1
	}
	if k >= len(ts) {
		return -1
	}
	t := ts[k]
	// t.esc is not asked: MySQL and ClickHouse set it on every literal, the
	// text has no backslash, and E'' and U&'' have their prefix next to them
	if t.punct != '\'' || h.src[t.at] != '\'' || h.src[t.end-1] != '\'' || strings.HasPrefix(h.src[t.at:], "'''") {
		return -1
	}
	return k
}

// apply is the text with the inside of each hidden literal replaced by mask.
func (h *hider) apply(mask string) string {
	sort.Slice(h.hidden, func(i, j int) bool { return h.hidden[i].at < h.hidden[j].at })
	var b strings.Builder
	last := 0
	for _, t := range h.hidden {
		if t.at < last {
			continue // the same literal twice
		}
		b.WriteString(h.src[last : t.at+1])
		b.WriteString(mask)
		last = t.end - 1
	}
	b.WriteString(h.src[last:])
	return b.String()
}

func isWordTok(t token) bool { return t.word != "" && t.word != "\x00ident" }

func isName(t token) bool { return t.word != "" }
