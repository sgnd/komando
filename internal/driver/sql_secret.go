package driver

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

// The statement window shows SQL in clear, except a literal in two
// positions (docs/design/sql-window-mask.md): the password of a user, role
// or login statement, and a plain literal as the whole value of a
// secret-named column. A literal is hidden only where it is a stored or
// compared value that cannot become code; anything komando is not sure of
// shows in clear, so the window may show too much but never hides what runs.

// secretColumn in a column name makes its value secret.
var secretColumn = regexp.MustCompile(`(?i)password|passwd|pwd|secret|token|api_?key|passphrase|master_?key|access_?key|private_?key|account_?key`)

// HideSecrets is sql with the content of each literal in the two positions
// replaced by mask; the quotes stay. Everything else is as typed.
func HideSecrets(kind, sql, mask string) string {
	d, ok := dialects[kind]
	if !ok || strings.Contains(sql, `\`) || kind == "clickhouse" && strings.Contains(sql, "$") {
		return sql
	}
	_, stmts, err := splitSQL(sql, d)
	if err != nil {
		return sql
	}
	if _, err := ClassifySQL(kind, sql); err != nil {
		return sql
	}
	// Every statement must be a user statement or a plain read or write:
	// then none can read a hidden value back and run it, or write it to a
	// file. MySQL keeps IDENTIFIED WITH plugin AS 'x' as typed, and a later
	// PREPARE could run it.
	h := &hider{src: sql, kind: kind}
	for _, ts := range stmts {
		if !h.user(ts) && !h.plain(ts) {
			return sql
		}
	}
	for _, ts := range stmts {
		h.columns(ts)
	}
	return h.apply(mask)
}

type span struct{ at, end int }

type hider struct {
	src, kind string
	spans     []span // the content of each hidden literal
}

// literal is the index of the quote token of a plain literal that starts
// at k ('...', and N'...' in SQL Server), or -1. A literal with a name or a
// quote written against its opening quote is not plain: E'...', U&'...',
// _utf8mb4'...', r'...'.
func (h *hider) literal(ts []token, k int) int {
	switch {
	case k >= len(ts):
		return -1
	case h.kind == "sqlserver" && ts[k].word == "N" && k+1 < len(ts) && ts[k].end == ts[k+1].at:
		if h.quote(ts[k+1]) && h.free(ts[k].at) {
			return k + 1
		}
		return -1
	case h.quote(ts[k]) && h.free(ts[k].at):
		return k
	}
	return -1
}

// quote reports whether t is a single-quoted literal that every server
// reads the same way: its text starts and ends with ', it is no Postgres
// E'...' or U&'...' (MySQL and ClickHouse mark every literal as taking
// escapes, which text with no backslash does not use), and in ClickHouse
// and BigQuery (which read a doubled quote differently) it holds no quote.
func (h *hider) quote(t token) bool {
	if t.punct != '\'' || t.esc && !dialects[h.kind].backslash || t.end-t.at < 2 || h.src[t.at] != '\'' || h.src[t.end-1] != '\'' {
		return false
	}
	if h.kind == "clickhouse" || h.kind == "bigquery" {
		return !strings.Contains(h.src[t.at+1:t.end-1], "'")
	}
	return true
}

// free reports whether nothing is written against the byte at i: no name
// byte, quote, & or $ right before it.
func (h *hider) free(i int) bool {
	return i == 0 || !isWord(h.src[i-1]) && !strings.ContainsRune("'\"`&$", rune(h.src[i-1]))
}

// alone reports whether the token after the quote token q cannot join the
// literal to another one: the end, a comma, a closing parenthesis, or a
// word with no quote written against it.
func (h *hider) alone(ts []token, q int) bool {
	n := q + 1
	switch {
	case n >= len(ts), ts[n].punct == ',', ts[n].punct == ')':
		return true
	case !wordTok(ts[n]):
		return false
	}
	return n+1 >= len(ts) || ts[n].end != ts[n+1].at || ts[n+1].punct != '\'' && ts[n+1].word != "\x00ident"
}

// mark hides the literal at k when it is plain and alone, and returns the
// index of its quote token, or -1. An empty literal shows as it is.
func (h *hider) mark(ts []token, k int) int {
	q := h.literal(ts, k)
	if q < 0 || !h.alone(ts, q) {
		return -1
	}
	if ts[q].end-ts[q].at > 2 {
		h.spans = append(h.spans, span{ts[q].at + 1, ts[q].end - 1})
	}
	return q
}

// user hides the passwords of ts and reports whether it is a user, role or
// login statement of position 1. In SQL Server, whose statements need no
// semicolon between them, and in Snowflake, it is one only when its option
// list runs to its end.
func (h *hider) user(ts []token) bool {
	w := func(k int) string {
		if k < len(ts) {
			return ts[k].word
		}
		return ""
	}
	create := w(0) == "CREATE" || w(0) == "ALTER"
	switch h.kind {
	case "postgres":
		if !create || w(1) != "ROLE" && w(1) != "USER" || len(ts) < 3 || ts[2].word == "" || w(1) == "USER" && w(2) == "MAPPING" {
			return false
		}
		if slices.ContainsFunc(ts, func(t token) bool {
			return t.depth == 0 && (t.word == "SET" || t.word == "RESET" || t.word == "RENAME")
		}) {
			return false
		}
		for k := 3; k < len(ts); k++ {
			if ts[k].word == "PASSWORD" && ts[k].depth == 0 {
				h.mark(ts, k+1)
			}
		}
		return true
	case "mysql", "clickhouse":
		if h.kind == "mysql" && w(0) == "SET" && w(1) == "PASSWORD" {
			return h.setPassword(ts)
		}
		k := 1
		if w(1) == "OR" && w(2) == "REPLACE" {
			k = 3
		}
		if !(create && w(k) == "USER" || h.kind == "mysql" && w(0) == "GRANT") {
			return false
		}
		for k := range ts {
			if ts[k].word == "IDENTIFIED" && ts[k].depth == 0 {
				h.identified(ts, k)
			}
		}
		return true
	case "sqlserver":
		k := 2
		switch {
		case create && (w(1) == "LOGIN" || w(1) == "USER"):
		case create && w(1) == "APPLICATION" && w(2) == "ROLE":
			k = 3
		default:
			return false
		}
		if k+1 >= len(ts) || ts[k].word == "" || w(k+1) != "WITH" {
			return false
		}
		return h.options(ts, k+2, "PASSWORD", "OLD_PASSWORD") == len(ts)
	case "snowflake":
		k := 2
		switch {
		case w(0) == "CREATE":
			k = 1
			if w(1) == "OR" && w(2) == "REPLACE" {
				k = 3
			}
			if w(k) != "USER" {
				return false
			}
			if k++; w(k) == "IF" && w(k+1) == "NOT" && w(k+2) == "EXISTS" {
				k += 3
			}
			if k >= len(ts) || ts[k].word == "" {
				return false
			}
			k++
		case w(0) == "ALTER" && w(1) == "USER":
			if w(k) == "IF" && w(k+1) == "EXISTS" {
				k += 2
			}
			if k+1 >= len(ts) || ts[k].word == "" || w(k+1) != "SET" {
				return false
			}
			k += 2
		default:
			return false
		}
		return h.options(ts, k, "PASSWORD") == len(ts)
	}
	return false
}

// setPassword hides the password of MySQL's SET PASSWORD [FOR user] = 'x'
// [REPLACE 'old'] and reports whether ts is one.
func (h *hider) setPassword(ts []token) bool {
	k := 2
	if k < len(ts) && ts[k].word == "FOR" {
		for k < len(ts) && !(ts[k].punct == '=' && ts[k].depth == 0) {
			k++
		}
	}
	if k >= len(ts) || ts[k].punct != '=' {
		return false
	}
	h.replaced(ts, h.mark(ts, k+1))
	return true
}

// identified hides the password of IDENTIFIED [WITH|VIA plugin]
// BY|AS|USING [PASSWORD] 'x' [REPLACE 'old'] at k (MySQL, MariaDB and
// ClickHouse; AS, USING, VIA and BY PASSWORD are MySQL's and MariaDB's).
func (h *hider) identified(ts []token, k int) {
	k++
	plugin := false
	if k+1 < len(ts) && (ts[k].word == "WITH" || h.kind == "mysql" && ts[k].word == "VIA") && (ts[k+1].word != "" || h.quote(ts[k+1])) {
		plugin = true
		k += 2
	}
	switch {
	case k >= len(ts):
		return
	case ts[k].word == "BY":
	case plugin && h.kind == "mysql" && (ts[k].word == "AS" || ts[k].word == "USING"):
	default:
		return
	}
	k++
	if !plugin && h.kind == "mysql" && k < len(ts) && ts[k].word == "PASSWORD" {
		k++
	}
	h.replaced(ts, h.mark(ts, k))
}

// replaced hides the old password of MySQL's REPLACE 'old' after the
// password literal at q, when q is one.
func (h *hider) replaced(ts []token, q int) {
	if q >= 0 && h.kind == "mysql" && q+1 < len(ts) && ts[q+1].word == "REPLACE" {
		h.mark(ts, q+2)
	}
}

// options hides the value of each option named in secret in the list
// NAME = value [,] ... at k (SQL Server's WITH list, Snowflake's
// properties), as far as the list keeps that form, and returns where the
// list ends.
func (h *hider) options(ts []token, k int, secret ...string) int {
	for k < len(ts) {
		t := ts[k]
		switch {
		case t.punct == ',':
			k++
		case h.kind == "sqlserver" && (t.word == "HASHED" || t.word == "MUST_CHANGE" || t.word == "UNLOCK"):
			k++
		case wordTok(t) && k+2 < len(ts) && ts[k+1].punct == '=':
			if q := h.literal(ts, k+2); q >= 0 {
				if slices.Contains(secret, t.word) {
					h.mark(ts, k+2)
				}
				k = q + 1
			} else if v := ts[k+2]; v.word != "" || v.punct == '\'' {
				k += 3
			} else {
				return k
			}
		default:
			return k
		}
	}
	return k
}

// wordTok is a word that is not a quoted name.
func wordTok(t token) bool { return t.word != "" && t.word != "\x00ident" }

// groupWords may stand before a ( that is no call.
var groupWords = map[string]bool{
	"VALUES": true, "VALUE": true, "IN": true, "WHERE": true, "AND": true, "OR": true, "NOT": true,
	"ON": true, "HAVING": true, "SELECT": true, "SET": true,
}

// statementWords start a statement of their own (SQL Server needs no
// semicolon before one), or write the result to a file; a plain statement
// has none after its first word.
var statementWords = map[string]bool{
	"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true, "REPLACE": true,
	"EXEC": true, "EXECUTE": true, "CALL": true, "DO": true, "DECLARE": true, "PREPARE": true,
	"CREATE": true, "ALTER": true, "DROP": true, "TRUNCATE": true, "GRANT": true, "REVOKE": true,
	"COPY": true, "BEGIN": true, "IF": true, "WHILE": true, "PRINT": true, "WAITFOR": true, "USE": true,
	"OUTFILE": true, "DUMPFILE": true,
}

// plain reports whether ts is an UPDATE, DELETE, SELECT, INSERT or REPLACE
// INTO (MySQL, SQLite) with no call, CASE, subquery, variable, parameter,
// concatenation or other statement.
func (h *hider) plain(ts []token) bool {
	switch first := ts[0].word; {
	case first == "UPDATE", first == "DELETE", first == "SELECT", first == "INSERT":
	case first == "REPLACE" && (h.kind == "mysql" || h.kind == "sqlite") && len(ts) > 1 && ts[1].word == "INTO":
	default:
		return false
	}
	cols := insertColumns(ts)
	for k, t := range ts {
		switch {
		case t.word == "CASE", k > 0 && statementWords[t.word]:
			return false
		case t.punct != 0 && strings.IndexByte("@$:?|+", t.punct) >= 0:
			return false
		case t.punct == '(' && k > 0 && ts[k-1].word != "" && k != cols && !groupWords[ts[k-1].word]:
			return false // a call
		}
	}
	return true
}

// insertColumns is the index of the ( of the column list of INSERT [INTO]
// table (...) or REPLACE INTO table (...), or -1.
func insertColumns(ts []token) int {
	if ts[0].word != "INSERT" && ts[0].word != "REPLACE" {
		return -1
	}
	k := 1
	if k < len(ts) && ts[k].word == "INTO" {
		k++
	}
	if k >= len(ts) || ts[k].word == "" {
		return -1
	}
	for k++; k+1 < len(ts) && ts[k].punct == '.' && ts[k+1].word != ""; k += 2 {
	}
	if k < len(ts) && ts[k].punct == '(' {
		return k
	}
	return -1
}

// columnBefore are the words that may stand before the column of
// column = 'x' (a comma and ( may too); valueEnd are the words that may
// follow the literal (a comma and ) may too).
var (
	columnBefore = map[string]bool{"SET": true, "WHERE": true, "AND": true, "OR": true, "NOT": true, "ON": true, "HAVING": true, "SELECT": true}
	valueEnd     = map[string]bool{"WHERE": true, "AND": true, "OR": true, "FROM": true, "RETURNING": true, "ORDER": true, "GROUP": true, "HAVING": true, "LIMIT": true}
)

// columns hides, in a plain statement, each plain literal that is the
// whole value of a secret-named column: column = 'x', and an INSERT ...
// VALUES item in the place of such a column.
func (h *hider) columns(ts []token) {
	if !h.plain(ts) {
		return
	}
	for k := 1; k+1 < len(ts); k++ {
		if ts[k].punct != '=' || ts[k-1].word == "" || !secretColumn.MatchString(nameOf(ts[k-1])) {
			continue
		}
		c := k - 1
		for c >= 2 && ts[c-1].punct == '.' && ts[c-2].word != "" {
			c -= 2
		}
		if c == 0 || !columnBefore[ts[c-1].word] && ts[c-1].punct != ',' && ts[c-1].punct != '(' {
			continue
		}
		q := h.literal(ts, k+1)
		if q < 0 {
			continue
		}
		if n := q + 1; n < len(ts) && ts[n].punct != ',' && ts[n].punct != ')' && !valueEnd[ts[n].word] {
			continue
		}
		h.mark(ts, k+1)
	}
	h.values(ts)
}

// values hides the items of INSERT ... (columns) VALUES (...), ... that are
// one plain literal in the place of a secret-named column, when every row
// has as many items as there are columns.
func (h *hider) values(ts []token) {
	open := insertColumns(ts)
	if open < 0 {
		return
	}
	base := ts[open].depth
	var secret []bool
	k := open + 1
	for {
		if k >= len(ts) || ts[k].word == "" {
			return
		}
		secret = append(secret, secretColumn.MatchString(nameOf(ts[k])))
		if k++; k < len(ts) && ts[k].punct == ',' {
			k++
			continue
		}
		break
	}
	if k+1 >= len(ts) || ts[k].punct != ')' || ts[k+1].word != "VALUES" && ts[k+1].word != "VALUE" {
		return
	}
	var items [][2]int // the first and last token of each item, row after row
	for k += 2; k < len(ts) && ts[k].punct == '(' && ts[k].depth == base; {
		n, start := 0, k+1
		for k++; k < len(ts) && !(ts[k].punct == ')' && ts[k].depth == base); k++ {
			if ts[k].punct == ',' && ts[k].depth == base+1 {
				items = append(items, [2]int{start, k - 1})
				n, start = n+1, k+1
			}
		}
		if k >= len(ts) || n+1 != len(secret) {
			return
		}
		items = append(items, [2]int{start, k - 1})
		if k++; k >= len(ts) || ts[k].punct != ',' {
			break
		}
		k++
	}
	for i, it := range items {
		if secret[i%len(secret)] && h.literal(ts, it[0]) == it[1] {
			h.mark(ts, it[0])
		}
	}
}

// apply is the text with every hidden span replaced by mask.
func (h *hider) apply(mask string) string {
	sort.Slice(h.spans, func(i, j int) bool { return h.spans[i].at < h.spans[j].at })
	var b strings.Builder
	last := 0
	for _, s := range h.spans {
		if s.at < last {
			continue // hidden already
		}
		b.WriteString(h.src[last:s.at])
		b.WriteString(mask)
		last = s.end
	}
	b.WriteString(h.src[last:])
	return b.String()
}
