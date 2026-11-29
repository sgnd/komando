package driver

import (
	"slices"
	"sort"
	"strings"
	"unicode"
)

// The statement window hides a password literal in user statements and a
// plain literal for a secret-named column (docs/design/sql-window-mask.md),
// and shows the rest of the SQL in clear. A literal is hidden only where it
// is a stored or compared value that cannot become code; anything komando
// is not sure of shows in clear, so the window never hides text that runs.

// secretWords make a column secret-named when they are the last part of
// its name: refresh_token, clientSecret, but not token_type. key counts
// only after one of keyOwners: api_key and apiKey, but not public_key.
// hash, digest and enc count only after one of hashOwners anywhere
// before: password_hash, token_enc, but not commit_hash.
var secretWords = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "secret": true, "token": true, "passphrase": true,
	"apikey": true, "masterkey": true, "accesskey": true, "privatekey": true, "accountkey": true, "secretkey": true,
}

var keyOwners = map[string]bool{"api": true, "master": true, "access": true, "private": true, "account": true, "secret": true}

var hashWords = map[string]bool{"hash": true, "digest": true, "enc": true}

var hashOwners = map[string]bool{"password": true, "passwd": true, "pwd": true, "secret": true, "token": true}

// secretName reports whether the column name (as typed, quotes removed)
// ends in a secret word. The name is cut into parts at _ and at changes of
// case: apiKey and api_key end in key, token_type ends in type.
func secretName(name string) bool {
	var parts []string
	var cur []rune
	r := []rune(name)
	for i, c := range r {
		cut := i > 0 && unicode.IsUpper(c) && (unicode.IsLower(r[i-1]) || unicode.IsDigit(r[i-1]) ||
			unicode.IsUpper(r[i-1]) && i+1 < len(r) && unicode.IsLower(r[i+1]))
		if c == '_' || cut {
			if len(cur) > 0 {
				parts = append(parts, strings.ToLower(string(cur)))
			}
			cur = nil
			if c == '_' {
				continue
			}
		}
		cur = append(cur, c)
	}
	if len(cur) > 0 {
		parts = append(parts, strings.ToLower(string(cur)))
	}
	n := len(parts)
	switch {
	case n == 0, n > 1 && (parts[0] == "is" || parts[0] == "has"): // a flag: is_secret, hasToken
		return false
	case secretWords[parts[n-1]]:
		return true
	case parts[n-1] == "key":
		return n > 1 && keyOwners[parts[n-2]]
	case hashWords[parts[n-1]]:
		return slices.ContainsFunc(parts[:n-1], func(p string) bool { return hashOwners[p] })
	}
	return false
}

// passwordPlugins are the MySQL and MariaDB plugins whose AS or USING
// value is a password hash; any other plugin's value (an OS user, a PAM
// service or mapping, a directory name) shows in clear.
var passwordPlugins = map[string]bool{
	"mysql_native_password": true, "caching_sha2_password": true, "sha256_password": true,
	"mysql_old_password": true, "ed25519": true, "parsec": true,
}

// realmPlugins are the MySQL plugins whose BY value names who may log in
// (a Kerberos realm), not a password: it shows in clear.
var realmPlugins = map[string]bool{"authentication_kerberos": true}

// unsure reports whether sql holds a character that servers may read as
// the end of a line comment where komando does not: a control character
// other than tab, \n and \r\n, or a Unicode line or paragraph separator.
func unsure(sql string) bool {
	for i, r := range sql {
		switch {
		case r == '\t', r == '\n', r == '\r' && i+1 < len(sql) && sql[i+1] == '\n':
		case unicode.IsControl(r), r == 0x2028, r == 0x2029:
			return true
		}
	}
	return false
}

// HideSecrets is sql with the content of each literal in the two positions
// replaced by mask; the quotes stay. Everything else is as typed.
func HideSecrets(kind, sql, mask string) string {
	d, ok := dialects[kind]
	if !ok || strings.Contains(sql, `\`) || kind == "clickhouse" && strings.Contains(sql, "$") || unsure(sql) {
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
	h.replaced(ts, h.secret(ts, k+1))
	return true
}

// identified hides the passwords of IDENTIFIED [WITH|VIA plugin]
// [BY|AS|USING [PASSWORD] 'x' [REPLACE 'old']] at k (MySQL, MariaDB and
// ClickHouse; AS, USING, VIA and BY PASSWORD are MySQL's and MariaDB's).
// In MySQL and MariaDB, AS and USING only for a plugin of passwordPlugins
// and BY not for one of realmPlugins, then each further OR plugin [...]
// (MariaDB); in ClickHouse each further , type BY 'x' of the list of
// methods, with VALID UNTIL 'date' between them.
func (h *hider) identified(ts []token, k int) {
	k++
	plugin := ""
	if k+1 < len(ts) && (ts[k].word == "WITH" || h.kind == "mysql" && ts[k].word == "VIA") {
		if plugin = h.plugin(ts[k+1]); plugin == "" {
			return
		}
		k += 2
	}
	for k < len(ts) {
		q, hide := -1, false // the last token of this method's value
		switch {
		case ts[k].word == "BY":
			k++
			if plugin == "" && h.kind == "mysql" && k+1 < len(ts) && ts[k].word == "PASSWORD" && ts[k+1].punct != '(' {
				k++
			}
			hide = h.kind != "mysql" || !realmPlugins[plugin]
		case h.kind == "mysql" && plugin != "" && (ts[k].word == "AS" || ts[k].word == "USING"):
			k++
			hide = passwordPlugins[plugin]
		case plugin != "":
			q = k - 1 // a plugin with no value
		default:
			return
		}
		switch {
		case q >= 0:
		case hide:
			q = h.secret(ts, k)
			h.replaced(ts, q)
		default:
			q = h.literal(ts, k)
		}
		if q < 0 {
			return
		}
		n := q + 1
		if h.kind == "clickhouse" && n+2 < len(ts) && ts[n].word == "VALID" && ts[n+1].word == "UNTIL" && ts[n+2].punct == '\'' {
			n += 3
		}
		switch {
		case h.kind == "clickhouse" && n+2 < len(ts) && ts[n].punct == ',' && wordTok(ts[n+1]) && ts[n+2].word == "BY":
			plugin, k = h.plugin(ts[n+1]), n+2
		case h.kind == "mysql" && n+1 < len(ts) && ts[n].word == "OR" && h.plugin(ts[n+1]) != "":
			plugin, k = h.plugin(ts[n+1]), n+2
		default:
			return
		}
	}
}

// plugin is the lower-case name of the plugin or method t, a name or a
// plain literal, or "".
func (h *hider) plugin(t token) string {
	switch {
	case t.word != "":
		return strings.ToLower(nameOf(t))
	case h.quote(t):
		return strings.ToLower(t.str)
	}
	return ""
}

// secret hides the password at k, a plain literal or MariaDB's
// PASSWORD('x'), and returns the index of its last token, or -1.
func (h *hider) secret(ts []token, k int) int {
	if h.kind == "mysql" && k+3 < len(ts) && ts[k].word == "PASSWORD" && ts[k+1].punct == '(' && ts[k+3].punct == ')' {
		if h.mark(ts, k+2) < 0 {
			return -1
		}
		return k + 3
	}
	return h.mark(ts, k)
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
		case h.kind == "snowflake" && t.word == "WITH" && k+2 < len(ts) && ts[k+1].word == "TAG" && ts[k+2].punct == '(':
			k = group(ts, k+2)
		case wordTok(t) && k+2 < len(ts) && ts[k+1].punct == '=':
			if q := h.literal(ts, k+2); q >= 0 {
				if slices.Contains(secret, t.word) {
					h.mark(ts, k+2)
				}
				k = q + 1
			} else if v := ts[k+2]; v.word != "" || v.punct == '\'' || h.kind == "snowflake" && (v.punct == '-' || v.punct == '+') && k+3 < len(ts) && isDigit(h.src[ts[k+3].at]) {
				if v.word == "" && v.punct != '\'' {
					k++ // the sign of a number
				}
				// Snowflake: a dotted name (db.public) or a decimal (1.5)
				for k += 3; h.kind == "snowflake" && ts[k-1].word != "" && k+1 < len(ts) && ts[k].punct == '.' && ts[k+1].word != ""; k += 2 {
				}
			} else if h.kind == "snowflake" && v.punct == '(' {
				k = group(ts, k+2)
			} else {
				return k
			}
		default:
			return k
		}
	}
	return k
}

// group is the index after the ) that closes the ( at k.
func group(ts []token, k int) int {
	for j := k + 1; j < len(ts); j++ {
		if ts[j].punct == ')' && ts[j].depth == ts[k].depth {
			return j + 1
		}
	}
	return len(ts) + 1 // unclosed: the list does not run to its end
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

// insertModifiers may stand between INSERT and INTO (MySQL).
var insertModifiers = map[string]bool{"IGNORE": true, "LOW_PRIORITY": true, "HIGH_PRIORITY": true, "DELAYED": true}

// insertColumns is the index of the ( of the column list of INSERT
// [IGNORE ...] [INTO] table (...) or REPLACE INTO table (...), or -1.
func insertColumns(ts []token) int {
	if ts[0].word != "INSERT" && ts[0].word != "REPLACE" {
		return -1
	}
	k := 1
	for k < len(ts) && insertModifiers[ts[k].word] {
		k++
	}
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
	columnBefore = map[string]bool{"SET": true, "WHERE": true, "AND": true, "OR": true, "NOT": true, "ON": true, "HAVING": true, "SELECT": true, "DISTINCT": true}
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
		if ts[k].punct != '=' || ts[k-1].word == "" || !secretName(h.name(ts[k-1])) {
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
		if n := q + 1; n < len(ts) && ts[n].punct != ',' && ts[n].punct != ')' && !valueEnd[ts[n].word] && !(h.kind == "sqlserver" && ts[n].word == "OUTPUT") {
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
		secret = append(secret, secretName(h.name(ts[k])))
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

// name is the name t as typed, without its quotes.
func (h *hider) name(t token) string {
	if t.word == "\x00ident" {
		return h.src[t.at+1 : t.end-1]
	}
	return h.src[t.at:t.end]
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
