package driver

import (
	"bytes"
	"errors"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
)

// The rule: the mask may only ever hide a value that is compared (with =)
// or stored, never anything that can become code. Where komando cannot
// tell, the answer is no window (an error that says why, without the
// secret), never a mask. So a literal is hidden only where komando's own
// lexer (splitSQL, which ClassifySQL rates with) reads its content, and
// SQL is refused when it holds a backslash, runs or sends text (a prepared
// or dynamic statement, a block, a remote call, a program), compares a
// secret other than with =, puts it in a variable, or passes it to a
// function komando does not know.

// secretWord in a name says the value after it is secret (PASSWORD,
// OLD_PASSWORD, AWS_SECRET_KEY, token, API_KEY, passphrase, MASTER_KEY).
var secretWord = regexp.MustCompile(`(?i)password|passwd|pwd|secret|token|api_?key|passphrase|master_?key|access_?key|private_?key|account_?key`)

// secretMention is a secret word in a comment or in quoted text.
var secretMention = regexp.MustCompile(`(?i)password|passwd|pwd|secret|token|api_?key|passphrase|master_?key|access_?key|private_?key|account_?key|identified`)

// secretAssign is password=VALUE inside a literal (a connection string,
// AccountKey=VALUE).
var secretAssign = regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|token|api_?key|passphrase|master_?key|access_?key|private_?key|account_?key)\s*=\s*`)

// labelAfter is what follows a secret word that names a value after it:
// 'password: x', 'secret key: x'.
var labelAfter = regexp.MustCompile(`^[\w \t-]{0,24}:`)

// urlScheme starts a URL inside a literal, whose scheme://user:password@host
// may hold a password.
var urlScheme = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://`)

// keyName is a literal naming a setting ('app.token'), whose value follows
// in set_config.
var keyName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// credentialArgs are the ClickHouse table functions (and engines) that take
// a password as an argument: which arguments, by their count, are hidden.
// Each reaches another server (sql-remote), so SQL with one gets no window.
var credentialArgs = map[string]func(n, i int) bool{
	"MYSQL":        func(n, i int) bool { return i == 4 },
	"POSTGRESQL":   func(n, i int) bool { return i == 4 },
	"MONGODB":      func(n, i int) bool { return i == 4 },
	"REMOTE":       remoteArg,
	"REMOTESECURE": remoteArg,
	"S3":           func(n, i int) bool { return i >= 1 }, // the key, the secret, and what may stand in their place
	"GCS":          func(n, i int) bool { return i >= 1 },
	"S3CLUSTER":    func(n, i int) bool { return i >= 2 },
}

// remoteArg: remote(addr, db.table, user, password[, key]) or remote(addr,
// db, table, user, password[, key]): the user and what follows it.
func remoteArg(n, i int) bool { return i >= 3 }

// keyArgs are the functions that take a key as an argument, and which
// argument it is: the key is a value, which the function never runs.
var keyArgs = map[string]int{
	"PGP_SYM_ENCRYPT": 1, "PGP_SYM_DECRYPT": 1, "PGP_SYM_ENCRYPT_BYTEA": 1, "PGP_SYM_DECRYPT_BYTEA": 1,
	"AES_ENCRYPT": 1, "AES_DECRYPT": 1, "HMAC": 1,
}

// bareNotPassword are the words after Oracle's IDENTIFIED BY that are no password.
var bareNotPassword = map[string]bool{"VALUES": true, "PASSWORD": true, "RANDOM": true, "EXTERNALLY": true, "GLOBALLY": true}

var (
	errSecretBackslash = errors.New("its SQL holds a password, key or token and a backslash, which servers read in different ways")
	errSecretComment   = errors.New("its SQL has a comment that names a password, key or token, which the window does not hide")
	errSecretQuoted    = errors.New("its SQL has quoted text that names a password, key or token before a quote or a colon, which the window cannot hide for sure")
	errSecretRuns      = errors.New("its SQL runs or sends text komando cannot follow (a prepared or dynamic statement, a block, a remote call, a program), so the window hides none of it")
	errSecretCompared  = errors.New("its SQL compares a password, key or token other than with =, which decides what runs")
	errSecretVariable  = errors.New("its SQL puts a password, key or token in a variable, whose text may run later")
	errSecretCall      = errors.New("its SQL passes a password, key or token to a function komando does not know, which may run it")
)

// pureFuncs only compute a value from their arguments (hashes, encodings,
// string functions): a literal in their call is a value, never code.
var pureFuncs = map[string]bool{
	"CRYPT": true, "GEN_SALT": true, "MD5": true, "SHA1": true, "SHA2": true, "SHA224": true, "SHA256": true,
	"SHA384": true, "SHA512": true, "DIGEST": true, "HMAC": true, "ENCODE": true, "DECODE": true, "CONVERT": true,
	"PASSWORD": true, "OLD_PASSWORD": true, "ENCRYPT": true, "AES_ENCRYPT": true, "PGP_SYM_ENCRYPT": true,
	"HASHBYTES": true, "PWDENCRYPT": true, "TO_BASE64": true, "BASE64_ENCODE": true, "HEX": true, "UNHEX": true,
	"MD5_HEX": true, "SHA1_HEX": true, "SHA2_HEX": true, "CONCAT": true, "CONCAT_WS": true, "LOWER": true,
	"UPPER": true, "TRIM": true, "LTRIM": true, "RTRIM": true, "REPLACE": true, "SUBSTR": true, "SUBSTRING": true,
	"COALESCE": true, "NULLIF": true, "CAST": true, "CHR": true, "CHAR": true,
	"PGP_SYM_DECRYPT": true, "PGP_SYM_ENCRYPT_BYTEA": true, "PGP_SYM_DECRYPT_BYTEA": true, "AES_DECRYPT": true,
}

// compareWords begin or continue a comparison other than =: LIKE, IN,
// BETWEEN, IS DISTINCT FROM, NOT, ANY.
var compareWords = map[string]bool{
	"NOT": true, "LIKE": true, "ILIKE": true, "GLOB": true, "REGEXP": true, "RLIKE": true, "SIMILAR": true,
	"MATCH": true, "IN": true, "BETWEEN": true, "IS": true, "ANY": true, "ALL": true, "SOME": true,
	"TO": true, "DISTINCT": true, "FROM": true,
}

// HideSecrets is sql with the content of each password, key or token
// literal replaced by mask: in the value after a name holding PASSWORD,
// SECRET or TOKEN, after IDENTIFIED [WITH plugin] BY or AS (and REPLACE),
// in the value after a literal naming such a setting, in a secret column of INSERT ... VALUES, in the
// password argument of a ClickHouse table function, and password=VALUE or
// user:password@ inside any literal. Quotes and prefixes stay; the length
// does not show. An error means the text cannot be shown with its secrets
// hidden for sure (see the rule at the top). ClickHouse's heredocs
// ($$...$$) are read here as text; ClassifySQL refuses them, and every
// caller classifies the SQL first, so none reaches a window.
func HideSecrets(kind, sql, mask string) (string, error) {
	d, ok := dialects[kind]
	if !ok {
		return "", noSQL(kind)
	}
	_, stmts, err := splitSQL(sql, d)
	if err != nil {
		return "", err
	}
	h := &hider{src: sql, kind: kind, hidden: map[int]span{}}
	for _, ts := range stmts {
		for k := range ts {
			h.from(ts, k)
		}
	}
	if h.err != nil {
		return "", h.err
	}
	if err := h.check(stmts); err != nil {
		return "", err
	}
	if len(h.hidden) > 0 || len(h.parts) > 0 {
		if strings.Contains(sql, `\`) {
			// whether a backslash escapes the next quote depends on the
			// server's settings, so a mask could cover text the server runs
			return "", errSecretBackslash
		}
		if runsText(kind, sql) {
			return "", errSecretRuns
		}
	}
	return h.apply(mask), nil
}

// runsText reports whether sql runs or sends text komando cannot follow
// (ClassifySQL's sql-opaque, sql-remote and sql-program), or is SQL
// ClassifySQL refuses: a mask there could cover code.
func runsText(kind, sql string) bool {
	plan, err := ClassifySQL(kind, sql)
	return err != nil || slices.ContainsFunc(plan.RuleIDs, func(id string) bool {
		return id == "sql-opaque" || id == "sql-remote" || id == "sql-program"
	})
}

type span struct{ at, end int }

type hider struct {
	src, kind string
	hidden    map[int]span // by the token's start, so a literal is hidden once
	parts     []span       // parts of literals: password=VALUE in a connection string
	err       error        // why the text cannot be shown with its secrets hidden
}

// from hides what token k of a statement says is secret.
func (h *hider) from(ts []token, k int) {
	t := ts[k]
	switch {
	case t.word == "IDENTIFIED":
		h.identified(ts, k)
	case isName(t) && secretWord.MatchString(nameOf(t)):
		h.value(ts, k+1, t.depth)
	case t.punct == '\'' && keyName.MatchString(t.str) && secretWord.MatchString(t.str) &&
		k >= 2 && ts[k-1].punct == '(' && nameOf(ts[k-2]) == "SET_CONFIG" && k+1 < len(ts) && ts[k+1].punct == ',':
		h.expr(ts, k+2)
	case h.kind == "clickhouse" && credentialArgs[t.word] != nil && k+1 < len(ts) && ts[k+1].punct == '(':
		h.args(ts, k+1, credentialArgs[t.word])
	case keyArgs[nameOf(t)] > 0 && k+1 < len(ts) && ts[k+1].punct == '(':
		h.args(ts, k+1, func(_, i int) bool { return i == keyArgs[nameOf(t)] })
	case t.word == "INSERT", t.word == "REPLACE" && k+1 < len(ts) && ts[k+1].word == "INTO":
		h.insert(ts, k)
	}
}

// value hides the value after the secret name at k-1 (expr), or for SET
// PASSWORD FOR user = 'x' the value after the =. A comparison other than
// = with a literal, and a value put in a variable, are refused.
func (h *hider) value(ts []token, k, depth int) {
	name := k - 1
	if k+1 < len(ts) && ts[k].punct == ':' && ts[k+1].punct == '=' {
		h.err = errSecretVariable // name := value: a PL/SQL variable or a named argument
		return
	}
	k = gap(ts, k)
	if k < len(ts) && ts[k].word == "FOR" {
		for k < len(ts) && !(ts[k].punct == '=' && ts[k].depth == depth) {
			k++
		}
		k = gap(ts, k)
	}
	if h.compared(ts, k) {
		h.err = errSecretCompared
		return
	}
	n := len(h.hidden)
	h.expr(ts, k)
	if len(h.hidden) > n && h.variable(ts, name) {
		h.err = errSecretVariable
	}
}

// compared reports whether a comparison other than = with a literal
// starts at k: LIKE '%', <> 'a', IN ('a'), = ANY('{a}').
func (h *hider) compared(ts []token, k int) bool {
	start := k
	for ; k < len(ts) && (ts[k].punct != 0 && strings.IndexByte("<>!~*=(", ts[k].punct) >= 0 || compareWords[ts[k].word]); k++ {
		if k == start && (ts[k].punct == '=' || ts[k].punct == '(' || ts[k].word == "FROM" || ts[k].word == "TO" || ts[k].word == "DISTINCT") {
			return false
		}
	}
	return k > start && h.literal(ts, k) >= 0
}

// variable reports whether the name at k is a variable, whose text may
// run later (PREPARE ... FROM @v, EXEC(@v), IDENTIFIER($v)): @name, or a
// name that DECLARE, or Snowflake's and BigQuery's SET and LET, give a value.
func (h *hider) variable(ts []token, k int) bool {
	if k > 0 && ts[k-1].punct == '@' {
		return true
	}
	first := ts[0].word
	return first == "DECLARE" || (h.kind == "snowflake" || h.kind == "bigquery") && (first == "SET" || first == "LET")
}

// expr hides every literal of the expression at k, as far as operators
// join its operands: 'a' || lower('b'), md5('s') || 'x', ('a')::text.
func (h *hider) expr(ts []token, k int) {
	for first := true; h.err == nil; first = false {
		next, lit, ok := h.operand(ts, k, first)
		if !ok {
			return
		}
		k = next
		for k+2 < len(ts) && ts[k].punct == ':' && ts[k+1].punct == ':' && isName(ts[k+2]) {
			k += 3 // a cast
		}
		switch {
		case operatorAt(ts, k) == 2:
			k += 2
		case operatorAt(ts, k) == 1:
			k++
		case lit && h.literal(ts, k) >= 0: // a literal written next to the last one
		default:
			return
		}
	}
}

// operatorAt is the length of the operator that joins two operands at k
// (|| + - * / %), or 0.
func operatorAt(ts []token, k int) int {
	switch {
	case k+1 < len(ts) && ts[k].punct == '|' && ts[k+1].punct == '|':
		return 2
	case k < len(ts) && ts[k].punct != 0 && strings.IndexByte("+-*/%", ts[k].punct) >= 0:
		return 1
	}
	return 0
}

// operand hides the literals of the operand at k (a literal, a call of a
// function in pureFuncs, a group in parentheses, CASE ... END, or a name
// that an operator follows or comes after) and returns where it ends and
// whether it was a literal.
func (h *hider) operand(ts []token, k int, first bool) (next int, lit, ok bool) {
	if v := h.literal(ts, k); v >= 0 {
		h.hide(ts[v])
		return v + 1, true, true
	}
	switch {
	case k >= len(ts):
	case ts[k].punct == '(':
		return h.hideTo(ts, k+1, func(t token) bool { return t.punct == ')' && t.depth == ts[k].depth }), false, true
	case h.call(ts, k):
		return h.hideTo(ts, k+2, func(t token) bool { return t.punct == ')' && t.depth == ts[k+1].depth }), false, true
	case ts[k].word == "CASE":
		return h.hideTo(ts, k+1, func(t token) bool { return t.word == "END" && t.depth == ts[k].depth }), false, true
	case isName(ts[k]) && (!first || operatorAt(ts, k+1) > 0):
		return k + 1, false, true
	}
	return k, false, false
}

// call reports whether a call starts at k; one of a function not in
// pureFuncs is refused (h.err).
func (h *hider) call(ts []token, k int) bool {
	if k+1 >= len(ts) || !isName(ts[k]) || ts[k+1].punct != '(' {
		return false
	}
	if !pureFuncs[nameOf(ts[k])] {
		h.err = errSecretCall
	}
	return true
}

// hideTo hides every literal from k to the token that ends says ends the
// operand (CASE ... END nests by counting) and returns the index after it.
func (h *hider) hideTo(ts []token, k int, ends func(token) bool) int {
	cases := 0
	for ; k < len(ts); k++ {
		switch t := ts[k]; {
		case t.word == "CASE":
			cases++
		case ends(t) && (t.word != "END" || cases == 0):
			return k + 1
		case t.word == "END":
			cases--
		case h.call(ts, k):
		case h.hideable(t):
			h.hide(t)
		}
	}
	return k
}

// identified hides the password of IDENTIFIED [WITH plugin] BY|AS
// [VALUES|PASSWORD] value [REPLACE old].
func (h *hider) identified(ts []token, k int) {
	k++
	if k+1 < len(ts) && ts[k].word == "WITH" {
		k += 2
	}
	if k >= len(ts) || ts[k].word != "BY" && ts[k].word != "AS" {
		return
	}
	k++
	if k < len(ts) && (ts[k].word == "VALUES" || ts[k].word == "PASSWORD") {
		k++
	}
	for range 2 { // the new password, then the old one after REPLACE
		v := h.literal(ts, k)
		switch {
		case v >= 0:
			h.hide(ts[v])
		case h.kind == "oracle" && k < len(ts) && isWordTok(ts[k]) && !bareNotPassword[ts[k].word]:
			v = k
			h.hide(ts[v])
		default:
			return
		}
		if v+1 >= len(ts) || ts[v+1].word != "REPLACE" {
			return
		}
		k = v + 2
	}
}

// args hides the literals in the arguments of the call whose ( is at
// open that which says are secret, by their count and place.
func (h *hider) args(ts []token, open int, which func(n, i int) bool) {
	end, n := open+1, 1
	for ; end < len(ts) && !(ts[end].punct == ')' && ts[end].depth == ts[open].depth); end++ {
		if ts[end].punct == ',' && ts[end].depth == ts[open].depth+1 {
			n++
		}
	}
	i := 0
	for m := open + 1; m < end; m++ {
		if ts[m].punct == ',' && ts[m].depth == ts[open].depth+1 {
			i++
		} else if h.hideable(ts[m]) && which(n, i) {
			h.hide(ts[m])
		}
	}
}

// insert hides the values of secret columns in INSERT ... (cols) VALUES (...), ...
func (h *hider) insert(ts []token, k int) {
	for k < len(ts) && ts[k].punct != '(' && ts[k].word != "VALUES" && ts[k].word != "VALUE" && ts[k].word != "SELECT" && ts[k].word != "SET" {
		k++
	}
	if k >= len(ts) || ts[k].punct != '(' {
		return
	}
	base := ts[k].depth
	secret := map[int]bool{}
	col := 0
	for k++; k < len(ts) && !(ts[k].punct == ')' && ts[k].depth == base); k++ {
		switch {
		case ts[k].punct == ',' && ts[k].depth == base+1:
			col++
		case isName(ts[k]) && secretWord.MatchString(nameOf(ts[k])):
			secret[col] = true
		}
	}
	if len(secret) == 0 || k+1 >= len(ts) || ts[k+1].word != "VALUES" && ts[k+1].word != "VALUE" {
		return
	}
	for k += 2; k < len(ts) && ts[k].punct == '(' && ts[k].depth == base; k++ {
		i := 0
		for k++; k < len(ts) && !(ts[k].punct == ')' && ts[k].depth == base); k++ {
			switch {
			case ts[k].punct == ',' && ts[k].depth == base+1:
				i++
			case !secret[i], h.call(ts, k):
			case h.hideable(ts[k]):
				h.hide(ts[k])
			}
		}
		if k+1 >= len(ts) || ts[k+1].punct != ',' {
			return
		}
		k++
	}
}

// hide hides the content of literal t.
func (h *hider) hide(t token) { h.hidden[t.at] = h.content(t) }

// content is the part of t between its quotes: inside $tag$...$tag$, or
// a bare word (Oracle's password, a 0x hash) whole.
func (h *hider) content(t token) span {
	switch {
	case isWordTok(t):
		return span{t.at, t.end}
	case h.src[t.at] == '$':
		n := strings.IndexByte(h.src[t.at+1:], '$') + 2
		return span{t.at + n, t.end - n}
	}
	return span{t.at + 1, t.end - 1}
}

// check hides password=VALUE and user:password@ in the other literals, and
// refuses a comment or a literal that names a secret before a quote: the
// secret may sit in it where komando cannot find it for sure.
func (h *hider) check(stmts [][]token) error {
	var all []token
	for _, ts := range stmts {
		all = append(all, ts...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at < all[j].at })
	last := 0
	for _, t := range all {
		if secretMention.MatchString(h.src[last:t.at]) {
			return errSecretComment
		}
		last = t.end
		if _, done := h.hidden[t.at]; done || !h.quoted(t) {
			continue
		}
		s := h.content(t)
		if err := h.inLiteral(s); err != nil {
			return err
		}
	}
	if secretMention.MatchString(h.src[last:]) {
		return errSecretComment
	}
	return nil
}

// inLiteral hides the passwords of connection strings in the literal
// content s: password=VALUE to the next white space (to the end of the
// literal when the value starts with a quote or a brace), and the password
// of scheme://user:password@host to the last @ before white space.
func (h *hider) inLiteral(s span) error {
	text := h.src[s.at:s.end]
	var parts []span
	for _, m := range secretAssign.FindAllStringIndex(text, -1) {
		end := m[1] + strings.IndexFunc(text[m[1]:], unicode.IsSpace)
		if end < m[1] || m[1] < len(text) && strings.ContainsRune(`'"{`, rune(text[m[1]])) {
			end = len(text)
		}
		parts = append(parts, span{s.at + m[1], s.at + end})
	}
	for _, m := range urlScheme.FindAllStringIndex(text, -1) {
		auth := text[m[1]:]
		if e := strings.IndexFunc(auth, unicode.IsSpace); e >= 0 {
			auth = auth[:e]
		}
		colon, at := strings.IndexByte(auth, ':'), strings.LastIndexByte(auth, '@')
		if colon >= 0 && colon+1 < at {
			parts = append(parts, span{s.at + m[1] + colon + 1, s.at + m[1] + at})
		}
	}
	visible := []byte(text)
	for _, p := range parts {
		for i := p.at; i < p.end; i++ {
			visible[i-s.at] = ' '
		}
	}
	for _, loc := range secretMention.FindAllIndex(visible, -1) {
		after := visible[loc[1]:]
		if bytes.ContainsAny(after, "'\"$`") || labelAfter.Match(after) {
			return errSecretQuoted
		}
	}
	h.parts = append(h.parts, parts...)
	return nil
}

// apply is the text with every hidden part replaced by mask.
func (h *hider) apply(mask string) string {
	spans := append([]span{}, h.parts...)
	for _, s := range h.hidden {
		spans = append(spans, s)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].at < spans[j].at })
	var b strings.Builder
	last := 0
	for _, s := range spans {
		if s.at < last {
			last = max(last, s.end) // overlaps a part already hidden
			continue
		}
		b.WriteString(h.src[last:s.at])
		b.WriteString(mask)
		last = s.end
	}
	b.WriteString(h.src[last:])
	return b.String()
}

// gap skips what may stand between a secret name and its value: = and (.
func gap(ts []token, k int) int {
	for k < len(ts) && (ts[k].punct == '=' || ts[k].punct == '(') {
		k++
	}
	return k
}

// literal is the index of the literal at k, after a prefix written next to
// it (E”, N”, U&”, _utf8mb4”), or -1.
func (h *hider) literal(ts []token, k int) int {
	switch {
	case k >= len(ts):
		return -1
	case h.hideable(ts[k]):
		return k
	case k+1 < len(ts) && isWordTok(ts[k]) && literalPrefix(ts[k].word) && ts[k].end == ts[k+1].at && h.quoted(ts[k+1]):
		return k + 1
	case k+2 < len(ts) && ts[k].word == "U" && ts[k+1].punct == '&' && ts[k].end == ts[k+1].at && ts[k+1].end == ts[k+2].at && h.quoted(ts[k+2]):
		return k + 2
	}
	return -1
}

// literalPrefix are the words written next to a quote that make it another
// kind of string: E, N, B, X, R and RB (BigQuery), Q (Oracle), and MySQL's
// character set introducers (_utf8mb4).
func literalPrefix(w string) bool {
	switch w {
	case "E", "N", "B", "X", "R", "RB", "BR", "Q", "NQ":
		return true
	}
	return strings.HasPrefix(w, "_")
}

// hideable is a token whose content may be hidden: a quoted literal, a
// "..." (MySQL's string, Oracle's quoted password) or a 0x hash.
func (h *hider) hideable(t token) bool {
	return h.quoted(t) || isWordTok(t) && strings.HasPrefix(t.word, "0X")
}

func (h *hider) quoted(t token) bool {
	return t.punct == '\'' || t.word == "\x00ident" && h.src[t.at] == '"'
}

func isWordTok(t token) bool { return t.word != "" && t.word != "\x00ident" }

func isName(t token) bool { return t.word != "" }
