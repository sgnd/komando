package driver

import (
	"strings"
	"unicode"

	"github.com/sgnd/komando/internal/out"
)

// The readers of splitSQL (sql.go) for the tokens and comments that take
// more than one byte. Each starts at i and returns where the next token
// starts.

// lineComment skips the -- or # comment at i.
func (sp *splitter) lineComment(i int) (int, error) {
	sql, n := sp.sql, len(sp.sql)
	for i < n && !sp.d.commentEnd(sql, i) {
		i++
	}
	if sp.d.tsql && i < n && sql[i] != '\n' && !(sql[i] == '\r' && i+1 < n && sql[i+1] == '\n') {
		return 0, hiddenCode("end -- comments with a plain line break, or use /* ... */: komando cannot tell where SQL Server ends this one",
			"a -- comment holds a control character or an unusual line break")
	}
	return i, nil
}

// blockComment skips the /* comment at i, or in execAsCode the marker of
// a MySQL /*! ... */ comment, whose code stays.
func (sp *splitter) blockComment(i int) (int, error) {
	d, sql, n := sp.d, sp.sql, len(sp.sql)
	if d.execComments && i+2 < n && (sql[i+2] == '!' || sql[i+2] == 'M' && i+3 < n && sql[i+3] == '!') {
		if d.execAsCode && !sp.inExec { // the marker and its version number go; the code stays
			i += 3
			if sql[i-1] == 'M' {
				i++
			}
			for i < n && sql[i] >= '0' && sql[i] <= '9' {
				i++
			}
			sp.inExec = true
			return i, nil
		}
		return 0, out.Errf(out.ExitUsage, "SQL_HIDDEN_CODE",
			"write the statement without /*! ... */: MySQL runs what is inside, so komando cannot check it",
			"executable comments (/*! ... */) are not allowed")
	}
	if d.execComments && i+2 < n && sql[i+2] == '+' {
		// MySQL reads an optimizer hint with its quoted strings,
		// so a */ inside one does not end it
		body := sql[i+3:]
		if end := strings.Index(body, "*/"); end >= 0 {
			body = body[:end]
		}
		if strings.ContainsAny(body, "'\"`") {
			return 0, hiddenCode("write the hint without quotes, or leave it out: MySQL reads quoted text inside /*+ ... */, so komando cannot tell where the hint ends",
				"an optimizer hint /*+ ... */ holds a quote")
		}
	}
	return d.skipComment(sql, i)
}

// quoted reads the string or quoted name at i: '...', "...", `...` or
// [...] as the dialect has them.
func (sp *splitter) quoted(i int) (int, error) {
	d, sql, n, c := sp.d, sp.sql, len(sp.sql), sp.sql[i]
	closeCh := c
	if c == '[' {
		closeCh = ']'
	}
	// a prefix counts only where it starts a token: xE'...' is the name xE and a plain string
	prefix := func(p string) bool {
		k := i - len(p)
		return k >= 0 && strings.EqualFold(sql[k:i], p) && (k == 0 || !d.nameByte(sql[k-1]))
	}
	uEsc := d.unicodeEsc && prefix("U&")
	if uEsc && c == '"' {
		return 0, out.Errf(out.ExitUsage, "SQL_HIDDEN_CODE",
			`write the name without U& escapes (U&"\0064blink" is dblink): komando cannot check a name it cannot read`,
			`U&"..." names are not allowed`)
	}
	// MySQL escapes with backslash only inside '' and "", never in `names` (ClickHouse there too);
	// Postgres only inside E'...'
	esc := d.backslash && (c != '`' || d.clickhouse) || c == '\'' && d.dollar && prefix("E")
	j := i + 1
	for ; j < n; j++ {
		if esc && sql[j] == '\\' {
			j++
			continue
		}
		if sql[j] == closeCh {
			if j+1 < n && sql[j+1] == closeCh && (closeCh != ']' || d.tsql) {
				j++
				continue
			}
			break
		}
	}
	if j >= n {
		return 0, out.Usage("unterminated %c quote in SQL", c)
	}
	if c != '\'' { // quoted identifier: never a keyword, but still a function name
		name := sql[i+1 : j]
		if closeCh != ']' || d.tsql {
			name = strings.ReplaceAll(name, string(closeCh)+string(closeCh), string(closeCh))
		}
		sp.add(token{word: "\x00ident", ident: strings.ToUpper(name)}, i, j+1)
	} else {
		sp.add(token{punct: '\'', str: strings.ReplaceAll(sql[i+1:j], "''", "'"), esc: esc || uEsc}, i, j+1)
	}
	return j + 1, nil
}

// dollar reads the Postgres dollar quote ($$...$$, $tag$...$tag$) or the
// $1 parameter at i.
func (sp *splitter) dollar(i int) (int, error) {
	sql, n := sp.sql, len(sp.sql)
	j := i + 1
	for j < n && (isWord(sql[j]) && !unicode.IsDigit(rune(sql[j])) || j > i+1 && isWord(sql[j])) {
		j++
	}
	if j < n && sql[j] == '$' {
		tag := sql[i : j+1]
		end := strings.Index(sql[j+1:], tag)
		if end < 0 {
			return 0, out.Usage("unterminated %s quote in SQL", tag)
		}
		sp.add(token{punct: '\'', str: sql[j+1 : j+1+end]}, i, j+1+end+len(tag))
		return j + 1 + end + len(tag), nil
	}
	sp.add(token{punct: '$'}, i, i+1) // $1 parameter
	return i + 1, nil
}

// word reads the keyword, name or number at i.
func (sp *splitter) word(i int) (int, error) {
	d, sql, n, c := sp.d, sp.sql, len(sp.sql), sp.sql[i]
	j := i
	number := c >= '0' && c <= '9' // 1$$x$$ is 1 and a dollar quote; x$$ is one name
	for j < n && !(number && d.tsql) && (isWord(sql[j]) || !number && d.nameByte(sql[j])) {
		j++
	}
	if number && d.tsql {
		j = tsqlNumberEnd(sql, i) // SQL Server reads 1DROP as 1 DROP, 1eDROP as 1e DROP
	}
	if number && d.dollar && j < n && sql[j] == '$' && strings.Trim(sql[i:j], "0123456789") != "" {
		// 1abc$$ is 1 and the name abc$$ before Postgres 15, a dollar
		// quote after 0x1f or 1e5: the servers disagree, so refuse it
		return 0, out.Errf(out.ExitUsage, "SQL_HIDDEN_CODE",
			"put a space between a number and the name or $ after it: Postgres versions read this differently, so komando cannot check it",
			"%s$ is ambiguous", strings.ToLower(sql[i:j]))
	}
	sp.add(token{word: strings.ToUpper(sql[i:j])}, i, j)
	return j, nil
}
