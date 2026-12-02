package out

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Hidden is what a password, key or token looks like in masked output.
// Writing text that still holds it is refused (HasHidden), so a masked file
// read by an agent can never be written back over the real one.
const Hidden = "[hidden]"

// Masking hides values that look like secrets, wherever they come from: a
// .env or config file, `env`, a log line, a database row. It is applied to
// output for AI agents (Printer.Mask). It is a best effort on top of the
// vault redaction, which hides every vault value exactly.
var (
	pemKey = regexp.MustCompile(`(?s)-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY( BLOCK)?-----.*?(-----END ((?:[A-Z0-9]+ )*)PRIVATE KEY( BLOCK)?-----|$)`)
	// the end of a key whose BEGIN line was cut off (a read of the end of a file): the
	// base64 lines right before END (line-numbered or not), and END
	pemBody = regexp.MustCompile(`(?m)(?:^[ \t]*(?:\d+\t)?[A-Za-z0-9+/=]+\r?\n)+[ \t]*(?:\d+\t)?-----END ((?:[A-Z0-9]+ )*)PRIVATE KEY( BLOCK)?-----`)
	urlPw   = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@"'\\]+:)([^\s@/"'\\]+)@`)
	bearer  = regexp.MustCompile(`(?i)\b(bearer|basic|token)([ \t]+)([A-Za-z0-9._~+/=-]{12,})`) // same line only
	// NAME=value, NAME: value, "name": "value", --name=value
	assign = regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:passw(?:or)?d|passphrase|pwd|pass|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|authorization|(?:stored|server|salted)[_-]?key|[_.-]key)[A-Za-z0-9_.-]*)(["']?[ \t]*[:=][ \t]*["']?)([^\s"'\\,;&}]+)`)
	// well-known token shapes, wherever they appear
	tokens = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`)
	// Redis and Sentinel config: "requirepass pw", "sentinel auth-pass
	// mymaster pw" (redis.conf, also behind grep's "file:" and "12:")
	redisPw = regexp.MustCompile(`(?mi)^(` + grepPrefix + `[ \t]*(?:` + redisPwNames + `|sentinel[ \t]+sentinel-pass|sentinel[ \t]+auth-pass[ \t]+\S+)[ \t]+)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"']+)`)
	// redis-cli CONFIG GET: the name on one line, the value on the next,
	// numbered ("1) \"requirepass\"") or raw
	redisPwPair = regexp.MustCompile(`(?mi)^([ \t]*(?:\d+\)[ \t]*)?"?(?:` + redisPwNames + `|sentinel-pass)"?[ \t]*\r?\n[ \t]*(?:\d+\)[ \t]*)?)([^\r\n]+)`)
	// a Redis ACL rule: ">pw" and "<pw" are plaintext passwords, "#hash" an
	// unsalted SHA-256 (redis.conf, users.acl, ACL LIST)
	redisACL     = regexp.MustCompile(`(?mi)^` + grepPrefix + `[ \t]*(?:\d+\)[ \t]*)?"?user[ \t]+\S+[ \t].*$`)
	redisACLPass = regexp.MustCompile(`(^|[ \t])([<>])[^\s"]+|(^|[ \t])([#!])[0-9a-fA-F]{64}\b`)
	// password hashes, as in /etc/shadow
	pwHash = regexp.MustCompile(`\$(?:1|2[abxy]?|5|6|y|gy|7|argon2[a-z]*)\$[^\s:"'\\]{8,}`)
	// a JSON object key that names a secret: its whole string value is hidden
	secretKey = regexp.MustCompile(`(?i)^[A-Za-z0-9_.-]*(?:passw(?:or)?d|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|authorization|(?:stored|server|salted)[_-]?key|[_.-]key)[A-Za-z0-9_.-]*$`)
	// a key whose whole value is stored credentials, whatever its shape:
	// MongoDB keeps each user's SCRAM verifiers in an object under
	// "credentials" ({"SCRAM-SHA-256": {salt, storedKey, serverKey}})
	credContainer = regexp.MustCompile(`(?i)^(?:credentials?|passw(?:or)?ds?|scram[-_][A-Za-z0-9_.-]*)$`)
	// keys inside such a container that say what kind of login it is,
	// not the login itself
	plainCredKey = regexp.MustCompile(`(?i)^(?:type|kind|name|user|username|db|policy|mechanism|helper|source|algorithm|iterationcount)$`)
	// komando's own lists of secret names ("secrets": ["db-pass"])
	ownList = regexp.MustCompile(`(?i)^(?:secrets?|secrets?_[a-z_]+|host_keys_[a-z_]+)$`)
	// keys that name a secret but hold no value komando would hide
	// (snake_case or kebab-case: secret_name, --host-key-policy; a Pub/Sub
	// message's ordering_key, which groups messages; PostgreSQL's BYPASSRLS)
	notSecretKey = regexp.MustCompile(`(?i)(^(max|min|num|public)[_-]|^public|bypass|pub_?keys?$|^ordering[_-]key$|fingerprint|(ref|refs|[_-](?:name|names|id|count|file|path|type|hint|endpoint|url|uri|host|port|needed|length|len|size|ttl|expiry|expires|timeout|max|min|enabled|required|policy|mode|header|field|param|command|cmd))$)`)
)

const (
	redisPwNames = `requirepass|masterauth|primaryauth|tls-key-file-pass|tls-client-key-file-pass`
	grepPrefix   = `(?:[^\s:]+:|[^\s:]*-\d+-)*` // grep -H, -n and context lines
)

// MaskSecrets hides secret-looking values in plain text.
func MaskSecrets(s string) string {
	if s == "" {
		return s
	}
	s = pemKey.ReplaceAllString(s, "[hidden: private key]")
	s = pemBody.ReplaceAllString(s, "[hidden: private key]")
	s = urlPw.ReplaceAllString(s, "${1}"+Hidden+"@")
	s = bearer.ReplaceAllString(s, "${1}${2}"+Hidden)
	s = SQLPasswords(s, hideSQLPassword)
	s = maskAssign(s)
	s = maskRedis(s)
	s = tokens.ReplaceAllString(s, Hidden)
	return pwHash.ReplaceAllString(s, Hidden)
}

// maskAssign hides the value of NAME=value, NAME: value and the like.
func maskAssign(s string) string {
	idx := assign.FindAllStringSubmatchIndex(s, -1)
	if idx == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range idx {
		name, sep, v := s[m[2]:m[3]], s[m[4]:m[5]], s[m[6]:m[7]]
		if credentialRef(name, sep, v) || keepValue(name, v) || prose(s, m) || sqlHiddenNext(s, m[7]) {
			// credential:NAME is a komando reference, [credential:NAME] a hidden value;
			// PASSWORD = N'[hidden]' and PASSWORD('[hidden]') the SQL pass hid
			continue
		}
		b.WriteString(s[last:m[6]])
		b.WriteString(Hidden)
		last = m[7]
	}
	b.WriteString(s[last:])
	return b.String()
}

// pluralHeads are names that, before ": ", start a sentence or a list
// rather than give a value: "Would re-encrypt 3 secrets: the vault's key".
var pluralHeads = map[string]bool{"secrets": true, "passwords": true, "tokens": true, "keys": true, "credentials": true}

// prose reports whether an assign match m in s is komando's own sentence,
// not a value: a plural heading followed by ": ", a lowercase word and
// more words on the same line ("3 secrets: the vault's key ..."). A value
// alone on its line, or one with digits, capitals or symbols, stays hidden.
func prose(s string, m []int) bool {
	name, sep, v := s[m[2]:m[3]], s[m[4]:m[5]], s[m[6]:m[7]]
	if !pluralHeads[strings.ToLower(name)] || !strings.HasPrefix(sep, ":") || !strings.HasSuffix(sep, " ") {
		return false
	}
	for _, r := range v {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	rest := s[m[7]:]
	more := strings.TrimLeft(rest, " ")
	return len(more) < len(rest) && more != "" && more[0] != '\n' && more[0] != '\r'
}

// maskRedis hides passwords written the Redis way, with a space after the
// name instead of "=" or ":".
func maskRedis(s string) string {
	hide := func(re *regexp.Regexp) func(string) string {
		return func(m string) string {
			sub := re.FindStringSubmatch(m)
			v := sub[2]
			q := ""
			if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
				q, v = v[:1], v[1:len(v)-1]
			}
			if v == "" || keepValue("password", v) {
				return m
			}
			return sub[1] + q + Hidden + q
		}
	}
	s = redisPw.ReplaceAllStringFunc(s, hide(redisPw))
	s = redisPwPair.ReplaceAllStringFunc(s, hide(redisPwPair))
	return redisACL.ReplaceAllStringFunc(s, func(line string) string {
		return redisACLPass.ReplaceAllString(line, "${1}${3}${2}${4}"+Hidden)
	})
}

// credentialRef reports whether NAME SEP value is komando's reference
// credential:NAME. Only a well-formed name counts (Audit E1, low): any
// other value after "credential:" may be a password, and is hidden.
func credentialRef(name, sep, v string) bool {
	return sep == ":" && strings.EqualFold(name, "credential") && credentialName(v)
}

// credentialName reports whether v, after "credential:", is a
// well-formed name. The name may close a sentence, a label or a command
// in backticks ("`komando ... credential:db`)."), and komando's own
// format strings and catalog stand %s or … for it.
func credentialName(v string) bool {
	n := strings.TrimRight(v, "`)].:")
	n = strings.ReplaceAll(strings.ReplaceAll(n, "%s", "x"), "…", "x")
	return credName.MatchString(n)
}

// credName is a well-formed credential name, as in [credential:NAME].
var credName = regexp.MustCompile(`^[A-Za-z0-9_.@/-]+$`)

// keepValue: values that are not secrets, so masking them would only hide
// what an agent needs (a komando reference, a boolean, a placeholder).
func keepValue(name, v string) bool {
	if notSecretKey.MatchString(name) {
		return true
	}
	// a sentence goes on after the value: "KOMANDO_KEYCHAIN=off: komando
	// keeps ..." (a value that only ends in ":" or "." is still checked whole)
	lv := strings.TrimRight(strings.ToLower(v), ":.")
	switch lv {
	case "-", "true", "false", "yes", "no", "on", "off", "null", "none", "nil", "required", "optional", "string", "[", "bearer", "basic":
		return true
	}
	// references, placeholders, structure ({name: …} in YAML), paths, plain
	// URLs (a URL with a password in it is hidden by urlPw), and komando's
	// own hints: "save its password: `komando credential password add web1-pass`" names
	// the command to run, which no password starts with
	if r, ok := strings.CutPrefix(lv, "credential:"); ok {
		return credentialName(r)
	}
	if r, ok := strings.CutPrefix(lv, "[credential:"); ok {
		return strings.Contains(r, "]") && credentialName(r)
	}
	for _, p := range []string{"[hidden", "env:", "file:", "op://", "vault:", "aws-sm:", "gcp-sm:", "azure-kv:", "${", "$(", "<", "{", "[", "/", "./", "http://", "https://", "`komando"} {
		if strings.HasPrefix(lv, p) {
			return true
		}
	}
	return false
}

// HasHidden reports whether text holds a value komando hid from an agent
// ([hidden], [hidden: KIND] or [credential:NAME], or [secret:NAME] that
// v0.17 printed). Such text must not be written to a file or a database:
// it would destroy the real value.
func HasHidden(s string) bool {
	return hiddenLabel.MatchString(s) || secretLabel.MatchString(s) || format2Label.MatchString(s)
}

var (
	secretLabel = regexp.MustCompile(`\[credential:[A-Za-z0-9_.@/-]+\]`)
	hiddenLabel = regexp.MustCompile(`\[hidden(?:: [a-z ]+)?\]`)
	// format2Label is the vault value's label before the store's format 3
	format2Label = regexp.MustCompile(`\[secret:[A-Za-z0-9_.@/-]+\]`)
)

// maskJSON hides secrets inside the string values of a JSON document: each
// string is decoded, masked as text and encoded again, and a string under a
// key that names a secret (password, token, ...) is hidden whole. Numbers,
// keys and structure are left as they are, so the document stays valid.
//
// envelope says b is komando's own envelope ({"ok":...,"data":...}), written
// by the printer. Only then may the rows of `credential list` stay readable
// (ownCredentialRow). A document that came from outside (a MongoDB document
// or reply) is not the envelope, whatever its keys: its root is its own.
func maskJSON(b []byte, envelope bool) []byte {
	var outb bytes.Buffer
	lastKey := ""
	var parents []string // the key each open object or array is the value of
	var arrays []bool    // whether each of them is an array
	i := 0
	for i < len(b) {
		c := b[i]
		if c != '"' {
			switch c {
			case '{', '[':
				k := ""
				if isValueOf(&outb) {
					k = lastKey
				}
				parents = append(parents, k)
				arrays = append(arrays, c == '[')
				lastKey = ""
			case '}', ']':
				if len(parents) > 0 {
					parents = parents[:len(parents)-1]
					arrays = arrays[:len(arrays)-1]
				}
			}
			outb.WriteByte(c)
			i++
			continue
		}
		end := stringEnd(b, i)
		lit := b[i:end]
		i = end
		// a key is a string followed by ':'
		j := i
		for j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r') {
			j++
		}
		var s string
		if json.Unmarshal(lit, &s) != nil {
			outb.Write(lit)
			continue
		}
		if j < len(b) && b[j] == ':' {
			lastKey = s
			outb.Write(lit)
			continue
		}
		key := lastKey
		lastKey = ""
		parent := ""
		if len(parents) > 0 {
			parent = parents[len(parents)-1]
		}
		inList := len(arrays) > 0 && arrays[len(arrays)-1]
		var m string
		switch {
		case key != "" && isValueOf(&outb) && secretKey.MatchString(key) && !keepValue(key, s) && s != "":
			m = Hidden
		case s != "" && underCredentials(parents) && !keepValue(key, s) && !plainCredKey.MatchString(key) && !(envelope && ownCredentialRow(parents, arrays, key)):
			// stored credentials in an object or a list: all of it
			m = Hidden
		case s != "" && key == "" && inList && secretKey.MatchString(parent) && !notSecretKey.MatchString(parent) && !ownList.MatchString(parent) && !keepValue(parent, s) && secretShaped(s):
			// a list under a key that names a secret ("apiKeys": [...]),
			// of values shaped like one: komando's own lists of names
			// ("secrets_unused": ["db-pass"]) and public keys stay
			m = Hidden
		case key != "" && (parent == "data" || parent == "stringData") && len(parents) >= 3 && kubeSecretValue(s):
			// (deeper than komando's own envelope "data", which is at depth 1)
			// a Kubernetes Secret: every value under data is a secret
			m = Hidden
		default:
			m = MaskSecrets(s)
		}
		if m == s {
			outb.Write(lit)
			continue
		}
		var e bytes.Buffer
		enc := json.NewEncoder(&e)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(m)
		outb.Write(bytes.TrimRight(e.Bytes(), "\n"))
	}
	return outb.Bytes()
}

// secretShaped: a value that could be a key or a token: one word of at
// least 12 characters. A name (db-pass, regcred, id) or a public key line
// ("ssh-ed25519 AAAA... bob") is not.
func secretShaped(s string) bool {
	return len(s) >= 12 && !strings.ContainsAny(s, " \t\n")
}

// underCredentials reports whether one of the open objects or arrays is
// the value of a key that holds stored credentials (credContainer).
func underCredentials(parents []string) bool {
	for _, k := range parents {
		if k != "" && credContainer.MatchString(k) {
			return true
		}
	}
	return false
}

// ownCredentialRow reports whether the string just reached is a field of a row
// of `credential list`: data.credentials[] of komando's own envelope, a row of
// name, kind, updated_at and used_by[]. Only those four stay readable there,
// whatever else a row held would still be hidden; a "credentials" key
// anywhere else (a database document, a deeper object) keeps its whole value
// hidden.
func ownCredentialRow(parents []string, arrays []bool, key string) bool {
	if len(parents) < 4 || parents[0] != "" || parents[1] != "data" || parents[2] != "credentials" || !arrays[2] || arrays[0] || arrays[1] {
		return false
	}
	switch len(parents) {
	case 4: // a row: {"name": ..., "kind": ..., "updated_at": ...}
		return !arrays[3] && (key == "name" || key == "kind" || key == "updated_at")
	case 5: // its used_by list of strings
		return parents[4] == "used_by" && arrays[4] && key == ""
	}
	return false
}

// kubeSecretValue: a value under data/stringData that looks like a Secret's
// (base64, at least 8 characters), not a ConfigMap's plain text.
func kubeSecretValue(s string) bool {
	if len(s) < 8 || len(s)%4 != 0 {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	// a Secret holds text (passwords, tokens) or keys and certificates;
	// a word that merely parses as base64 decodes to bytes that are neither
	return err == nil && (utf8.Valid(b) || len(b) >= 32)
}

// isValueOf: the string just reached is a member value (after "key":), not
// an array element.
func isValueOf(w *bytes.Buffer) bool {
	o := w.Bytes()
	for k := len(o) - 1; k >= 0; k-- {
		switch o[k] {
		case ' ', '\t', '\n', '\r':
			continue
		case ':':
			return true
		default:
			return false
		}
	}
	return false
}

// stringEnd returns the index just past the JSON string starting at b[i].
func stringEnd(b []byte, i int) int {
	for k := i + 1; k < len(b); k++ {
		switch b[k] {
		case '\\':
			k++
		case '"':
			return k + 1
		}
	}
	return len(b)
}

// MaskWords masks each word of an argument vector, before komando quotes
// the words into a line for a person to read (the menu's line, the
// protected question, a pod's command in the review, the dry run and the
// audit line). Within one word the end of a value is known: an option's
// value (--password=a b) runs to the end of the word, a value in quotes to
// its quote, and a NAME=value setting ends at a blank, as the shell reads
// it. No value crosses ; & | < > a backquote, $( or a line break, so a
// command a word holds (sh -c 'PGPASSWORD=x; rm -rf /data') stays visible.
// Masking the line after quoting cannot know where a word ends.
func MaskWords(words []string) []string {
	masked := make([]string, len(words))
	for i, w := range words {
		masked[i] = MaskSecrets(maskWordValues(w))
		if i > 0 && secretOption(words[i-1]) && w != "" && !strings.HasPrefix(w, "-") {
			masked[i] = Hidden // --password VALUE: the next word is the value
		}
	}
	return masked
}

// secretOption says whether w is an option whose name is a secret's and
// that takes its value as the next word (--password, --token), not a
// reference to one (--token-file).
func secretOption(w string) bool {
	name, ok := strings.CutPrefix(w, "-")
	name = strings.TrimPrefix(name, "-")
	return ok && name != "" && !strings.Contains(name, "=") && secretKey.MatchString(name) && !notSecretKey.MatchString(name)
}

// maskWordValues hides the NAME=value and option values of one word to
// where MaskWords says they end.
func maskWordValues(w string) string {
	var b strings.Builder
	last := 0
	for _, m := range assign.FindAllStringSubmatchIndex(w, -1) {
		if m[2] < last {
			continue // inside a value hidden already
		}
		name, sep, v := w[m[2]:m[3]], w[m[4]:m[5]], w[m[6]:m[7]]
		if credentialRef(name, sep, v) || keepValue(name, v) || prose(w, m) || sqlHiddenNext(w, m[7]) {
			continue
		}
		end := m[7]
		switch {
		case strings.HasSuffix(sep, "'") || strings.HasSuffix(sep, `"`):
			if k := strings.IndexByte(w[m[6]:], sep[len(sep)-1]); k >= 0 {
				end = m[6] + k
			}
		case strings.HasPrefix(name, "-"):
			end = len(w)
		}
		if k := commandStart(w[m[6]:end]); k >= 0 {
			end = m[6] + k
		}
		if end <= m[6] {
			continue
		}
		b.WriteString(w[last:m[6]])
		b.WriteString(Hidden)
		last = end
	}
	b.WriteString(w[last:])
	return b.String()
}

// commandStart is where s holds a shell operator, a command substitution or
// a line break (; & | < > ` $( and newline), or -1.
func commandStart(s string) int {
	k := strings.IndexAny(s, ";&|<>`\n")
	if d := strings.Index(s, "$("); d >= 0 && (k < 0 || d < k) {
		k = d
	}
	return k
}

// ShownText is s as a person reads it before a run (the protected
// question, the menu's line and review, a form's "$ komando" line): every
// pattern of MaskSecrets and MaskWords runs, then seeFirst gives back
// what a hidden value would take with it. Showing part of a password to
// the person who typed it is the price of never hiding what runs.
func ShownText(s string) string {
	return seeFirst(s, MaskSecrets(maskWordValues(s)))
}

// ShownWords is ShownText for each word of an argument vector, before the
// words are quoted into a line. A word after --password is not hidden
// here: komando cannot know that the option takes a value.
func ShownWords(words []string) []string {
	shown := make([]string, len(words))
	for i, w := range words {
		shown[i] = ShownText(w)
	}
	return shown
}

// seeChars are the characters a value hidden on a line a person approves
// never takes with it: a blank, a line break, a quote and the shell's
// operators.
const seeChars = " \t\r\n;&|<>(){}`$'\""

// seeOperators are the seeChars after which a word is a command's word or
// an expansion, never a value.
const seeOperators = ";&|<>(){}`$\n"

// afterOperator says whether raw[i] is in the word that follows an
// operator or a line break (only blanks between), and not in the value of
// a NAME=value there: that word is a command's or an expansion.
func afterOperator(raw string, i int) bool {
	w := i
	for w > 0 && strings.IndexByte(seeChars, raw[w-1]) < 0 {
		w--
	}
	if strings.Contains(raw[w:i], "=") {
		return false
	}
	p := w - 1
	for p >= 0 && (raw[p] == ' ' || raw[p] == '\t') {
		p--
	}
	return p >= 0 && strings.IndexByte(seeOperators, raw[p]) >= 0
}

// markerRe matches what komando writes in place of a hidden value.
var markerRe = regexp.MustCompile(`\[hidden(?:: [a-z ]+)?\]|\[credential:[A-Za-z0-9_.@/-]+\]|\[secret:[A-Za-z0-9_.@/-]+\]`)

// seeFirst is masked, a copy of raw in which some spans became markers,
// with each hidden span cut at its first seeChars character: the marker
// stands for the part before it, and the rest is shown. A span that
// starts with one, or right after an operator, is shown whole. When masked cannot be read back against
// raw, raw is shown.
func seeFirst(raw, masked string) string {
	if raw == masked {
		return raw
	}
	locs := markerRe.FindAllStringIndex(masked, -1)
	var b strings.Builder
	ri, mi := 0, 0
	for k := 0; k < len(locs); k++ {
		lit := masked[mi:locs[k][0]]
		if !strings.HasPrefix(raw[ri:], lit) {
			return raw
		}
		b.WriteString(lit)
		ri += len(lit)
		marker := masked[locs[k][0]:locs[k][1]]
		for k+1 < len(locs) && locs[k+1][0] == locs[k][1] { // markers side by side hide one span
			k++
		}
		mi = locs[k][1]
		next, end := masked[mi:], len(raw)
		if k+1 < len(locs) {
			next = masked[mi:locs[k+1][0]]
		}
		if next != "" {
			j := strings.Index(raw[ri:], next)
			if j < 0 {
				return raw
			}
			end = ri + j
		} else if k+1 < len(locs) {
			return raw
		}
		span := raw[ri:end]
		switch cut := strings.IndexAny(span, seeChars); {
		case span == markerRe.FindString(span) && span != "":
			b.WriteString(span) // a marker the text held already
		case cut == 0, afterOperator(raw, ri):
			// a span right after an operator is a command's word or an
			// expansion ($IFS): shown whole
			b.WriteString(span)
		case cut > 0:
			b.WriteString(marker + span[cut:])
		case span != "":
			b.WriteString(marker)
		}
		ri = end
	}
	if raw[ri:] != masked[mi:] {
		return raw
	}
	b.WriteString(masked[mi:])
	return b.String()
}
