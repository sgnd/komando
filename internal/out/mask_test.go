package out

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMaskSecretsText(t *testing.T) {
	cases := []struct{ in, want string }{
		{"DB_PASSWORD=hunter2\nDB_HOST=db1", "DB_PASSWORD=[hidden]\nDB_HOST=db1"},
		{"export API_KEY='abc123def'", "export API_KEY='[hidden]'"},
		{"password: s3cret", "password: [hidden]"},
		{`{"client_secret": "xyz789"}`, `{"client_secret": "[hidden]"}`},
		{"postgres://app:pa55word@db:5432/shop", "postgres://app:[hidden]@db:5432/shop"},
		{"Authorization: Bearer abcdefghijklmnop", "Authorization: Bearer [hidden]"},
		{"token ghp_abcdefghijklmnopqrstuvwxyz0123456789", "token [hidden]"},
		{"key AKIAABCDEFGHIJKLMNOP here", "key [hidden] here"},
		{"root:$6$saltsalt$abcdefghijklmnop:19000:0", "root:[hidden]:19000:0"},
		{"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA\n-----END OPENSSH PRIVATE KEY-----\nnext", "[hidden: private key]\nnext"},
		// left alone: references, booleans, ordinary words
		{"password_ref: credential:db", "password_ref: credential:db"},
		{"secret=[credential:db]", "secret=[credential:db]"},
		// only a well-formed name after credential: is a reference
		{"password: credential:hunter2!#x", "password: [hidden]"},
		{"Credential:Hunt3r!#x", "Credential:[hidden]"},
		{"secret=[credential:a!b]", "secret=[hidden]"},
		{"PASSWORD=${DB_PASS}", "PASSWORD=${DB_PASS}"},
		{"require_password: true", "require_password: true"},
		{"host: web1 user: deploy", "host: web1 user: deploy"},
		{"DB_PASSWORD=[hidden]", "DB_PASSWORD=[hidden]"},
		// settings that only name a secret, and values that are structure
		{"max_tokens: 4096", "max_tokens: 4096"},
		{"password_min_length=12", "password_min_length=12"},
		{"token_endpoint: https://auth.example.com/oauth/token\nnext_line_here=1", "token_endpoint: https://auth.example.com/oauth/token\nnext_line_here=1"},
		{"valueFrom: {secretKeyRef: {name: db, key: password}}", "valueFrom: {secretKeyRef: {name: db, key: password}}"},
		{"api_key_file: /run/secrets/api", "api_key_file: /run/secrets/api"},
		{"DB_PASSWORD=12345678", "DB_PASSWORD=[hidden]"},
		// PostgreSQL's BYPASSRLS holds "pass" but is a role attribute, not a secret
		{"verify_reader has no BYPASSRLS: each one fails", "verify_reader has no BYPASSRLS: each one fails"},
		{"bypass_rls=each", "bypass_rls=each"},
		{"pg_bypass_rls: each", "pg_bypass_rls: each"},
		{"password: bypassed", "password: [hidden]"},
		{"DB_PASS=hunter2", "DB_PASS=[hidden]"},
		{"login ok token=abc123xyz", "login ok token=[hidden]"},
		// Redis config: a space between name and value
		{"port 6379\nrequirepass s3cretpw\nmasterauth s3cretpw\n", "port 6379\nrequirepass [hidden]\nmasterauth [hidden]\n"},
		{"  primaryauth \"two words\"", "  primaryauth \"[hidden]\""},
		{"tls-key-file-pass 'kp1'\nTLS-CLIENT-KEY-FILE-PASS kp2", "tls-key-file-pass '[hidden]'\nTLS-CLIENT-KEY-FILE-PASS [hidden]"},
		{"sentinel auth-pass mymaster s3cretpw\nsentinel sentinel-pass s3ntinel", "sentinel auth-pass mymaster [hidden]\nsentinel sentinel-pass [hidden]"},
		// grep -H, -n and -C output
		{"/etc/redis/redis.conf:12:requirepass s3cretpw\n/etc/redis/redis.conf-13-masterauth s3cretpw", "/etc/redis/redis.conf:12:requirepass [hidden]\n/etc/redis/redis.conf-13-masterauth [hidden]"},
		{"users.acl:user worker on >s3cretpw ~*", "users.acl:user worker on >[hidden] ~*"},
		{"my-requirepass s3cretpw", "my-requirepass s3cretpw"},
		// redis-cli CONFIG GET, numbered and raw
		{"1) \"requirepass\"\n2) \"s3cretpw\"\n", "1) \"requirepass\"\n2) \"[hidden]\"\n"},
		{"masterauth\ns3cretpw\nmaxmemory\n0\n", "masterauth\n[hidden]\nmaxmemory\n0\n"},
		{"1) \"requirepass\"\n2) \"\"\n", "1) \"requirepass\"\n2) \"\"\n"},
		// Redis ACL rules: plaintext passwords and hashes
		{"user worker on >s3cretpw <oldpw ~jobs:* +@list", "user worker on >[hidden] <[hidden] ~jobs:* +@list"},
		{"1) \"user alice on #0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef ~* &* +@all\"", "1) \"user alice on #[hidden] ~* &* +@all\""},
		{"user default on nopass ~* +@all", "user default on nopass ~* +@all"},
		// left alone: comments, references, names in prose
		{"# requirepass foobared", "# requirepass foobared"},
		{"requirepass {{credential:REDIS_PW}}", "requirepass {{credential:REDIS_PW}}"},
		{"requirepass [hidden]", "requirepass [hidden]"},
		{"set requirepass to protect the server", "set requirepass to protect the server"},
	}
	for _, c := range cases {
		if got := MaskSecrets(c.in); got != c.want {
			t.Errorf("MaskSecrets(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

// A word that holds pass, secret or token inside a longer word is matched
// as a name when ":" or "=" follows it. This records what is refused today
// (C574); it is not a wish list, and a change to it is a design decision.
func TestMaskSecretsWordsHoldingSecretWords(t *testing.T) {
	cases := []struct {
		in      string
		refused bool
	}{
		{"PASS: komando is known", true},
		{"Passed: all checks", true},
		{"compass: north", true},
		{"compass.heading=north", true},
		{"passive: mode", true},
		{"passive: yes", false},
		{"passthrough=enabled", true},
		{"passthrough=on", false},
		{"tokenizer: word", true},
		{"secretary: Jane", true},
		{"monkey=banana", false},
		{"turkey: roast", false},
		{"keyboard: us", false},
		{"my-keyboard: us", true},
		{"tokens_per_min: 100", false},
		{"PASS komando is known", false},
	}
	for _, c := range cases {
		if got := MaskSecrets(c.in) != c.in; got != c.refused {
			t.Errorf("MaskSecrets(%q) changed = %v, recorded %v", c.in, got, c.refused)
		}
	}
}

func TestMaskJSONStaysValid(t *testing.T) {
	in := `{"ok":true,"data":{"stdout":"DB_PASSWORD=hunter2\nX=1","rows":[{"user":"a","password":"h4sh","login_count":3}],` +
		`"secret":{"data":{"tls.key":"c2VjcmV0dmFsdWU=","note":"plain words"}},"password_ref":"credential:db","token_count":5}}`
	got := maskJSON([]byte(in), true)
	var v map[string]any
	if err := json.Unmarshal(got, &v); err != nil {
		t.Fatalf("masked JSON is invalid: %v\n%s", err, got)
	}
	s := string(got)
	for _, leak := range []string{"hunter2", "h4sh", "c2VjcmV0dmFsdWU="} {
		if strings.Contains(s, leak) {
			t.Errorf("%q leaked: %s", leak, s)
		}
	}
	for _, keep := range []string{`"login_count":3`, `"credential:db"`, `"token_count":5`, `"plain words"`, `X=1`} {
		if !strings.Contains(s, keep) {
			t.Errorf("%q should stay: %s", keep, s)
		}
	}
}

func TestPrinterMaskOnlyWhenAsked(t *testing.T) {
	p := &Printer{}
	if p.Redact("PASSWORD=abc123") != "PASSWORD=abc123" {
		t.Error("people and scripts see what the server sent")
	}
	p.Mask = true
	if p.Redact("PASSWORD=abc123") != "PASSWORD=[hidden]" {
		t.Error("agents see [hidden]")
	}
}

func TestVaultValueEncodings(t *testing.T) {
	p := &Printer{Secrets: func() map[string]string { return map[string]string{"db": "pa ss/word"} }}
	if got := p.Redact("cGEgc3Mvd29yZA== and pa+ss%2Fword"); got != "[credential:db] and [credential:db]" {
		t.Errorf("got %q", got)
	}
}

func TestHasHidden(t *testing.T) {
	// [secret:db] is the label komando v0.17 printed: text an agent read
	// then still holds it, and writing it back would destroy the value
	for s, want := range map[string]bool{"A=[hidden]": true, "A=[credential:db]": true, "A=[secret:db]": true, "[hidden: private key]": true, "A=1": false, "[secret]": false} {
		if HasHidden(s) != want {
			t.Errorf("HasHidden(%q) = %v", s, !want)
		}
	}
}

func TestSafeText(t *testing.T) {
	for in, want := range map[string]string{
		"plain\ttext\n":            "plain\ttext\n",
		"\x1b[31mred\x1b[0m":       "\x1b[31mred\x1b[0m",
		"x\x1b]52;c;ZXZpbA==\x07y": `x\e]52;c;ZXZpbA==\x07y`,
		"a\x1b[2Jb":                `a\e[2Jb`,
		"bell\x07 nul\x00 del\x7f": `bell\x07 nul\x00 del\x7f`,
		"ünï 日本":                   "ünï 日本",
	} {
		if got := SafeText(in); got != want {
			t.Errorf("SafeText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMaskKeepsPublicKeysAndEnvelope(t *testing.T) {
	in := `{"ok":true,"data":{"name":"deploy","public_key":"ssh-ed25519 AAAAC3Nz komando-deploy","fingerprint":"SHA256:abc","format":"markdown","ordering_key":"customer-42"}}`
	if got := string(maskJSON([]byte(in), true)); got != in {
		t.Errorf("changed:\n%s", got)
	}
	secret := `{"data":{"object":{"kind":"Secret","data":{"password":"aHVudGVyMg==","note":"bWFya2Rvd24="}}}}`
	if got := string(maskJSON([]byte(secret), true)); strings.Contains(got, "aHVudGVyMg==") || strings.Contains(got, "bWFya2Rvd24=") {
		t.Errorf("Kubernetes Secret values leaked: %s", got)
	}
}

// komando's own sentences are not secrets: masking them garbled messages
// for agents ("3 secrets: [hidden] vault's key").
func TestMaskSecretsLeavesKomandoSentences(t *testing.T) {
	for _, s := range []string{
		"Would re-encrypt 3 secrets: the vault's key changes",
		"the vault cannot rename the VPN's secrets: open store.db: permission denied",
		"KOMANDO_KEYCHAIN=off: komando keeps the vault key in store.key",
		"set KOMANDO_KEYCHAIN=off.",
	} {
		if got := MaskSecrets(s); got != s {
			t.Errorf("MaskSecrets(%q) = %q, want it unchanged", s, got)
		}
	}
	// the same shapes with a real value stay hidden
	for in, want := range map[string]string{
		"secrets: hunter2 rest":        "secrets: [hidden] rest",
		"secrets: hunter\n":            "secrets: [hidden]\n",
		"secrets: Hunter2pw more":      "secrets: [hidden] more",
		"secret: hunter more":          "secret: [hidden] more",
		"passwords:hunter more":        "passwords:[hidden] more",
		"API_KEY=offline: x":           "API_KEY=[hidden] x",
		"MY_SECRET=s3cret: and more":   "MY_SECRET=[hidden] and more",
		"KOMANDO_KEYCHAIN=s3cretvalue": "KOMANDO_KEYCHAIN=[hidden]",
	} {
		if got := MaskSecrets(in); got != want {
			t.Errorf("MaskSecrets(%q) = %q, want %q", in, got, want)
		}
	}
}

// Everything under a key that names stored credentials is hidden, whatever
// its shape: MongoDB keeps each user's SCRAM verifiers (salt, storedKey,
// serverKey) in an object under "credentials", and a list under a
// secret-named key ("apiKeys": [...]) holds secrets too.
func TestNestedCredentialsAreHidden(t *testing.T) {
	in := `{"ok":true,"data":{"documents":[{"user":"app","db":"admin","credentials":{"SCRAM-SHA-1":{"iterationCount":10000,"salt":"c2FsdHNhbHRzYWx0","storedKey":"U3RvcmVkS2V5U3RvcmVkS2V5","serverKey":"U2VydmVyS2V5U2VydmVyS2V5"},` +
		`"SCRAM-SHA-256":{"salt":"c2FsdDI1NnNhbHQyNTY=","storedKey":"U3RvcmVkMjU2","serverKey":"U2VydmVyMjU2"}},"roles":[{"role":"readWrite","db":"shop"}],"apiKeys":["ak_live_1234567890abcdef","ak_live_fedcba0987654321"],` +
		`"scramKeys":{"storedKey":"TG9vc2VTdG9yZWRLZXk="}}]}}`
	got := string(maskJSON([]byte(in), true))
	if !json.Valid([]byte(got)) {
		t.Fatalf("not JSON: %s", got)
	}
	for _, leak := range []string{"c2FsdHNhbHRzYWx0", "U3RvcmVkS2V5U3RvcmVkS2V5", "U2VydmVyS2V5U2VydmVyS2V5", "c2FsdDI1NnNhbHQyNTY=", "U3RvcmVkMjU2", "U2VydmVyMjU2", "ak_live_1234567890abcdef", "ak_live_fedcba0987654321", "TG9vc2VTdG9yZWRLZXk="} {
		if strings.Contains(got, leak) {
			t.Errorf("%q leaked: %s", leak, got)
		}
	}
	for _, keep := range []string{`"user":"app"`, `"role":"readWrite"`, `"db":"shop"`, `"iterationCount":10000`} {
		if !strings.Contains(got, keep) {
			t.Errorf("%q should stay: %s", keep, got)
		}
	}
	// the same in text (-o text prints indented JSON through Redact)
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, []byte(in), "", "  ")
	text := (&Printer{Mask: true}).Redact(pretty.String())
	for _, leak := range []string{"U3RvcmVkS2V5U3RvcmVkS2V5", "U2VydmVyS2V5U2VydmVyS2V5", "TG9vc2VTdG9yZWRLZXk="} {
		if strings.Contains(text, leak) {
			t.Errorf("text: %q leaked: %s", leak, text)
		}
	}
	// komando's own lists of names under such a key stay readable
	own := `{"ok":true,"data":{"secrets":[{"name":"db-pass"}],"would_set":["web1-pass"],"password_ref":"credential:db","credentials":{"note":"credential:db"}}}`
	if got := string(maskJSON([]byte(own), true)); got != own {
		t.Errorf("komando's own output changed: %s", got)
	}
}

// komando's own lists of names, and lists of public things, stay readable
// for an AI agent; credentials are hidden under the keys that hold them.
func TestOwnListsStayReadable(t *testing.T) {
	own := `{"ok":true,"data":{"secrets_unused":["db-pass"],"host_keys_kept":["node2"],"authorized_keys":["ssh-ed25519 AAAA bob"],"imagePullSecrets":["regcred"],"primary_keys":["id"],` +
		`"password":{"min_length":"12","policy":"strong"},"scramble":{"x":"hello"},"credentials":{"type":"basic","helper_name":"osxkeychain"}}}`
	if got := string(maskJSON([]byte(own), true)); got != own {
		t.Errorf("changed:\n got %s\nwant %s", got, own)
	}
	// names of 12 characters and more too
	longer := `{"ok":true,"data":{"secrets_unused":["shop-db-password"],"secrets_needed":["shop-db-password"],"host_keys_kept":["node2.example.com"]}}`
	if got := string(maskJSON([]byte(longer), true)); got != longer {
		t.Errorf("komando's own lists: %s", got)
	}
}

// `credential list` prints data.credentials[]: its rows hold name, kind,
// updated_at and used_by and no value, and those stay readable for an AI
// agent. Only that path is open: a "credentials" key anywhere else keeps its
// whole value hidden, and a field that is not one of the four is hidden even
// inside the rows.
func TestCredentialListRowsStayReadable(t *testing.T) {
	rows := `{"ok":true,"command":"credential list","data":{"count":2,"credentials":[` +
		`{"name":"db-pass","kind":"password","updated_at":"2026-11-29T10:00:00Z","used_by":["conn reg","host web"]},` +
		`{"name":"ci-token","kind":"token","updated_at":"2026-11-29T10:00:00Z","used_by":[]}]}}`
	if got := string(maskJSON([]byte(rows), true)); got != rows {
		t.Errorf("credential list rows changed:\n got %s\nwant %s", got, rows)
	}
	// the paired case: the same masking still hides what it must
	for name, in := range map[string]string{
		"a value field in a row":      `{"ok":true,"data":{"credentials":[{"name":"db-pass","kind":"password","value":"hunter2hunter2","note":"abcdef123456"}]}}`,
		"a deeper credentials array":  `{"ok":true,"data":{"rows":[{"credentials":["ak_live_1234567890abcdef"]}]}}`,
		"a credentials list of items": `{"ok":true,"data":{"result":{"credentials":[{"name":"x","updated_at":"abcdef123456"}]}}}`,
		"a credentials object":        `{"ok":true,"data":{"credentials":{"updated_at":"abcdef123456"}}}`,
		"an extra field in used_by":   `{"ok":true,"data":{"credentials":[{"name":"a","used_by":[["ak_live_1234567890abcdef"]]}]}}`,
	} {
		got := string(maskJSON([]byte(in), true))
		for _, leak := range []string{"hunter2hunter2", "abcdef123456", "ak_live_1234567890abcdef"} {
			if strings.Contains(in, leak) && strings.Contains(got, leak) {
				t.Errorf("%s: %q leaked: %s", name, leak, got)
			}
		}
		if !strings.Contains(got, Hidden) {
			t.Errorf("%s: nothing hidden: %s", name, got)
		}
	}
}

// The rows of `credential list` stay readable only in komando's own envelope.
// A document from outside (a MongoDB document or reply, shown through
// Printer.RedactJSON) is its own root: the same bytes stay hidden there.
func TestCredentialListRowsOnlyInTheEnvelope(t *testing.T) {
	doc := `{"data":{"credentials":[{"name":"db-pass","kind":"password","updated_at":"Xk9pq2LmvRzz","used_by":["Yw8rt5NbQpAA"]}]}}`
	leaks := []string{"Xk9pq2LmvRzz", "Yw8rt5NbQpAA"}
	if got := string(maskJSON([]byte(doc), true)); got != doc {
		t.Errorf("the envelope: rows should stay readable:\n got %s", got)
	}
	for who, got := range map[string]string{
		"maskJSON, not the envelope": string(maskJSON([]byte(doc), false)),
		"RedactJSON":                 string((&Printer{Mask: true}).RedactJSON([]byte(doc))),
	} {
		for _, leak := range leaks {
			if strings.Contains(got, leak) {
				t.Errorf("%s: %q leaked: %s", who, leak, got)
			}
		}
		if !strings.Contains(got, Hidden) {
			t.Errorf("%s: nothing hidden: %s", who, got)
		}
	}
	// the printer's own JSON output is the envelope
	var buf bytes.Buffer
	(&Printer{Mask: true, Format: "json", W: &buf}).writeJSON(map[string]any{"ok": true, "data": map[string]any{"credentials": []any{
		map[string]any{"name": "db-pass", "kind": "password", "updated_at": "Xk9pq2LmvRzz", "used_by": []any{"Yw8rt5NbQpAA"}}}}})
	for _, want := range leaks {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("printer envelope: %q should stay readable: %s", want, buf.String())
		}
	}
}

// Masking text komando did not quote itself hides a value only up to a
// blank or a quote: it never hides a command that runs after it.
func TestMaskSecretsKeepsTheCommandVisible(t *testing.T) {
	for _, in := range []string{
		"komando host ssh exec web1 -- 'PGPASSWORD=x; rm -rf /data'",
		`echo "x'--password=a" ; rm -rf /data ; echo "'"`,
		"sh -c 'PGPASSWORD=x; rm -rf /data'",
	} {
		if got := MaskSecrets(in); !strings.Contains(got, "rm -rf /data") {
			t.Errorf("MaskSecrets(%q) = %q hides the command that runs", in, got)
		}
	}
}

// MaskWords masks each word of an argument vector before komando quotes
// it into a stored or sent line: a word is one argument, so a secret's
// value is hidden to the end of its word, with no stop at a blank, a
// quote, ; & | < >, a backquote, $( or a line break (a password may hold
// any of them). A reference to a secret stays as written.
func TestMaskWords(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"--password=pa ss", "--password=[hidden]"},
		{"PGPASSWORD=x; rm -rf /data", "PGPASSWORD=[hidden]"},
		{"PGPASSWORD=x psql -c 'select 1'", "PGPASSWORD=[hidden]"},
		{"PGPASSWORD='s3cret' psql", "PGPASSWORD=[hidden]"},
		{`PGPASSWORD="a b" psql`, "PGPASSWORD=[hidden]"},
		{"--password=a$(id) x", "--password=[hidden]"},
		{"--password=a`id` x", "--password=[hidden]"},
		{"--password=a|tee x", "--password=[hidden]"},
		{"--password=a\nreboot", "--password=[hidden]"},
		{"--password=a;b", "--password=[hidden]"},
		{"--password=a&b", "--password=[hidden]"},
		{"--password=a<b", "--password=[hidden]"},
		{"--password=a>b", "--password=[hidden]"},
		{"--password=&ab", "--password=[hidden]"},
		{"--password=/ab", "--password=[hidden]"},
		{"--password={ab}", "--password=[hidden]"},
		{"TOKEN=ab|cd", "TOKEN=[hidden]"},
		{"--password=credential:db", "--password=credential:db"},
		{"--password=", "--password="},
		{"--password-file=/etc/pw", "--password-file=/etc/pw"},
		{"--host-key-policy=accept-new", "--host-key-policy=accept-new"},
		// a setting inside a longer word: from its value to the word's end
		{"mysql --password=x; rm -rf /data", "mysql --password=[hidden]"},
		// a URL's password to its @
		{"postgres://app:Xy7&Qw9@db/app", "postgres://app:[hidden]@db/app"},
		{`postgres://app:Xy"7'Qw9@db/app`, "postgres://app:[hidden]@db/app"},
		{"postgres://app:Xy7@Qw9@db/app", "postgres://app:[hidden]@db/app"},
		{"API_TOKEN=env:X;PGPASSWORD=Xy7", "API_TOKEN=[hidden]"},
		{"--opt={\"password\":\"/Xy7Qw9\"}", "--opt={\"password\":\"[hidden]"},
		{"--url=https://u:p%40s:s@h/x?a=b", "--url=https://u:[hidden]@h/x?a=b"},
		{"https://example.com/a@b", "https://example.com/a@b"},
		{"--password=a token=b c", "--password=[hidden]"},
		{"plain words", "plain words"},
		{"", ""},
	} {
		if got := MaskWords([]string{"cmd", c.in}); len(got) != 2 || got[0] != "cmd" || got[1] != c.want {
			t.Errorf("MaskWords(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// In an argument vector the word after a secret option given without =
// (--password VALUE) is its value: it is hidden whole, also when it starts
// with a dash, as a parser takes it (read 9). The cost: after an option
// that takes no value, the next option's name is hidden in the stored
// copy. Only -- itself is kept, so where the command's words start stays
// readable.
func TestMaskWordsHidesTheValueWordOfASecretOption(t *testing.T) {
	for _, c := range []struct{ in, want []string }{
		{[]string{"mysql", "--password", "a b", "app"}, []string{"mysql", "--password", "[hidden]", "app"}},
		{[]string{"kubectl", "--token", "abc123"}, []string{"kubectl", "--token", "[hidden]"}},
		{[]string{"curl", "--token-file", "/run/t"}, []string{"curl", "--token-file", "/run/t"}},
		{[]string{"kubelogin", "--oidc-client-secret", "-Xy9Secret_b64"}, []string{"kubelogin", "--oidc-client-secret", "[hidden]"}},
		{[]string{"tool", "--password", "--verbose"}, []string{"tool", "--password", "[hidden]"}},
		{[]string{"tool", "--password", "--", "x"}, []string{"tool", "--password", "--", "x"}},
		{[]string{"echo", "password", "x"}, []string{"echo", "password", "x"}},
	} {
		if got := MaskWords(c.in); strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("MaskWords(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// A private key split into words by the shell is hidden whole: every word
// it spans, from its BEGIN line to its END line.
func TestMaskWordsHidesASplitKey(t *testing.T) {
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5v\nc2gtZWQyNTUxOQAAACD23QtZ/deBP\n-----END OPENSSH PRIVATE KEY-----"
	words := append([]string{"echo", "before"}, strings.Fields(key)...)
	words = append(words, "after")
	got := MaskWords(words)
	if len(got) != len(words) || got[0] != "echo" || got[1] != "before" || got[len(got)-1] != "after" {
		t.Fatalf("got %q", got)
	}
	for _, w := range got[2 : len(got)-1] {
		if w != Hidden {
			t.Errorf("a word of the key stays: %q", got)
			break
		}
	}
	if line := strings.Join(MaskWords(strings.Fields("-----BEGIN RSA PRIVATE KEY----- MIIEow")), " "); strings.Contains(line, "MIIEow") {
		t.Errorf("a key cut off before its END: %q", line)
	}
}
