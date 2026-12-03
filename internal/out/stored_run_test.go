package out

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
)

func TestPSQ(t *testing.T) {
	cases := map[string]string{
		``:                  `''`,
		`plain`:             `'plain'`,
		`it's`:              `'it''s'`,
		`$(Remove-Item C:)`: `'$(Remove-Item C:)'`,
		"a’b":               "'a’’b'",
		"`n$env:X":          "'`n$env:X'",
	}
	for in, want := range cases {
		if got := PSQ(in); got != want {
			t.Errorf("PSQ(%q) = %q, want %q", in, got, want)
		}
	}
}

// The three fields of a record: the text keeps no secret, the names say
// what ran, the hash is there only when the text hid nothing.
func TestStoreRunFields(t *testing.T) {
	for _, c := range []struct {
		words []string
		kind  RunKind
		text  string
		names []string
		hash  bool
	}{
		{[]string{"df -h / | tail -1"}, RunSh, "df -h / | tail -1", []string{"df", "tail"}, true},
		{[]string{"PGPASSWORD='Xy7&Qw9' psql -c 'drop table t'; rm -rf /data"}, RunSh, "PGPASSWORD=[hidden] psql -c 'drop table t'; rm -rf /data", []string{"psql", "rm"}, false},
		{[]string{"mysql", "--password=Xy7&Qw9", "-e", "select 1"}, RunSh, "mysql '--password=[hidden]' -e 'select 1'", []string{"mysql"}, false},
		{[]string{"Get-Service w3svc | Restart-Service"}, RunPowerShell, "Get-Service w3svc | Restart-Service", []string{"Get-Service", "Restart-Service"}, true},
		{[]string{"$env:PGPASSWORD='Xy7'; psql"}, RunPowerShell, ScriptHidden(27), []string{"psql"}, false},
		{[]string{"kubectl", "get", "pods"}, RunArgv, "kubectl get pods", []string{"kubectl"}, true},
		{[]string{"echo 'open"}, RunSh, "echo 'open", []string{"echo", "?"}, true},
		{[]string{"curl -H 'Authorization: Bearer abc1' https://x"}, RunSh, "curl -H 'Authorization: Bearer [hidden]' https://x", []string{"curl"}, false},
		{[]string{"mysql -h db -pXy7Qw9 app"}, RunSh, "mysql -h db '-p[hidden]' app", []string{"mysql"}, false},
		{[]string{"uptime # password=Xy7&Qw9"}, RunSh, "uptime # [hidden]", []string{"uptime"}, false},
		{[]string{"/opt/s3cr3t-tool PASSWORD=x"}, RunSh, "/opt/s3cr3t-tool PASSWORD=[hidden]", []string{"/opt/s3cr3t-tool"}, false},
		{[]string{"API_TOKEN=x" + strings.Repeat("y", 70) + " run"}, RunSh, "API_TOKEN=[hidden] run", []string{"run"}, false},
	} {
		r := StoreRun(c.words, c.kind)
		if r.Text() != c.text || !slices.Equal(r.Names(), c.names) || (r.SHA256() != "") != c.hash {
			t.Errorf("StoreRun(%q) = %q %q %q; want %q %q hash %v", c.words, r.Text(), r.Names(), r.SHA256(), c.text, c.names, c.hash)
		}
	}
}

// A name that looks secret, holds = or a control character, or is over
// 64 bytes is "?".
func TestStoreRunNameRules(t *testing.T) {
	for line, want := range map[string]string{
		"'--password=x' a":               "?",
		"'1a=b'":                         "?",
		"'a\x01b'":                       "?",
		strings.Repeat("a", 65):          "?",
		strings.Repeat("a", 64):          strings.Repeat("a", 64),
		"ghp_" + strings.Repeat("A", 36): "?",
	} {
		if got := StoreRun([]string{line}, RunSh).Names(); len(got) == 0 || got[0] != want {
			t.Errorf("%q: names %q, want %q first", line, got, want)
		}
	}
}

// Property: the hash is the same for the same bytes and differs for a
// one-byte change, for generated commands that hide nothing.
func TestStoreRunHashProperty(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789 -./|;"
	for n := 0; n < 2000; n++ {
		b := make([]byte, 4+r.Intn(40))
		for i := range b {
			b[i] = letters[r.Intn(len(letters))]
		}
		line := "x" + string(b)
		a, again := StoreRun([]string{line}, RunSh), StoreRun([]string{line}, RunSh)
		if a.SHA256() == "" {
			continue // the text hid something: no hash
		}
		if a.SHA256() != again.SHA256() || len(a.SHA256()) != 64 {
			t.Fatalf("%q: hash %q then %q", line, a.SHA256(), again.SHA256())
		}
		c := []byte(line)
		i := r.Intn(len(c))
		c[i] ^= 1 << r.Intn(7)
		if changed := StoreRun([]string{string(c)}, RunSh); changed.SHA256() != "" && changed.SHA256() == a.SHA256() {
			t.Fatalf("%q and %q: the same hash", line, c)
		}
	}
}

// Through: a name the printer changes is "?", and the hash goes when the
// printer hides more of the text.
func TestStoredRunThrough(t *testing.T) {
	r := StoreRun([]string{"deploy-tool --env prod"}, RunSh)
	if r.SHA256() == "" {
		t.Fatal("no hash for a line that hides nothing")
	}
	hide := func(s string) string { return strings.ReplaceAll(s, "prod", Hidden) }
	if got := r.Through(hide); got.SHA256() != "" || got.Text() != "deploy-tool --env [hidden]" || got.Names()[0] != "deploy-tool" {
		t.Errorf("Through: %q %q %q", got.Text(), got.Names(), got.SHA256())
	}
	if got := r.Through(func(s string) string { return strings.ReplaceAll(s, "deploy", "x") }); got.Names()[0] != "?" {
		t.Errorf("a changed name: %q", got.Names())
	}
	if got := r.Labelled("snippet x"); got.Text() != "snippet x" || got.SHA256() != "" || got.Names()[0] != "deploy-tool" {
		t.Errorf("Labelled: %q %q %q", got.Text(), got.Names(), got.SHA256())
	}
}

// Cases each pinned by one rule of the masker or the names.
func TestStoreRunPinnedRules(t *testing.T) {
	for _, c := range []struct {
		name  string
		words []string
		kind  RunKind
		holds []string // the text must hold each
		lacks []string // the text and the names must lack each
		names []string // the names must hold each
	}{
		{"names from a backquote in a hidden here-document", []string{"cat > /etc/a.env <<EOF\nDB_PASSWORD=x`Qw9zz`y\nEOF\nsystemctl restart a"}, RunSh, nil, []string{"Qw9zz"}, []string{"cat", "systemctl"}},
		{"PowerShell -EncodedCommand is always hidden", []string{"powershell", "-enc", "SQBuAHYAbwBrAGUA"}, RunPowerShell, []string{"[hidden: a script of 16 bytes]"}, []string{"SQBuAHYA"}, []string{"powershell"}},
		{"bash -lc after a lone CR is a script", []string{"bash", "-lc", "X_TOKEN=Qw9zzzz; rm -rf /d", "\r"}, RunSh, []string{"rm -rf /d"}, []string{"Qw9z"}, []string{"bash"}},
		{"--from-literal with a plain key", []string{"kubectl", "create", "secret", "generic", "s", "--from-literal=db=Qw9zzzz"}, RunArgv, []string{"--from-literal=db=[hidden]"}, []string{"Qw9z"}, []string{"kubectl"}},
		{"$env: as a word of sh", []string{"echo", "$env:API_TOKEN=Qw9zzzz"}, RunSh, nil, []string{"Qw9z"}, []string{"echo"}},
		{"one word with no shell is quoted as it ran", []string{"a b"}, RunArgv, []string{"'a b'"}, nil, nil},
		{"a word of sh text with an option and its value", []string{"echo", "x --password Qw9zzzz y"}, RunSh, nil, []string{"Qw9z"}, []string{"echo"}},
		{"names from a decoded $'...' in a hidden here-document", []string{"cat > /e <<EOF\nDB_PASSWORD=x`$'Qw9z\\x41bcd'`y\nEOF\nsystemctl restart a"}, RunSh, nil, []string{"Qw9z", "Abcd"}, []string{"cat", "systemctl"}},
		{"names from the hidden tail of a masked word", []string{"ssh", "web1", "curl", "-u", "admin:x;Qw9zcmd", "extra"}, RunSh, nil, []string{"Qw9z"}, []string{"ssh", "curl"}},
		{"a name beside a hidden value stays", []string{`curl -d "{\"password\":\"Qw9zzzz\",\"host\":\"$(hostname)\"}" https://x`}, RunSh, nil, []string{"Qw9z"}, []string{"curl", "hostname"}},
		{"a value text masking hides across a blank", []string{"echo", "token=", "Qw9zzzz"}, RunSh, []string{"echo token= [hidden]"}, []string{"Qw9z"}, []string{"echo"}},
		{"a value only the last check sees", []string{"echo", "token=", "&Qw9zzzz"}, RunSh, []string{"[hidden: a script of"}, []string{"Qw9z"}, []string{"echo"}},
		{"NAME =x read as sh", []string{"API_TOKEN ='&Qw9zzzz'; uptime"}, RunSh, []string{"uptime"}, []string{"Qw9z"}, []string{"uptime"}},
		{"a PowerShell credential object", []string{"New-Object System.Management.Automation.PSCredential('admin', $sec)"}, RunPowerShell, []string{"[hidden: a script of"}, nil, nil},
		{"a kept value ends where a value can", []string{"x", "password=none&Qw9zzzz"}, RunSh, nil, []string{"Qw9z"}, []string{"x"}},
		{"a kept value inside a longer word ends where a value can", []string{"curl", "-d", `{"password":"none&Qw9zzzz"}`}, RunSh, nil, []string{"Qw9z"}, []string{"curl"}},
		{"a name the reader splits out of a ${ } is part of a value", []string{"mysql -h db -p${PW:-Qw9z&zzzzz} app"}, RunSh, nil, []string{"Qw9z", "zzzzz"}, []string{"mysql"}},
		{"a comment with a value that starts with &", []string{"uptime # password=&Qw9zzzz"}, RunSh, []string{"uptime # [hidden]"}, []string{"Qw9z"}, []string{"uptime"}},
		{"cmd /c's text is not read as sh", []string{"cmd /c \"set PGPASSWORD=)Qw9zzzz&& psql\""}, RunSh, nil, []string{"Qw9z"}, []string{"cmd"}},
		{"API_TOKEN = 'x' read as sh", []string{"$env:API_TOKEN = '&Qw9zzzz'; Restart-Service w3svc"}, RunSh, nil, []string{"Qw9z"}, nil},
	} {
		r := StoreRun(c.words, c.kind)
		names := strings.Join(r.Names(), " ")
		for _, h := range c.holds {
			if !strings.Contains(r.Text(), h) {
				t.Errorf("%s: text %q lacks %q", c.name, r.Text(), h)
			}
		}
		for _, l := range c.lacks {
			if strings.Contains(r.Text(), l) || strings.Contains(names, l) {
				t.Errorf("%s: %q, names %q hold %q", c.name, r.Text(), names, l)
			}
		}
		for _, n := range c.names {
			if !slices.Contains(r.Names(), n) {
				t.Errorf("%s: names %q lack %q", c.name, names, n)
			}
		}
	}
}

// Scripts in scripts are read to depth 3: a fourth level is hidden whole
// when it looks secret.
func TestStoreRunScriptDepth(t *testing.T) {
	for depth, hidden := range map[int]bool{3: false, 4: true} {
		s := "X_TOKEN=1; rm y"
		for i := 0; i < depth; i++ {
			s = "sh -c " + ShellWord(s)
		}
		got := StoreRun([]string{s}, RunSh).Text()
		if strings.Contains(got, "a script of") != hidden || strings.Contains(got, "X_TOKEN=1") {
			t.Errorf("depth %d: %q", depth, got)
		}
	}
}

// A quoted program name is called with & in PowerShell's line.
func TestPSArgvLineCallsAQuotedProgram(t *testing.T) {
	if got := PSArgvLine([]string{`C:\my tools\x.exe`, "a"}); got != `& 'C:\my tools\x.exe' a` {
		t.Errorf("%q", got)
	}
	if got := PSArgvLine([]string{"Get-Item", "C:\\x"}); got != `Get-Item C:\x` {
		t.Errorf("%q", got)
	}
}

// Audit read 5: names inside a hidden value only by whole word (L1), the
// words of a record as hidden as its text (L2), htpasswd -n (L3), a search
// for a secret's name keeps the command (L4), and more programs' plain
// password words.
func TestStoreRunRead5(t *testing.T) {
	config := "cat > /etc/app/config.yml <<EOF\npassword: Xy7Qw9abc\nlog_format: json\nssl_certificate: /etc/ssl/app.pem\nEOF\nsystemctl restart app && rm -rf /var/cache/app"
	if got := StoreRun([]string{config}, RunSh).Names(); strings.Join(got, " ") != "cat systemctl rm" {
		t.Errorf("L1: names %q, want cat systemctl rm", got)
	}
	r := StoreRun([]string{"echo", "token=", "&Qw9zzzz"}, RunSh)
	if w := strings.Join(r.Words(), " "); strings.Contains(w, "Qw9z") || strings.Contains(r.Text(), "Qw9z") {
		t.Errorf("L2: text %q, words %q", r.Text(), w)
	}
	for _, c := range []struct {
		words []string
		whole bool   // stored as it ran, with the hash
		lacks string // else: the text and words lack it
	}{
		{[]string{"echo", "token=", "5-r@>B;e]\"lLT13[;q|"}, false, ";e]"},
		{[]string{"echo token= '5-r@>B;e]\"lLT13[;q|'"}, false, ";e]"},
		{[]string{"echo token= \\`eJSO2\\_2p\\-\\(iaJd; step_two"}, false, "eJSO"},
		{[]string{"htpasswd -nbB admin Qw9zzzz"}, false, "Qw9z"},
		{[]string{"htpasswd", "-nb", "admin", "Qw9zzzz"}, false, "Qw9z"},
		{[]string{"grep 'password:' /etc/app.yml"}, true, ""},
		{[]string{"grep", "password:", "/etc/app.yml"}, true, ""},
		{[]string{"grep 'DB_PASSWORD=' /srv/app/.env"}, true, ""},
		{[]string{"grep", "DB_PASSWORD=", "/srv/app/.env"}, true, ""},
		{[]string{"grep 'password: Qw9zzzz' /etc/app.yml"}, false, "Qw9z"},
		{[]string{"echo password: '&Qw9zzzz'"}, false, "Qw9z"},
		{[]string{"redis-cli -h db CONFIG SET requirepass Qw9zzzz"}, false, "Qw9z"},
		{[]string{"redis-cli", "config", "set", "masterauth", "Qw9zzzz"}, false, "Qw9z"},
		{[]string{"aws configure set aws_secret_access_key Qw9zzzz"}, false, "Qw9z"},
		{[]string{"docker login -u bot -p Qw9zzzz registry.example"}, false, "Qw9z"},
		{[]string{"docker run -p 8080:80 nginx"}, true, ""},
		{[]string{"echo Qw9zzzz | sudo -S systemctl restart app"}, false, "Qw9z"},
		{[]string{"printf '%s\\n' Qw9zzzz | sudo --stdin apt-get update"}, false, "Qw9z"},
		{[]string{"sudo -S id <<< Qw9zzzz"}, false, "Qw9z"},
		{[]string{"echo hello | sudo tee /tmp/x"}, true, ""},
		{[]string{"rabbitmqctl add_user bot Qw9zzzz"}, false, "Qw9z"},
		{[]string{"rabbitmqctl change_password bot Qw9zzzz"}, false, "Qw9z"},
		{[]string{"mysqladmin -u root password Qw9zzzz"}, false, "Qw9z"},
	} {
		r := StoreRun(c.words, RunSh)
		w := strings.Join(r.Words(), " ")
		if c.whole && (r.Text() != RanLine(c.words, RunSh) || r.SHA256() == "") {
			t.Errorf("%q: stored %q, hash %q, want it whole", c.words, r.Text(), r.SHA256())
		}
		if !c.whole && (strings.Contains(r.Text(), c.lacks) || strings.Contains(w, c.lacks) || strings.Contains(strings.Join(r.Names(), " "), c.lacks)) {
			t.Errorf("%q: text %q, words %q, names %q hold %q", c.words, r.Text(), w, r.Names(), c.lacks)
		}
	}
}
