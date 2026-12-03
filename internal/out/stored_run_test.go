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
