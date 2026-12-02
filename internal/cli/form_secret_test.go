package cli

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/interactive"
)

// secretCases are the values the decision is pinned on: main's own test
// values, the shapes of the independent reads (a password with / ? # @ and
// spaces, a domain user, digits then / ? #, a URL with a port and an @ in its
// path), and what is not a login. want is whether pastedSecret takes it.
var secretCases = map[string]bool{
	// main's own (TestPastedSecret)
	"root:hunter2@203.0.113.20": true, "root:p@ssw0rd@203.0.113.20": true, "postgres://app:s3cret@10.0.0.5/app": true,
	"root@203.0.113.20": false, "10.0.0.5:2222": false, "https://minio.internal:9000": false, "deploy@[2001:db8::1]": false,
	// the first read
	"root:hunter2@10.0.0.7": true, "postgres://app:pw@db:5432/shop": true, "ssh://u:p@h": true,
	"Owner: alice@corp.com": false, "select a::text, 'b@c'": false, "myorg/api:1.4@sha256:01": false,
	"postgres://app@db:5432/shop": false, "git@github.com:org/repo.git": false, "user:@host": false, "user:pw@": false,
	"https://example.com/a@b:c": false, "https://[::1]:8080/a@b": false, "": false, "db.example.com:5432": false,
	"user:/pw@host": true, "user:pa ss@host": true, "user:p@ss@host": true, "user:12345@host": true,
	"https://user:/pw@host/path": true, "ftp://u:a b c@files.example.com:21/pub": true,
	// the delta reads
	"app:pa/ss@db.example.com": true, "app:pa?ss@db.example.com": true, "deploy:pa#ss@db.example.com": true,
	"ssh://u:p/w@h:22": true, "https://u:pa/ss@example.com": true, "alice@corp.example.com:pw@host": true,
	"app:pa/ss/more?x=1#y@db.example.com:5432": true, "postgres://app:pa/ss@db:5432/shop": true,
	"app:1234/ab@db.example.com": true, "app:2024?x@db.example.com": true, "app:99#x@db.example.com": true,
	"deploy:1234/ab@10.0.0.7": true, "deploy:2024?x@10.0.0.7": true,
	// a secret never starts with a space (a sentence); a URL with a scheme keeps its port
	"user: pw@host:22": false, "deploy: pw@10.0.0.7": false,
	"https://registry.example.com:5000/org/app@sha256:abc": false, "https://example.com:8443/a@b": false,
	"https://app:1234/ab@db.example.com": false, "http://app:2024?x@db.example.com": false,
	// no scheme: HOST:PORT/PATH@x reads as a login and is refused (a retype, never a leak)
	"host.example.com:8080/path@v1": true, "localhost:5432/db?user=a@b": true,
}

// secretMixes are the generated values: every one has a secret (zQ9 inside),
// built from a scheme, a user, a start and an end of digits, / ? # @ : [ ] and
// spaces, and a host. The two documented exceptions are marked by want.
func secretMixes() map[string]bool {
	out := map[string]bool{}
	pre := []string{"", "1234/", "2024?", "99#", "/", "?", "#", "@", ":", "[", "]", "x y", "12", " "}
	post := []string{"", "/", "?", "#", "@", ":", " x", "]"}
	for _, scheme := range []string{"", "ssh://", "https://"} {
		for _, user := range []string{"app", "alice@corp.example.com"} {
			for _, host := range []string{"h", "db.example.com:5432", "10.0.0.7/path"} {
				for _, a := range pre {
					for _, b := range post {
						v := scheme + user + ":" + a + "zQ9" + b + "@" + host
						want := !strings.HasPrefix(a, " ")
						if scheme != "" && (a == "1234/" || a == "2024?" || a == "99#") {
							want = false // a URL's port and path
						}
						out[v] = want
					}
				}
			}
		}
	}
	return out
}

// E1 of the second delta read, and the rule of the one function: the form of
// the screen and the line questions decide "this holds a password, and here is
// the value without it" with one function, pastedSecret. For every value of
// the table: the form's clean-up, its check and credentialShaped give what
// pastedSecret gives; a value it takes is refused raw and never reaches the
// review or the words that run, cleaned or not; and the line questions'
// address question (prompter_add.go) draws and keeps pastedSecret's clean
// value. The table is secretCases and the generated mixes.
func TestSecretDecisionIsOne(t *testing.T) {
	fillTest(t)
	cases := map[string]bool{}
	for v, want := range secretCases {
		cases[v] = want
	}
	for v, want := range secretMixes() {
		cases[v] = want
	}
	if len(cases) < 200 {
		t.Fatalf("the table has %d values, want at least 200", len(cases))
	}
	spec, _ := screenFormOf(t, "host", "ssh", "add")
	f := fieldOf(t, spec, "address")
	base := interactive.Answers{"name": "new1", "address": "10.0.0.7", "user": "deploy"}
	for v, want := range cases {
		clean, found := pastedSecret(v)
		if found != want {
			t.Errorf("pastedSecret(%q) found = %v, want %v", v, found, want)
		}
		fclean, ffound := f.Clean(v) // the form's clean-up when the field is left
		if fclean != clean || ffound != found {
			t.Errorf("%q: the form cleans to %q %v, the one function to %q %v", v, fclean, ffound, clean, found)
		}
		if credentialShaped(v) != found {
			t.Errorf("%q: credentialShaped %v, pastedSecret %v", v, credentialShaped(v), found)
		}
		if refused := strings.Contains(f.Check(base, v), "password"); refused != found {
			t.Errorf("%q: the form's check refuses = %v, pastedSecret found = %v", v, refused, found)
		}
		if !found {
			continue
		}
		if strings.Contains(clean, "zQ9") {
			t.Errorf("%q: the clean value %q still holds the secret", v, clean)
		}
		// raw: the line is refused; cleaned: whatever it is, no secret in it
		a := interactive.Answers{"name": "new1", "address": v, "user": "deploy"}
		if line := spec.Line(a); line.Problem == "" {
			t.Errorf("%q: raw, it built a line %q", v, line.Shown)
		}
		a["address"] = clean
		line := spec.Line(a)
		if text := strings.Join(line.Shown, "\n") + "\n" + strings.Join(line.Words, "\x00"); strings.Contains(text, "zQ9") {
			t.Errorf("%q: cleaned to %q, the line still holds the secret: %q", v, clean, line.Shown)
		}
	}
}
