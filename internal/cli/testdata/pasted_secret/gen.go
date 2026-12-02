// Generator of testdata/pasted_secret_golden.txt: the answers of main's
// pastedSecret for a table of values. It is not part of the build (testdata);
// run it from internal/cli with
//
//	go run ./testdata/pasted_secret > testdata/pasted_secret_golden.txt
//
// The function below is copied, byte for byte, from origin/main at v0.19.0
// (0d824f37), internal/cli/form.go. TestPastedSecretIsMains pins that the
// function of the program is this text, and TestPastedSecretGolden pins that
// it gives exactly what the golden holds. To make the golden from main itself:
// check out origin/main, copy this directory into internal/cli/testdata there,
// and replace the copy below by the function of that checkout; the output must
// not change.
package main

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
)

// pastedSecret takes the password out of user:password@host or
// scheme://user:password@host, as people paste them from a hosting email.
func pastedSecret(s string) (string, bool) {
	at := strings.LastIndex(s, "@")
	if at < 0 {
		return s, false
	}
	start := 0
	if i := strings.Index(s[:at], "://"); i >= 0 {
		start = i + 3
	}
	user := s[start:at]
	c := strings.Index(user, ":")
	if c < 0 {
		return s, false
	}
	return s[:start] + user[:c] + s[at:], true
}

func values() []string {
	set := map[string]bool{}
	add := func(v ...string) {
		for _, x := range v {
			set[x] = true
		}
	}
	// main's own test values and the shapes the independent reads named
	add("root:hunter2@203.0.113.20", "root:p@ssw0rd@203.0.113.20", "postgres://app:s3cret@10.0.0.5/app", "root@203.0.113.20",
		"10.0.0.5:2222", "https://minio.internal:9000", "deploy@[2001:db8::1]",
		"root:hunter2@10.0.0.7", "postgres://app:pw@db:5432/shop", "ssh://u:p@h", "Owner: alice@corp.com",
		"select a::text, 'b@c'", "myorg/api:1.4@sha256:01", "postgres://app@db:5432/shop", "git@github.com:org/repo.git",
		"user:@host", "user:pw@", "https://example.com/a@b:c", "https://[::1]:8080/a@b", "", "db.example.com:5432",
		"user:/pw@host", "user:pa ss@host", "user:p@ss@host", "user:12345@host", "https://user:/pw@host/path",
		"ftp://u:a b c@files.example.com:21/pub", "app:pa/ss@db.example.com", "app:pa?ss@db.example.com",
		"deploy:pa#ss@db.example.com", "ssh://u:p/w@h:22", "https://u:pa/ss@example.com", "alice@corp.example.com:pw@host",
		"app:pa/ss/more?x=1#y@db.example.com:5432", "postgres://app:pa/ss@db:5432/shop", "app:1234/ab@db.example.com",
		"app:2024?x@db.example.com", "app:99#x@db.example.com", "deploy:1234/ab@10.0.0.7", "deploy:2024?x@10.0.0.7",
		"user: pw@host:22", "deploy: pw@10.0.0.7", "https://registry.example.com:5000/org/app@sha256:abc",
		"https://example.com:8443/a@b", "https://app:1234/ab@db.example.com", "http://app:2024?x@db.example.com",
		"host.example.com:8080/path@v1", "localhost:5432/db?user=a@b", "registry.example.com:5000/a@sha256",
		// a password with no user, and the other shapes of the third read
		"redis://:s3cret@cache.example.com:6379", ":s3cret@cache.example.com", "app:s3cret@", "app:s3cret@host name",
		"rediss://:p%40ss@h:6380/1", "amqp://guest:guest@localhost:5672/", "mongodb://u:pw@h1,h2/db?replicaSet=r",
		"alice@example.com", "deploy@host:/srv/app", "CORP\\alice", "[2001:db8::1]:22", "deploy@[2001:db8::1]:22",
		"  app:pw@host  ", "app:pw@host\t", "\tapp:pw@host", "a:b@c@d", "@", ":@", "::@", "a:@b", "x@y:z", "\u00fcser:p\u00e4ss@h\u00f6st")
	// every scheme x user x start x end x host
	pre := []string{"", "1234/", "2024?", "99#", "/", "?", "#", "@", ":", "[", "]", "x y", "12", " "}
	post := []string{"", "/", "?", "#", "@", ":", " x", "]"}
	for _, scheme := range []string{"", "ssh://", "https://"} {
		for _, user := range []string{"app", "alice@corp.example.com"} {
			for _, host := range []string{"h", "db.example.com:5432", "10.0.0.7/path"} {
				for _, a := range pre {
					for _, b := range post {
						add(scheme + user + ":" + a + "zQ9" + b + "@" + host)
					}
				}
			}
		}
	}
	// a fixed-seed mix of the signs that matter
	r := rand.New(rand.NewSource(20261202))
	alpha := []string{"a", "b", "1", "2", "0", "/", "?", "#", "@", ":", " ", "[", "]", "://", ".", "-", "%", "=", "\t"}
	for range 1500 {
		var b strings.Builder
		for range 3 + r.Intn(10) {
			b.WriteString(alpha[r.Intn(len(alpha))])
		}
		add(b.String())
	}
	var out []string
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func main() {
	for _, v := range values() {
		clean, found := pastedSecret(v)
		fmt.Printf("%q\t%q\t%v\n", v, clean, found)
	}
}
