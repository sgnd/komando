package inventory

import (
	"strings"
	"testing"
)

// A login name that is user:password is refused without repeating it.
func TestValidUserDoesNotRepeatTheValue(t *testing.T) {
	for _, u := range []string{"deploy:s3cret", "deploy:s3cr et", "$(id)", "-x"} {
		err := ValidUser(u)
		if err == nil {
			t.Fatalf("%q: accepted", u)
		}
		if strings.Contains(err.Error(), u) {
			t.Errorf("%q: the error repeats it: %v", u, err)
		}
	}
}

// SafeAddress keeps the scheme and the hosts after the last @, up to a ? or #,
// and nothing that stands before the @. Text with no host to show comes back
// hidden, so a password typed without an @ is not repeated either.
func TestSafeAddress(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.5":                             "10.0.0.5",
		"10.0.0.5:22":                          "10.0.0.5:22",
		"[::1]:22":                             "[::1]:22",
		"deploy@10.0.0.5:22":                   "10.0.0.5:22",
		"deploy:PWTOK91@web1.example.com":      "web1.example.com",
		"u:12345/PWTOK91@api.example:6443":     "api.example:6443",
		"winrm://adm:PWTOK91@10.0.0.9?tls=off": "winrm://10.0.0.9",
		"postgres://app:p@ss@db.internal/x":    "postgres://db.internal/x",
		"mongodb://u:PWTOK91@a:1,b:2/x":        "mongodb://a:1,b:2/x",
		"@db":                                  "db",
		"":                                     "",
		"deploy:PWTOK91":                       Hidden,
		"winrm://adm:PWTOK91":                  Hidden,
		"u:12345/PWTOK91":                      Hidden,
		"host=x;Password=PWTOK91":              Hidden,
		"deploy:PWTOK91@":                      Hidden,
	} {
		got := SafeAddress(in)
		if got != want {
			t.Errorf("SafeAddress(%q) = %q, want %q", in, got, want)
		}
		if strings.Contains(got, "PWTOK91") {
			t.Errorf("SafeAddress(%q) repeats the password: %q", in, got)
		}
	}
}

// HoldsSecretPair is true for a login name with a password, with an @ or
// without, and for a key=value text with a password key; a selector word, a
// plain name and an address are not.
func TestHoldsSecretPair(t *testing.T) {
	for in, want := range map[string]bool{
		"deploy:PWTOK91@10.0.0.5":   true,
		"deploy:PWTOK91":            true,
		"winrm://u:PWTOK91@h":       true,
		"host=x password=PWTOK91":   true,
		"a;Pwd=PWTOK91":             true,
		"--user=deploy:PWTOK91@h":   true,
		"web1":                      false,
		"deploy@10.0.0.5":           false,
		"10.0.0.5:22":               false,
		"tag:web":                   false,
		"kind:postgres":             false,
		"postgres://app@db:5432/x":  false,
		"https://example.com/a?b=c": false,
		"--connect-timeout=5s":      false,
	} {
		if got := HoldsSecretPair(in); got != want {
			t.Errorf("HoldsSecretPair(%q) = %v, want %v", in, got, want)
		}
	}
	if Shown("deploy:PWTOK91@h") != Hidden || Shown("web1") != "web1" {
		t.Error("Shown does not hide a pair and keep a name")
	}
}
