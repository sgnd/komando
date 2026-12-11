package driver

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// TestSiteOriginIsOneFunction: Origin is the one reduced form of a site's
// address. Addresses that mean one origin give one string; addresses that
// mean two origins never do.
func TestSiteOriginIsOneFunction(t *testing.T) {
	ResolveSecret = nil
	same := [][]string{
		{"https://grafana.example.com", "https://Grafana.Example.COM/d/a?b=c#x", "https://grafana.example.com:443/", "https://grafana.example.com./", "HTTPS://grafana.example.com:0443"},
		{"http://grafana.example.com", "http://grafana.example.com:80/path"},
		{"https://münich.example", "https://xn--mnich-kva.example/", "https://MÜNICH.example:443"},
		{"http://127.0.0.1", "http://127.1/", "http://0x7f.1", "http://0x7f.0.0.1/", "http://2130706433", "http://0177.0.0.1"},
		{"https://[::1]", "https://[0:0:0:0:0:0:0:1]:443/", "https://[::1]/x"},
	}
	for _, group := range same {
		want, err := OriginOf(group[0])
		if err != nil {
			t.Fatalf("%s: %v", group[0], err)
		}
		for _, raw := range group {
			if got, err := OriginOf(raw); err != nil || got != want {
				t.Errorf("%s: origin %q, %v; want %q", raw, got, err, want)
			}
		}
	}
	// two origins that look alike never meet
	var seen = map[string]string{}
	for _, raw := range []string{
		"https://grafana.lan", "https://grafana.lan.evil.com", "https://grafana.lan-evil.com", "http://grafana.lan",
		"https://grafana.lan:8443", "http://grafana.lan:443", "https://grafana.lan:80", "https://grafana.lan2",
		"https://xn--grafana-3ya.lan", "http://127.0.0.1", "http://127.0.0.2", "https://[::2]", "https://[::1]",
	} {
		o, err := OriginOf(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if other, dup := seen[o]; dup {
			t.Errorf("%s and %s are two origins but both give %q", raw, other, o)
		}
		seen[o] = raw
	}
	// the reduced form holds a scheme, a host and a port: never a path, a
	// query, a fragment or a user
	for _, raw := range []string{"https://h.example/a/b?c=d#e", "http://h.example:8080/?x=u@v"} {
		o, err := OriginOf(raw)
		if err != nil || strings.ContainsAny(strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://"), "/?#@") {
			t.Errorf("%s: origin %q, %v", raw, o, err)
		}
	}
	if o, _ := OriginOf("https://h.example/a?b=c@d"); o != "https://h.example" {
		t.Errorf("a query with an @ is part of the page, not of the origin: %q", o)
	}
}

// TestSiteURLRefusals: an address a site cannot hold is refused and the
// text never repeats it.
func TestSiteURLRefusals(t *testing.T) {
	ResolveSecret = nil
	for _, raw := range []string{
		"https://grafana.lan@evil.com/",
		"https://u@h.example/",
		"https://@h.example/",
		"https://u:MARKER@h.example/",
		"https://u:MARKER@h.example/p?token=MARKER",
		"https://h.example/?password=MARKER",
		"https://1.2.3.4.5/",
		"https://256.1.1.1/",
		"https://[fe80::1%25eth0]/",
		"https:///path",
		"https:h.example",
		"https://h.example:0/",
		"https://h.example:65536/",
		"https://h.example:3000.evil/",
		"https://exa mple.com/",
		"https://./",
		"ftp://h.example/",
	} {
		o, err := OriginOf(raw)
		if err == nil {
			t.Errorf("%s: accepted as %q", raw, o)
			continue
		}
		var e *out.Error
		if !errors.As(err, &e) {
			t.Errorf("%s: not a komando error: %v", raw, err)
			continue
		}
		if strings.Contains(e.Message+e.Hint+err.Error(), "MARKER") {
			t.Errorf("%s: the refusal repeats a typed word: %q", raw, err)
		}
	}
	for raw, code := range map[string]string{
		"https://u@h.example/":     "SITE_URL_INVALID",
		"https://1.2.3.4.5/":       "SITE_URL_INVALID",
		"https://u:p@h.example/":   "URL_HAS_PASSWORD",
		"https://h.example:99999/": "",
	} {
		_, err := Parse(raw)
		var e *out.Error
		if !errors.As(err, &e) || (code != "" && e.Code != code) {
			t.Errorf("%s: %v, want code %q", raw, err, code)
		}
	}
}

func TestSiteTargetCarriesTheSchemeAndPort(t *testing.T) {
	ResolveSecret = nil
	for raw, want := range map[string]Target{
		"https://h.example/x":       {Kind: kinds["web"], Address: "h.example:443", Secure: true},
		"http://h.example/x":        {Kind: kinds["web"], Address: "h.example:80"},
		"http://h.example:8080":     {Kind: kinds["web"], Address: "h.example:8080"},
		"https://[::1]:8443/x":      {Kind: kinds["web"], Address: "[::1]:8443", Secure: true},
		"HTTPS://H.Example./x?y=z#": {Kind: kinds["web"], Address: "h.example:443", Secure: true},
	} {
		got, err := Parse(raw)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, %v; want %+v", raw, got, err, want)
		}
	}
	if k := kinds["web"]; k.Family != "site" || len(k.Schemes) != 2 {
		t.Errorf("kind: %+v", k)
	}
}

func TestPublicName(t *testing.T) {
	for host, want := range map[string]bool{
		"grafana.example.com": true, "Grafana.Example.com.": true, "a.b.example.co.id": true, "xn--mnich-kva.example": true,
		"": false, "localhost": false, "app.localhost": false, "grafana": false, "nas.lan": false, "printer.local": false,
		"db.internal": false, "router.home.arpa": false, "host.localdomain": false,
		"192.168.1.1": false, "8.8.8.8": false, "127.1": false, "0x7f.1": false, "2130706433": false, "10.0.0.5.": false,
		"[::1]": false, "::1": false, "fe80::1": false, "2001:db8::1": false, "[2001:db8::1]": false,
		"example.123": false, // a name that ends in a number is no name
	} {
		if got := PublicName(host); got != want {
			t.Errorf("PublicName(%q) = %v, want %v", host, got, want)
		}
	}
}

// FuzzOriginIsStable: the origin of any address that has one is itself an
// address with the same origin, and holds no path, query, fragment or user.
func FuzzOriginIsStable(f *testing.F) {
	for _, s := range []string{"https://h.example/a?b=c", "http://127.1:8080", "https://[::1]", "https://münich.example.:443/", "https://h@h/", "http://0x7f.1/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		ResolveSecret = nil
		o, err := OriginOf(raw)
		if err != nil {
			return
		}
		if strings.ContainsAny(strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://"), "/?#@ ") {
			t.Fatalf("%q: origin %q holds more than a scheme, a host and a port", raw, o)
		}
		if again, err := OriginOf(o); err != nil || again != o {
			t.Fatalf("%q: origin %q reads as %q, %v", raw, o, again, err)
		}
	})
}
