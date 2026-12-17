package inventory

import "testing"

func TestRenameURLSecretRefs(t *testing.T) {
	for _, c := range []struct {
		in, from, to, want string
		hit                bool
	}{
		{"registry://u@reg.lan?ca=credential:old", "old", "new", "registry://u@reg.lan?ca=credential:new", true},
		// the other options keep their order and escaping; the fragment stays
		{"x://h/p?a=1&ca=credential%3Aold&b=%2F#f", "old", "new", "x://h/p?a=1&ca=credential:new&b=%2F#f", true},
		{"x://h?ca=credential:old&key=credential:old", "old", "new", "x://h?ca=credential:new&key=credential:new", true},
		// only the exact name
		{"x://h?ca=credential:old-2", "old", "new", "x://h?ca=credential:old-2", false},
		{"x://h?ca=env:old", "old", "new", "x://h?ca=env:old", false},
		{"x://h/credential:old", "old", "new", "x://h/credential:old", false},
		{"x://h#?ca=credential:old", "old", "new", "x://h#?ca=credential:old", false},
		{"x://h", "old", "new", "x://h", false},
		// to "" only looks
		{"x://h?ca=credential:old", "old", "", "x://h?ca=credential:old", true},
	} {
		got, hit := renameURLSecretRefs(c.in, c.from, c.to)
		if got != c.want || hit != c.hit {
			t.Errorf("%s: got %s %v, want %s %v", c.in, got, hit, c.want, c.hit)
		}
	}
	refs := URLSecretRefs("registry://u@h?tls=&ca=credential:reg-ca")
	if len(refs) != 1 || refs[0] != (URLSecretRef{"ca", "reg-ca"}) {
		t.Errorf("refs %+v", refs)
	}
}

// An empty name from fn takes that option out; the rest of the URL stays
// as it was written.
func TestMapURLSecretRefsDrops(t *testing.T) {
	drop := func(_, name string) string {
		if name == "here" {
			return ""
		}
		return name
	}
	for in, want := range map[string]string{
		"tls://h:4222?creds=credential:here":                       "tls://h:4222",
		"tls://h:4222?ca=credential%3Ahere&creds=credential:later": "tls://h:4222?creds=credential:later",
		"x://h/p?a=1&ca=credential:here&b=%2F#f":                   "x://h/p?a=1&b=%2F#f",
		"x://h?ca=credential:here#f":                               "x://h#f",
		"x://h?a=1&ca=credential:later":                            "x://h?a=1&ca=credential:later",
		"x://h?ca=env:here":                                        "x://h?ca=env:here",
	} {
		if got := MapURLSecretRefs(in, drop); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}

// A web page's query is the page's own: a value that reads like a reference in
// it is no reference of komando's, so it is not listed, not renamed and not
// counted as a use of the secret.
func TestPageQueryHoldsNoSecretRefs(t *testing.T) {
	for _, u := range []string{"https://h.example/p?x=credential:pw", "HTTP://h.example/?ca=credential:pw#f"} {
		if refs := URLSecretRefs(u); len(refs) != 0 {
			t.Errorf("%s: %v", u, refs)
		}
		if got, hit := renameURLSecretRefs(u, "pw", "pw2"); hit || got != u {
			t.Errorf("%s renamed to %s", u, got)
		}
	}
	if refs := URLSecretRefs("registry://u@h?ca=credential:pw"); len(refs) != 1 {
		t.Errorf("a registry's ca: %v", refs)
	}
}
