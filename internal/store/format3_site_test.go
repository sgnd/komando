package store

import (
	"encoding/json"
	"testing"
)

// credentialUser is the user stored on the credential called name.
func credentialUser(t *testing.T, name string) string {
	t.Helper()
	for _, m := range rawRecords(t) {
		var n, u string
		_ = json.Unmarshal(m["name"], &n)
		if n != name {
			continue
		}
		if raw, ok := m["user"]; ok {
			_ = json.Unmarshal(raw, &u)
		}
		return u
	}
	t.Fatalf("no record called %s", name)
	return ""
}

// A saved site never changes the user of the login it names, and never
// takes one into its address: two sites that share one login both save, an
// edit and a removal leave the user alone, and a site with no login saves
// and makes no credential. The login here is a stand-in (a credential with a
// user); how a real one is made is not this test's business.
func TestSiteSaveKeepsTheLoginUser(t *testing.T) {
	migrated(t)
	const login = "pg-pass"
	user := credentialUser(t, login)
	if user == "" {
		t.Fatal("the fixture's credential has no user to keep")
	}
	records := len(rawRecords(t))
	save := func(what string, change func(s *State)) {
		t.Helper()
		if err := Update(Save(), func(s *State) error { change(s); return nil }); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := credentialUser(t, login); got != user {
			t.Fatalf("%s: the login's user went from %q to %q", what, user, got)
		}
	}
	save("two sites, one login", func(s *State) {
		s.Conns["wiki"] = &Conn{Name: "wiki", Kind: "web", URL: "https://wiki.corp.example/home", PasswordRef: "credential:" + login}
		s.Conns["grafana"] = &Conn{Name: "grafana", Kind: "web", URL: "https://grafana.corp.example/d/a?x=y@z", PasswordRef: "credential:" + login}
	})
	save("a site with no login", func(s *State) {
		s.Conns["plain"] = &Conn{Name: "plain", Kind: "web", URL: "http://plain.corp.example:8080/"}
	})
	if got, want := len(rawRecords(t)), records+3; got != want {
		t.Fatalf("three sites made %d records, want %d (a site with no login makes no credential)", got-records, 3)
	}
	save("an edit of the address", func(s *State) { s.Conns["wiki"].URL = "https://wiki.corp.example/other" })
	save("an edit of the route and the notes", func(s *State) { s.Conns["grafana"].Notes = "kept" })
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for name, url := range map[string]string{
		"wiki": "https://wiki.corp.example/other", "grafana": "https://grafana.corp.example/d/a?x=y@z", "plain": "http://plain.corp.example:8080/",
	} {
		if c := s.Conns[name]; c == nil || c.URL != url || c.Kind != "web" {
			t.Errorf("%s reads back as %+v, want the address %s with no user in it", name, c, url)
		}
	}
	if s.Conns["wiki"].PasswordRef != "credential:"+login || s.Conns["plain"].PasswordRef != "" {
		t.Errorf("the login reference: wiki %q, plain %q", s.Conns["wiki"].PasswordRef, s.Conns["plain"].PasswordRef)
	}
	if s.Conns["pg"].URL == "" || credentialUser(t, login) != user {
		t.Errorf("the database that shares the credential changed: %+v", s.Conns["pg"])
	}
	save("removing one of the two sites", func(s *State) { delete(s.Conns, "wiki") })
	save("removing the other", func(s *State) { delete(s.Conns, "grafana") })
}
