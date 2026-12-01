package cli

import (
	"io"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/store"
)

// With an empty data folder the first screen has one more line under the
// groups; it is gone once anything is saved (UX pass 1, item 3).
func TestFirstScreenFirstRunNote(t *testing.T) {
	const note = "Nothing saved yet: open Servers to add your first server, or press / to search."
	invHome(t)
	s := &screenStub{keys: keys(term.KeyEsc), end: io.EOF}
	useScreen(t, s)
	_, _ = interactiveStart(tcl, nil)
	if !strings.Contains(s.out.String(), note) {
		t.Errorf("an empty data folder shows no first-run line:\n%s", s.out.String())
	}

	mustRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
	s = &screenStub{keys: keys(term.KeyEsc), end: io.EOF}
	useScreen(t, s)
	_, _ = interactiveStart(tcl, nil)
	if strings.Contains(s.out.String(), "Nothing saved yet") {
		t.Errorf("the first-run line is still there with a server saved:\n%s", s.out.String())
	}
}

// Nothing saved means nothing of any kind: a server, a service, a VPN, a key,
// a recipe.
func TestSavedNothing(t *testing.T) {
	empty := func() *store.State {
		return &store.State{Hosts: map[string]*store.Host{}, Conns: map[string]*store.Conn{}, Vpns: map[string]*store.Vpn{},
			Keys: map[string]*store.Key{}, Snippets: map[string]*store.Snippet{}}
	}
	if !savedNothing(empty()) {
		t.Fatal("an empty state is not nothing saved")
	}
	for name, add := range map[string]func(*store.State){
		"host":    func(s *store.State) { s.Hosts["a"] = &store.Host{} },
		"conn":    func(s *store.State) { s.Conns["a"] = &store.Conn{} },
		"vpn":     func(s *store.State) { s.Vpns["a"] = &store.Vpn{} },
		"key":     func(s *store.State) { s.Keys["a"] = &store.Key{} },
		"snippet": func(s *store.State) { s.Snippets["a"] = &store.Snippet{} },
	} {
		st := empty()
		add(st)
		if savedNothing(st) {
			t.Errorf("a saved %s counts as nothing saved", name)
		}
	}
}
