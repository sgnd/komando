package cli

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// Looking up one name the way people type it: exact first, then the one
// entry that differs only in case (Web1 for web1), else a not-found error
// with "did you mean".

// foldMatch returns the only name in names equal to n ignoring case.
func foldMatch(n string, names []string) (string, bool) {
	found := ""
	for _, c := range names {
		if strings.EqualFold(c, n) {
			if found != "" {
				return "", false // web1 and WEB1 both exist: ambiguous
			}
			found = c
		}
	}
	return found, found != ""
}

// notFoundSuggest is out.NotFound with a "did you mean" when a name is
// spelled almost the same.
func notFoundSuggest(cl *call, kind, name string, names []string) *out.Error {
	e := out.NotFound(kind, name)
	if s := closest(name, names); s != "" {
		suggest(cl, e, name, s)
	}
	return e
}

func findHost(cl *call, s *store.State, name string) (*store.Host, error) {
	if h, ok := s.Hosts[name]; ok {
		return h, nil
	}
	if n, ok := foldMatch(name, slices.Sorted(maps.Keys(s.Hosts))); ok {
		return s.Hosts[n], nil
	}
	if isSelector(name) {
		return nil, selectorNotName("host", name)
	}
	return nil, notFoundSuggest(cl, "host", name, slices.Sorted(maps.Keys(s.Hosts)))
}

func findConn(cl *call, s *store.State, name string) (*store.Conn, error) {
	if c, ok := s.Conns[name]; ok {
		return c, nil
	}
	if n, ok := foldMatch(name, slices.Sorted(maps.Keys(s.Conns))); ok {
		return s.Conns[n], nil
	}
	if isSelector(name) {
		return nil, selectorNotName("conn", name)
	}
	return nil, notFoundSuggest(cl, "conn", name, slices.Sorted(maps.Keys(s.Conns)))
}

// listPicksHint is the hint of a target that picked nothing: the list command
// that shows what it picks, or the whole list for a word an error does not
// repeat (inventory.Shown: a URL with a login name or a query, a password).
func listPicksHint(a string) string {
	if inventory.Shown(a) != a {
		return "run `komando list` to see servers, conns and VPNs"
	}
	return "run `komando list " + a + "` to see what it picks"
}

// selectorNotName is the not-found error for a selector (@group, web-*,
// label:k=v) given where one name is expected: it says so and shows the
// commands that take a selector, so nobody has to guess. An address typed
// there (a URL with a login name or a query) is not repeated.
func selectorNotName(kind, sel string) *out.Error {
	e := out.NotFound(kind, sel)
	if inventory.Shown(sel) != sel {
		e.Hint = fmt.Sprintf("this command takes one %s name, not an address; see the names with `komando list`", kind)
		return e
	}
	q := sel
	if strings.ContainsAny(q, " '\"$`\\*?[!") {
		q = "'" + strings.ReplaceAll(q, "'", `'\''`) + "'"
	}
	e.Hint = fmt.Sprintf("this command takes one %s name, and %s picks several; to see them use `komando list %s`, or `komando export %s` for every setting",
		kind, sel, q, q)
	return e
}

func findKey(cl *call, s *store.State, name string) (*store.Key, error) {
	if k, ok := s.Keys[name]; ok {
		return k, nil
	}
	return nil, keyNotFound(cl, s, name)
}

func keyNotFound(cl *call, s *store.State, name string) error {
	return notFoundSuggest(cl, "key", name, slices.Sorted(maps.Keys(s.Keys)))
}

// shortAlias adds --name/-short as another spelling of an existing flag:
// on edit commands -g and -t add a group or tag, like on add.
func shortAlias(fs *pflag.FlagSet, name, short, of string) {
	f := fs.Lookup(of)
	// hidden: on edit commands help shows --add-group/--add-tag only (S-5.13)
	fs.AddFlag(&pflag.Flag{Name: name, Shorthand: short, Value: f.Value, DefValue: f.DefValue, Usage: "same as --" + of, Hidden: true,
		Annotations: map[string][]string{flagAliasOf: {of}}})
}

// isSelector: arg is a selector (@group, glob, tag:, label:, kind:, all,
// a list) rather than one name.
func isSelector(arg string) bool {
	return arg == "all" || strings.ContainsAny(arg, "@*?[,!") || strings.HasPrefix(arg, "tag:") ||
		strings.HasPrefix(arg, "label:") || strings.HasPrefix(arg, "kind:")
}

// pickHosts turns rm and edit arguments (names or selectors) into inventory hosts,
// each once, in order. Ad-hoc user@host targets are not in the inventory.
func pickHosts(cl *call, s *store.State, args []string) ([]*store.Host, error) {
	var res []*store.Host
	seen := map[string]bool{}
	add := func(h *store.Host) {
		if !seen[h.Name] {
			seen[h.Name] = true
			res = append(res, h)
		}
	}
	for _, a := range args {
		if h, err := findHost(cl, s, a); err == nil {
			add(h)
			continue
		} else if !isSelector(a) {
			return nil, err
		}
		sel, err := resolveSelection(cl, s, a)
		if err != nil {
			return nil, err
		}
		n := 0
		for _, h := range sel.Hosts {
			if inv, ok := s.Hosts[h.Name]; ok && inv == h {
				add(h)
				n++
			}
		}
		if n == 0 {
			return nil, out.Errf(out.ExitNotFound, "TARGET_EMPTY", listPicksHint(a), "target %q picked no servers in your list", inventory.Shown(a))
		}
	}
	return res, nil
}

// pickConns is pickHosts for conns: remove and edit take names and selectors.
func pickConns(cl *call, s *store.State, args []string) ([]*store.Conn, error) {
	var res []*store.Conn
	seen := map[string]bool{}
	for _, a := range args {
		var cs []*store.Conn
		if c, err := findConn(cl, s, a); err == nil {
			cs = []*store.Conn{c}
		} else if !isSelector(a) {
			return nil, err
		} else {
			sel, err := resolveSelection(cl, s, a)
			if err != nil {
				return nil, err
			}
			if cs = sel.Conns; len(cs) == 0 {
				return nil, out.Errf(out.ExitNotFound, "TARGET_EMPTY", listPicksHint(a), "target %q picked no conns", inventory.Shown(a))
			}
		}
		for _, c := range cs {
			if !seen[c.Name] {
				seen[c.Name] = true
				res = append(res, c)
			}
		}
	}
	return res, nil
}

// rmResult is what a remove of a server or a conn prints.
type rmResult struct {
	Removed       []string `json:"removed"`
	HostKeysKept  []string `json:"host_keys_kept,omitempty"` // host rm: servers whose pinned key stays in known_hosts
	SecretsUnused []string `json:"secrets_unused,omitempty"` // vault secrets only the removed entries used
	Note          string   `json:"note,omitempty"`
	dryRun        bool     // a preview: the list is would_remove
}

// MarshalJSON names the list would_remove under --dry-run, so a preview
// does not read as done.
func (r rmResult) MarshalJSON() ([]byte, error) {
	type plain rmResult
	if !r.dryRun {
		return json.Marshal(plain(r))
	}
	return json.Marshal(struct {
		WouldRemove   []string `json:"would_remove"`
		HostKeysKept  []string `json:"host_keys_kept,omitempty"`
		SecretsUnused []string `json:"secrets_unused,omitempty"`
		Note          string   `json:"note,omitempty"`
	}{r.Removed, r.HostKeysKept, r.SecretsUnused, r.Note})
}

func (r rmResult) Text() string {
	t := "removed " + strings.Join(r.Removed, ", ")
	if r.dryRun {
		t = "would remove " + strings.Join(r.Removed, ", ") + " (dry run)"
	}
	for _, s := range r.SecretsUnused {
		t += "\n" + s + " is no longer used: `komando credential password remove " + s + "`"
	}
	if r.Note != "" {
		t += "\nnote: " + r.Note
	}
	return t
}

// unusedSecrets is the vault secrets among refs (credential:NAME) that nothing
// in s uses any more: what a removal left behind, for the person to remove
// too (komando never deletes a secret by itself).
func unusedSecrets(s *store.State, refs []string) []string {
	var names []string
	for _, r := range refs {
		n, ok := strings.CutPrefix(r, "credential:")
		if !ok || n == "" || slices.Contains(names, n) || len(inventory.SecretUsers(s, n)) > 0 {
			continue
		}
		if _, err := vault.Get(n); err == nil {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

// textAs prints data as JSON and text as its words: for results whose JSON
// shape is fixed (the contract) but whose text can say more.
type textAs struct {
	data any
	text out.Texter
}

func (t textAs) MarshalJSON() ([]byte, error) { return json.Marshal(t.data) }
func (t textAs) Text() string                 { return t.text.Text() }
