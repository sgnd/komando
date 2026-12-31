package inventory

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/store"
)

// ProtectedUsers are the protected servers, conns and VPNs among users.
func ProtectedUsers(st *store.State, users []string) []string {
	var prot []string
	for _, u := range users {
		kind, name, _ := strings.Cut(u, " ")
		switch {
		case kind == "host" && st.Hosts[name] != nil && st.Hosts[name].Protected,
			kind == "conn" && st.Conns[name] != nil && st.Conns[name].Protected,
			kind == "vpn" && st.Vpns[name] != nil && st.Vpns[name].Protected:
			prot = append(prot, u)
		}
	}
	return prot
}

// SecretUsers lists the servers, conns, keys and VPNs whose references point
// at the vault secret name. For many names, build SecretUserIndex once.
func SecretUsers(st *store.State, name string) []string {
	return SecretUserIndex(st)[name]
}

// SecretUserIndex maps each vault secret name the state refers to to its
// users, sorted, in one walk of the state. The references are the
// password, sudo and passphrase refs, a server's environment variables and
// WinRM CA (?ca=credential:NAME), a conn URL's options (?ca=credential:NAME)
// and a VPN's key, preshared key and config.
func SecretUserIndex(st *store.State) map[string][]string {
	index := map[string][]string{}
	add := func(user string, refs ...string) {
		for _, r := range refs {
			name, ok := strings.CutPrefix(r, "credential:")
			if !ok {
				continue
			}
			// one entry's references are added in a row, so it can only be the last
			if by := index[name]; len(by) == 0 || by[len(by)-1] != user {
				index[name] = append(by, user)
			}
		}
	}
	for _, h := range st.Hosts {
		user := "host " + h.Name
		add(user, h.PasswordRef, h.SudoRef)
		if h.WinRMOpts != nil {
			add(user, h.WinRMOpts.CA) // winrm://...?ca=credential:NAME
		}
		for _, v := range h.Env {
			add(user, v)
		}
	}
	for _, c := range st.Conns {
		add("conn "+c.Name, c.PasswordRef)
		for _, r := range URLSecretRefs(c.URL) { // such as a registry's ?ca=credential:NAME
			add("conn "+c.Name, "credential:"+r.Name)
		}
	}
	for _, k := range st.Keys {
		add("key "+k.Name, k.PassphraseRef)
	}
	for _, v := range st.Vpns {
		add("vpn "+v.Name, v.KeyRef, v.PSKRef, v.ConfigRef)
	}
	for _, users := range index {
		slices.Sort(users)
	}
	return index
}

// RenameSecretRefs points every reference to credential:from (the ones
// SecretUserIndex lists) at credential:to and returns what it changed.
func RenameSecretRefs(st *store.State, from, to string) []string {
	users := SecretUsers(st, from)
	ref, now := "credential:"+from, time.Now().UTC()
	point := func(ps ...*string) {
		for _, p := range ps {
			if *p == ref {
				*p = "credential:" + to
			}
		}
	}
	for _, u := range users {
		kind, name, _ := strings.Cut(u, " ")
		switch kind {
		case "host":
			h := st.Hosts[name]
			point(&h.PasswordRef, &h.SudoRef)
			if h.WinRMOpts != nil {
				point(&h.WinRMOpts.CA)
			}
			for k, v := range h.Env {
				if v == ref {
					h.Env[k] = "credential:" + to
				}
			}
			h.UpdatedAt = now
		case "conn":
			c := st.Conns[name]
			point(&c.PasswordRef)
			c.URL, _ = renameURLSecretRefs(c.URL, from, to)
			c.UpdatedAt = now
		case "key":
			point(&st.Keys[name].PassphraseRef)
		case "vpn":
			v := st.Vpns[name]
			point(&v.KeyRef, &v.PSKRef, &v.ConfigRef)
			v.UpdatedAt = now
		}
	}
	return users
}

// URLSecretRef is a conn URL option whose value is credential:NAME, such as
// the CA certificate of a registry: ?ca=credential:NAME.
type URLSecretRef struct{ Option, Name string }

// URLSecretRefs lists the options of a conn URL that name a vault secret,
// in the order they are written.
func URLSecretRefs(rawURL string) []URLSecretRef {
	var refs []URLSecretRef
	MapURLSecretRefs(rawURL, func(opt, name string) string {
		refs = append(refs, URLSecretRef{opt, name})
		return name
	})
	return refs
}

// renameURLSecretRefs reports whether an option of the URL says
// credential:from and, when to is set, returns the URL with those options
// saying credential:to. The rest of the URL stays as it was written.
func renameURLSecretRefs(rawURL, from, to string) (string, bool) {
	hit := false
	u := MapURLSecretRefs(rawURL, func(_, name string) string {
		if name != from {
			return name
		}
		hit = true
		if to == "" {
			return name
		}
		return to
	})
	return u, hit
}

// MapURLSecretRefs calls fn for every query option of the URL whose value
// is credential:NAME and writes back the name fn returns; an empty name
// takes the option out of the URL. It splits the URL the way net/url does
// (the query runs from the first ? to the #) and edits the text in place,
// so options it does not change keep their order and their escaping.
// Secret names need no escaping (ValidName).
func MapURLSecretRefs(rawURL string, fn func(opt, name string) string) string {
	if low := strings.ToLower(rawURL); strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://") {
		return rawURL // a web page's query is the page's own: it holds no reference of komando's
	}
	rest, frag, hasFrag := strings.Cut(rawURL, "#")
	head, query, ok := strings.Cut(rest, "?")
	if !ok || query == "" {
		return rawURL
	}
	parts := strings.Split(query, "&")
	kept := parts[:0:0]
	changed := false
	for _, p := range parts {
		k, v, ok := strings.Cut(p, "=")
		val, err := url.QueryUnescape(v)
		name, isRef := strings.CutPrefix(val, "credential:")
		if !ok || err != nil || !isRef || name == "" {
			kept = append(kept, p)
			continue
		}
		opt, err := url.QueryUnescape(k)
		if err != nil {
			opt = k
		}
		switch n := fn(opt, name); {
		case n == "":
			changed = true
		case n != name:
			kept = append(kept, k+"=credential:"+n)
			changed = true
		default:
			kept = append(kept, p)
		}
	}
	if !changed {
		return rawURL
	}
	u := head
	if len(kept) > 0 {
		u += "?" + strings.Join(kept, "&")
	}
	if hasFrag {
		u += "#" + frag
	}
	return u
}
