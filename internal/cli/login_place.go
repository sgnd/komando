package cli

import (
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// Where a typed password goes. A person types the password of a
// login-ask server or conn into komando's window whenever an AI agent's
// command connects, and it goes to whatever answers at the end of the
// way there. If an agent could choose that way, it could send the person
// to a server it controls and catch the password: the window would name
// the right server and an address the person may not check. So only a
// person sets the way: an AI agent that
//
//   - adds a login-ask server or conn, or turns one to login ask;
//   - changes where one goes (address, port, user, --via, proxy command,
//     WinRM transport; a conn's URL or --via);
//   - changes a server or VPN on the way to one (a jump host's address,
//     a VPN's server), or replaces one with an import
//
// gets NEEDS_PERSON, which no flag lifts (as replacing a pinned host key):
// the person runs that command in their own terminal. A dry run records
// the stop and goes on. A person at a terminal, their scripts and an
// app's calls are not stopped: they choose the way themselves.
//
// The host key adds a second wall for servers: the first connection to a
// login-ask server, whose key nobody has met, goes on only with a person
// (loginNewKey), so even a way changed outside komando (DNS, a VPN of
// this computer) leads to a key the person is shown first.

// loginPlaceStop stops an AI agent's change to where a typed password
// goes; what names each such change. A dry run records it and goes on.
func loginPlaceStop(cl *call, what []string) error {
	if !cl.isAgent() || len(what) == 0 {
		return nil
	}
	sort.Strings(what)
	return cl.policyStop(out.Errf(out.ExitPolicy, "NEEDS_PERSON",
		"ask the user to run `"+commandLine(cl)+"` in their own terminal if they want it; never ask for the password in the chat",
		"%s: a person types that password each time (login ask), so only a person changes where it goes", strings.Join(what, "; ")).NoFlag())
}

// askUsersThrough names the login-ask servers and conns whose way goes
// through step (a server or VPN name), at any depth of --via paths.
func askUsersThrough(s *store.State, step string) []string {
	var users []string
	for _, h := range s.SortedHosts() {
		if h.AskLogin() && h.Name != step && slices.Contains(inventory.WaySteps(s, h.Via, map[string]bool{}), step) {
			users = append(users, "server "+h.Name)
		}
	}
	for _, c := range sortedConns(s) {
		if c.AskLogin() && slices.Contains(inventory.WaySteps(s, c.Via, map[string]bool{}), step) {
			users = append(users, "conn "+c.Name)
		}
	}
	return users
}

func sortedConns(s *store.State) []*store.Conn {
	names := make([]string, 0, len(s.Conns))
	for n := range s.Conns {
		names = append(names, n)
	}
	sort.Strings(names)
	conns := make([]*store.Conn, 0, len(names))
	for _, n := range names {
		conns = append(conns, s.Conns[n])
	}
	return conns
}

// hostPlaceChanges are the changes, of servers an add, edit or import
// leaves as now (olds: each one before, by name; none for a new one),
// that set where a typed password goes.
func hostPlaceChanges(s *store.State, now []*store.Host, olds map[string]*store.Host) []string {
	var what []string
	for _, h := range now {
		o := olds[h.Name]
		dest := hostPlace(h).dest
		moved := o != nil && hostPlace(o).dest != dest
		switch {
		case h.AskLogin() && o == nil:
			what = append(what, fmt.Sprintf("server %s would log in at %s with a typed password", h.Name, dest))
		case h.AskLogin() && !o.AskLogin():
			what = append(what, fmt.Sprintf("server %s would ask for a typed password for %s", h.Name, dest))
		case h.AskLogin() && moved:
			what = append(what, fmt.Sprintf("server %s would send its typed password to %s instead of %s", h.Name, dest, hostPlace(o).dest))
		}
		if moved {
			if users := askUsersThrough(s, h.Name); len(users) > 0 {
				what = append(what, fmt.Sprintf("server %s, now %s, is on the way to %s", h.Name, dest, strings.Join(users, ", ")))
			}
		}
	}
	return what
}

// connPlaceChanges is hostPlaceChanges for a conn an add, edit or import
// leaves as now (old: nil for a new one).
func connPlaceChanges(old, now *store.Conn) []string {
	if !now.AskLogin() {
		return nil
	}
	// the places as connPlace shows them: no setting values but the ones that say where and how
	place, before := connPlace(now), secretPlace{}
	if old != nil {
		before = connPlace(old)
	}
	switch {
	case old == nil:
		return []string{fmt.Sprintf("conn %s would log in at %s with a typed password", now.Name, place.text())}
	case !old.AskLogin():
		return []string{fmt.Sprintf("conn %s would ask for a typed password for %s", now.Name, place.text())}
	case before.dest != place.dest && before.text() == place.text():
		return []string{fmt.Sprintf("conn %s would send its typed password to %s with other values in its URL's settings", now.Name, place.text())}
	case before.dest != place.dest:
		return []string{fmt.Sprintf("conn %s would send its typed password to %s instead of %s", now.Name, place.text(), before.text())}
	case connURLUser(old) != connURLUser(now):
		// which account the typed password is for is what this stop is about, and a login name
		// is not a secret here: it is the account the person types the password of (the URL's
		// password is never in it, and the places and settings stay as connPlace shows them)
		return []string{fmt.Sprintf("conn %s would ask for the password of user %q instead of %q at %s", now.Name, connURLUser(now), connURLUser(old), place.text())}
	}
	return nil
}

// connURLUser is the user a conn's URL logs in as: for a login-ask conn,
// the account whose password the person types.
func connURLUser(c *store.Conn) string {
	if u, err := url.Parse(c.URL); err == nil && u.User != nil {
		return u.User.Username()
	}
	return ""
}

// vpnPlaceChanges: a VPN an edit, an add --overwrite or an import
// replaces is on the way to the login-ask servers and conns it names
// (changed: the edit changes how it connects).
func vpnPlaceChanges(s *store.State, name string, changed bool) []string {
	if !changed {
		return nil
	}
	if users := askUsersThrough(s, name); len(users) > 0 {
		return []string{fmt.Sprintf("VPN %s is on the way to %s", name, strings.Join(users, ", "))}
	}
	return nil
}

// vpnWayChanged: an edit changes how VPN a connects (anything but its
// groups, tags, labels, notes and protection). A replace (add --overwrite,
// import) always counts as changed: its profile or key secret may be new
// while every field stays.
func vpnWayChanged(a, b *store.Vpn) bool {
	x, y := *a, *b
	for _, v := range []*store.Vpn{&x, &y} {
		v.Groups, v.Tags, v.Labels, v.Notes, v.Protected = nil, nil, nil, "", false
	}
	return vpnChanged(&x, &y)
}

// importVpnPlaces stops an AI agent's import that replaces a VPN on the
// way to a login-ask server or conn (loginPlaceStop).
func importVpnPlaces(cl *call, st *store.State, vpns []*store.Vpn) error {
	var replacing []string
	for _, v := range vpns {
		if _, ok := st.Vpns[v.Name]; ok { // replaced: counts as changed
			replacing = append(replacing, vpnPlaceChanges(st, v.Name, true)...)
		}
	}
	return loginPlaceStop(cl, replacing)
}

// secretPlaceChanges: secret name is part of the way to a login-ask
// server or conn, so setting it moves that way as an edit would: the
// profile or key of a VPN on its way (OpenVPN's .ovpn, a Tailscale auth
// key, a WireGuard or IPsec key), the CA of a WinRM server, or a secret
// the conn's URL names (its CA, a NATS creds file).
func secretPlaceChanges(s *store.State, name string) []string {
	ref := "credential:" + name
	var what []string
	for _, n := range sortedVpnNames(s) {
		v := s.Vpns[n]
		if v.ConfigRef == ref || v.KeyRef == ref || v.PSKRef == ref {
			for _, w := range vpnPlaceChanges(s, n, true) {
				what = append(what, "secret "+name+" is a key or profile of VPN "+n+": "+w)
			}
		}
	}
	for _, h := range s.SortedHosts() {
		if h.AskLogin() && h.WinRMOpts != nil && h.WinRMOpts.CA == ref {
			what = append(what, "secret "+name+" is the CA that tells login-ask server "+h.Name+" from an impostor")
		}
	}
	for _, c := range sortedConns(s) {
		if !c.AskLogin() {
			continue
		}
		for _, r := range inventory.URLSecretRefs(c.URL) {
			if r.Name == name {
				what = append(what, "secret "+name+" is the "+r.Option+" of login-ask conn "+c.Name)
			}
		}
	}
	return what
}

func sortedVpnNames(s *store.State) []string {
	names := make([]string, 0, len(s.Vpns))
	for n := range s.Vpns {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// defaultUserChanges: default_user is the account a server with no user
// of its own logs in as, so changing it changes where a typed password
// goes: for a login-ask server, and for a jump server on the way to a
// login-ask server or conn.
func defaultUserChanges(s *store.State, v string) []string {
	if v == s.Settings.DefaultUser {
		return nil
	}
	var names, what []string
	for _, h := range s.SortedHosts() {
		if h.User != "" {
			continue
		}
		if h.AskLogin() {
			names = append(names, h.Name)
		}
		if users := askUsersThrough(s, h.Name); len(users) > 0 {
			what = append(what, "default_user is the account of server "+h.Name+" on the way to login-ask "+strings.Join(users, ", "))
		}
	}
	if len(names) > 0 {
		what = append([]string{"default_user is the account login-ask " + nouns(len(names), "server") + " " + strings.Join(names, ", ") + " log in as"}, what...)
	}
	return what
}
