package cli

import (
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// auditBlocked records a safety stop (exit 6) that the command itself did
// not record, so `audit --failed` shows every blocked attempt: a protected
// host rm, a deny rule removal, a secret sent somewhere.
func auditBlocked(cl *call, cmd *cobra.Command, e *out.Error) {
	if e.Exit != out.ExitPolicy || cl.blockAudited || cl.dryRun() || cmd == nil || leavesHomeNow(cmd) {
		return
	}
	st, err := loadState()
	if err != nil {
		st = nil // recorded anyway: a broken state file is no reason to lose it
	}
	var hosts, conns []string
	if st != nil { // what it was stopped on, for `audit --target`
		hosts, conns = blockedTargets(cl, st, cmd)
	}
	extra := map[string]any{"blocked": e.Code, "message": e.Message, "args": blockedLine(cl)}
	if conns != nil {
		extra["conns"] = conns
	}
	audit(cl, st, commandName(cmd), hosts, "", false, extra)
}

// blockedTargets are the servers and conns a stopped command named: a name,
// or what a selector picked (@prod, tag:edge, web-*), so the audit line
// says web2 rather than "-". Only arguments before "--" count (after it
// comes the remote command), and only what is in the inventory: an
// ad-hoc address or a word that picks nothing is left out.
func blockedTargets(cl *call, st *store.State, cmd *cobra.Command) (hosts, conns []string) {
	args := cmd.Flags().Args()
	if n := cmd.ArgsLenAtDash(); n >= 0 && n <= len(args) {
		args = args[:n]
	}
	seen := map[string]bool{}
	add := func(kind, name string) {
		if seen[kind+" "+name] {
			return
		}
		seen[kind+" "+name] = true
		if kind == "host" {
			hosts = append(hosts, name)
		} else {
			conns = append(conns, name)
		}
	}
	for _, a := range args {
		if kind, name, ok := st.FindName(a); ok {
			if kind == "host" || kind == "conn" {
				add(kind, name)
			}
			continue
		}
		sel, err := pickedBy(cl, st, a)
		if err != nil {
			continue
		}
		for _, h := range sel.Hosts {
			if st.Hosts[h.Name] == h {
				add("host", h.Name)
			}
		}
		for _, c := range sel.Conns {
			add("conn", c.Name)
		}
	}
	return hosts, conns
}

// pickedBy is what a selector expression picks, like resolveSelection but
// with no side effect: recording a stop must not change how the rest of
// the output is masked.
func pickedBy(cl *call, st *store.State, expr string) (selection, error) {
	type item struct {
		h *store.Host
		c *store.Conn
	}
	items, err := resolveExpr(expr, func(one string) ([]item, error) {
		m, err := matchSelector(cl, st, one)
		var res []item
		for _, h := range m.Hosts {
			res = append(res, item{h: h})
		}
		for _, c := range m.Conns {
			res = append(res, item{c: c})
		}
		return res, err
	}, func(it item) string {
		if it.h != nil {
			return "host " + it.h.Name
		}
		return "conn " + it.c.Name
	})
	var sel selection
	for _, it := range items {
		if it.h != nil {
			sel.Hosts = append(sel.Hosts, it.h)
		} else {
			sel.Conns = append(sel.Conns, it.c)
		}
	}
	return sel, err
}

// blockedLine is the command line of a stopped command as the record holds it:
// the words as typed up to --, the remote command's own words left out, and a
// word that holds a login name with a password (or the value of a flag written
// --flag=value) shown as [hidden]. The message of the record hides such a word
// wherever it repeats it, so the line is what says what was stopped.
func blockedLine(cl *call) string {
	words := slices.Clone(cl.args[1:])
	if i := slices.Index(words, "--"); i >= 0 {
		words = append(words[:i:i], "--", "…")
	}
	for i, w := range words {
		if flag, v, ok := strings.Cut(w, "="); ok && strings.HasPrefix(w, "-") && inventory.HoldsPairAt(v) {
			words[i] = flag + "=" + inventory.Hidden
		} else if inventory.HoldsPairAt(w) {
			words[i] = inventory.Hidden
		} else if flag, v, ok := strings.Cut(w, "="); ok && strings.HasPrefix(w, "-") && pageAddress(v) {
			words[i] = flag + "=" + pageOrigin(v)
		} else if pageAddress(w) {
			words[i] = pageOrigin(w)
		} else if flag, v, ok := strings.Cut(w, "="); ok && strings.HasPrefix(w, "-") && connAddress(v) {
			words[i] = flag + "=" + out.SafeOrigin(v)
		} else if connAddress(w) {
			words[i] = out.SafeOrigin(w)
		}
	}
	return cl.out.Stored(strings.TrimPrefix(commandLineOf(words), "komando "))
}

// pageAddress: the word is the address of a web page (a site's URL), whose path
// and query are the page's own and are not kept in the record.
func pageAddress(w string) bool {
	low := strings.ToLower(w)
	return strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://")
}

// connAddress: the word is a URL with a login name, a path or a query in it
// (postgres://app@db/shop?token=...). The record keeps its scheme and hosts
// (out.SafeOrigin): the login name, the path and the query were typed, and a
// password or a token may be among them.
func connAddress(w string) bool {
	scheme := out.SchemeOf(w)
	return scheme != "" && strings.ContainsAny(w[len(scheme):], "@/?#")
}

// pageOrigin is a page address reduced to its origin, or [hidden] when it
// cannot be read (it may hold a password typed by mistake).
func pageOrigin(w string) string {
	if o, err := driver.OriginOf(w); err == nil {
		return o
	}
	return inventory.Hidden
}
