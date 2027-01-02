package cli

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// cancelledText is what a person reads after they answered no.
func cancelledText(cl *call) string {
	if len(cl.askedAbout) == 0 {
		return "Cancelled. Nothing was changed."
	}
	return "Cancelled. Nothing was changed on " + term.JoinAnd(cl.askedAbout) + "."
}

// changeSay says what a change did, first, in words: "added web1 to
// @web", or under --dry-run "would add web1 to @web (dry run)". An empty
// what is "nothing to add".
func changeSay(cl *call, verb, what, where string) string {
	if what == "" {
		return "nothing to " + verb
	}
	s := strings.TrimSpace(map[string]string{"add": "added", "remove": "removed", "save": "saved", "import": "imported"}[verb] + " " + what + " " + where)
	if cl.dryRun() {
		s = strings.TrimSpace("would "+verb+" "+what+" "+where) + " (dry run)"
	}
	return s
}

// Text-mode words for a person at a safety stop. JSON keeps the stable
// message and hint; an AI agent gets its own hint from approvalHint.
const (
	protectedHint = "Run it again in a terminal to answer the question, or add --yes in a script if you are sure. Try --dry-run first to see what it would do."
	dangerHint    = "If you mean it, run it again in a terminal and type the name to confirm, or add --allow-dangerous in a script. Try --dry-run first."
)

func protectedSay(names []string, kind string) string {
	if len(names) == 1 {
		return fmt.Sprintf("%s is a protected %s (production), so komando asks before changing it", names[0], kind)
	}
	return fmt.Sprintf("%s are protected (production), so komando asks before changing them", term.JoinAnd(names))
}

func dangerSay(reasons []string) string {
	return "this can delete or break things (" + strings.Join(reasons, "; ") + "), so komando asks first"
}

// familyWord is how a person calls what a command family works with.
var familyWord = map[string][2]string{
	"db":       {"database", "databases"},
	"cache":    {"cache", "caches"},
	"queue":    {"queue", "queues"},
	"storage":  {"file storage", "file storages"},
	"cluster":  {"cluster", "clusters"},
	"registry": {"image registry", "image registries"},
	"site":     {"web site", "web sites"},
}

// connWord names the kind of the protected conns ("database"), or
// "conn" when they are of different kinds.
func connWord(conns []*store.Conn, names []string) string {
	w := ""
	for _, c := range conns {
		if !slices.Contains(names, c.Name) {
			continue
		}
		f, ok := familyWord[inventory.ConnFamily(c)]
		if !ok || w != "" && w != f[0] {
			return "conn"
		}
		w = f[0]
	}
	if w == "" {
		return "conn"
	}
	return w
}

// notFoundSay rewrites an unknown-name error for a person, scoped to what
// the command works with: "No database named "x". Did you mean prod-db?
// Your databases: prod-db, shop-db." A name that exists as another kind
// says so ("web1 is a server, not a conn"). JSON is unchanged.
func notFoundSay(cl *call, e *out.Error, cmd *cobra.Command) {
	switch e.Code {
	case "TARGET_NOT_FOUND":
	default:
		return
	}
	if e.TextMessage() != e.Message {
		return // the command has its own words for a person
	}
	i := strings.IndexByte(e.Message, '"')
	j := -1
	if i >= 0 {
		j = strings.IndexByte(e.Message[i+1:], '"')
	}
	if j < 0 {
		return
	}
	name := e.Message[i+1 : i+1+j]
	if name == "" || strings.ContainsAny(name, "@:,!*") {
		return // a selector, not a name: the usual message explains it better
	}
	st, err := loadState()
	if err != nil {
		return
	}
	family := topCommand(cmd)
	one, many, names := wantedNames(st, e.Wanted(), family)
	if kind, have, ok := st.FindName(name); ok {
		if msg, hint := otherKindSay(st, cmd, kind, have, one); msg != "" {
			e.Say(msg, hint)
		}
		return // or it is the kind wanted, and the error is about something else
	}
	if len(names) == 0 {
		e.Say(fmt.Sprintf("No %s named %q.", one, name), fmt.Sprintf("You have no %s yet: %s.", one, addHint(cl, family, e.Wanted())))
		return
	}
	msg := fmt.Sprintf("No %s named %q.", one, name)
	if s := closest(name, names); s != "" {
		msg += " Did you mean " + s + "?"
	}
	list := names
	if len(list) > 10 {
		list = append(append([]string{}, list[:10]...), fmt.Sprintf("and %d more", len(names)-10))
	}
	e.Say(msg, fmt.Sprintf("Your %s: %s. See them all with komando list.", many, strings.Join(list, ", ")))
}

// wantedNames is what a not-found command works with, in words, and the
// names of that kind: a family's conns (db: databases), the kind of a
// host, conn or vpn command, else the kind the error says it looked for.
func wantedNames(st *store.State, wanted, family string) (one, many string, names []string) {
	hosts := func() {
		for _, h := range st.SortedHosts() {
			names = append(names, h.Name)
		}
	}
	conns := func(family string) {
		for _, c := range st.SortedConns() {
			if family == "" || inventory.ConnFamily(c) == family {
				names = append(names, c.Name)
			}
		}
	}
	vpns := func() {
		for _, v := range st.SortedVpns() {
			names = append(names, v.Name)
		}
	}
	if w, ok := familyWord[family]; ok {
		conns(family)
		return w[0], w[1], names
	}
	switch {
	case family == "host" || family != "conn" && family != "vpn" && wanted == "host":
		hosts()
		return "server", "servers", names
	case family == "conn" || family != "vpn" && wanted == "conn":
		conns("")
		return "conn", "conns", names
	case family == "vpn" || wanted == "vpn":
		vpns()
		return "VPN", "VPNs", names
	}
	hosts()
	conns("")
	vpns()
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return "server, conn or VPN", "servers, conns and VPNs", names
}

// otherKindSay explains a name that exists, but not as what the command
// wanted (one): "pg2 is a postgres conn, not a server." It says nothing
// ("", "") when the name is of the kind wanted.
func otherKindSay(st *store.State, cmd *cobra.Command, kind, name, one string) (msg, hint string) {
	what, use := "", ""
	switch kind {
	case "host":
		if one == "server" || one == "server, conn or VPN" {
			return "", ""
		}
		what, use = "a server", "use it with `komando host ssh exec` and the other server commands"
	case "conn":
		c := st.Conns[name]
		f := inventory.ConnFamily(c)
		if w, ok := familyWord[f]; one == "conn" || one == "server, conn or VPN" || ok && w[0] == one {
			return "", ""
		}
		what, use = "a "+c.Kind+" conn", "use it with `komando "+connCommand(c)+"`"
	case "vpn":
		if one == "VPN" || one == "server, conn or VPN" {
			return "", ""
		}
		what, use = "a VPN", "use it in a --via path, or with `komando vpn`"
	default:
		return "", ""
	}
	// `host ssh edit pg` for a conn: the same verb under the entry's own path
	if top := topCommand(cmd); cmd.HasParent() && entryFamilies[top] && top != kind {
		if words := sameVerbPath(cmd.Root(), st, kind, name, cmd.Name()); words != nil {
			use = "use `komando " + strings.Join(words, " ") + " " + name + "`"
		}
	}
	return fmt.Sprintf("%s is %s, not a %s.", name, what, one), strings.ToUpper(use[:1]) + use[1:] + "."
}

// entryFamilies are the top commands whose verbs act on an entry of the
// inventory: a server, a VPN or an entry of a type.
var entryFamilies = map[string]bool{"host": true, "vpn": true, "db": true, "cache": true, "queue": true,
	"storage": true, "cluster": true, "registry": true, "site": true}

// sameVerbPath is the command that does verb for the entry name of kind: a
// server's under its provider (host ssh edit), a VPN's under its kind, a
// conn's under its type and provider. nil when there is none.
func sameVerbPath(root *cobra.Command, st *store.State, kind, name, verb string) []string {
	words := []string{kind}
	switch kind {
	case "host":
		if h := st.Hosts[name]; h != nil {
			words = append(words, hostProvider(h))
		}
	case "vpn":
		if v := st.Vpns[name]; v != nil {
			words = append(words, v.Kind)
		}
	case "conn":
		if words = entryWords(st.Conns[name]); words == nil {
			return nil
		}
	}
	if verb == "rm" {
		verb = "remove"
	}
	path := append(slices.Clone(words), verb)
	if c, rest, err := root.Find(path); err == nil && len(rest) == 0 && c.Name() == verb {
		return path
	}
	return nil
}

// addHintProviders is the provider addHint names for a moved type of conns,
// as the empty-list hints of the prompter do (komando queue kafka add).
var addHintProviders = map[string]string{"database": "postgres", "cache": "redis", "queue": "kafka", "storage": "s3",
	"cluster": "kubernetes", "registry": "oci", "site": "web"}

// addHint says how to add the first of what a command works with. A person
// at a terminal can type the add command alone, which asks step by step.
func addHint(cl *call, family, wanted string) string {
	typ := typeWord(family)
	first := addHintProviders[typ] // the provider a moved type's add names
	if !slices.Contains(movedTypes, typ) {
		first = ""
	}
	conn := family != "host" && family != "vpn" && wanted == "conn"
	if cl.interactive() {
		cmd := "host ssh add"
		switch {
		case first != "":
			cmd = typ + " " + first + " add"
		case conn:
			cmd = "database postgres add"
		case family == "vpn" || wanted == "vpn":
			return "type `komando vpn KIND add`, with the kind in place of KIND: it asks step by step"
		}
		return "type `komando " + cmd + "`: it asks step by step"
	}
	switch {
	case first != "":
		return "add one with `komando " + typ + " " + first + " add NAME URL` (`komando " + typ + " --help` lists its providers)"
	case conn:
		return "add one with its type's add, such as `komando database postgres add NAME URL` (`komando --help` lists the types)"
	case family == "vpn" || wanted == "vpn":
		return "add one with `komando vpn KIND add NAME` (`komando vpn --help` lists the kinds)"
	}
	return "add one with `komando host ssh add NAME user@address`, or bring in ~/.ssh/config with `komando import ssh-config`"
}

// fillHint puts the target into the commands a hint names with a
// placeholder: drivers and helpers that do not know the conn's name write
// `komando test TARGET` or `komando host ssh exec TARGET`, and the next
// step should be one to copy (S-8.7). target is the command's first
// argument. TARGET is filled with a server or conn, SERVER only with a
// server, CONN only with a conn, and NAME only in a command of the
// target's own noun (`komando host ssh edit NAME` with a server), so `vpn KIND start
// corp` never turns into `komando host ssh exec corp`. `komando test TARGET` takes
// any of them or a VPN. An entry's path written without the entry (`komando TYPE
// PROVIDER show NAME`, entryCmd) gets the conn's type and provider.
func fillHint(e *out.Error, target string) {
	if e.Hint == "" || !strings.Contains(e.Hint, "`komando ") {
		return
	}
	if target == "" || !placeholder.MatchString(e.Hint) && !entryPlaceholder.MatchString(e.Hint) {
		return // nothing to fill: no need to read the inventory
	}
	st, err := loadState()
	if err != nil {
		return
	}
	kind, name, ok := st.FindName(target)
	if !ok {
		return
	}
	e.Hint = hintCmd.ReplaceAllStringFunc(e.Hint, func(c string) string {
		words := strings.Fields(strings.Trim(c, "`"))
		noun := ""
		if len(words) > 1 {
			noun = words[1]
		}
		// a type moved to the table names its conns NAME, its provider
		// PROVIDER or KIND; only the conn's own type (credential moved too,
		// and its NAME is a credential's)
		typed := false
		if ew := entryWords(st.Conns[name]); kind == "conn" && ew != nil {
			if noun == "TYPE" {
				c, noun = "`komando "+ew[0]+strings.TrimPrefix(c, "`komando TYPE"), ew[0]
			}
			if noun == ew[0] && slices.Contains(movedTypes, noun) {
				typed = true
				if len(words) > 2 && (words[2] == "KIND" || words[2] == "PROVIDER") {
					c = strings.Replace(c, " "+words[2], " "+ew[1], 1)
				}
			}
		}
		return placeholder.ReplaceAllStringFunc(c, func(p string) string {
			word := strings.TrimSpace(p)
			switch {
			case word == "CONN" && kind != "conn",
				word == "SERVER" && kind != "host",
				word == "TARGET" && kind == "vpn" && noun != "test",
				word == "NAME" && noun != kind && noun != "test" && !typed:
				return p
			}
			return p[:len(p)-len(word)] + name
		})
	})
}

var (
	hintCmd     = regexp.MustCompile("`komando [^`]*`")
	placeholder = regexp.MustCompile(`(\s)(?:TARGET|SERVER|CONN|NAME)\b`)
	// entryPlaceholder is the type or provider of an entry's path
	entryPlaceholder = regexp.MustCompile("`komando (?:TYPE|[a-z]+ (?:KIND|PROVIDER))\\b")
)

// textNote prints one line for a person after a command's output (text
// mode only, on stderr): JSON output and pipes stay the same.
func textNote(cl *call, format string, a ...any) {
	if cl.out.Format != "text" {
		return
	}
	fmt.Fprintln(cl.out.Err, out.SafeText(cl.out.Redact(fmt.Sprintf(format, a...))))
}
