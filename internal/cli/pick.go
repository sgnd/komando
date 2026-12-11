package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// The lists a question picks from (servers, conns, VPNs, each with a short
// detail), and how komando shows and runs a command line it built, for
// the questions of a typed command.

// pickRow is one line a person can choose.
type pickRow struct {
	label, detail string
	value         string // what choosing it gives back (an action or a name)
}

// pickNames is the names a list may offer, sorted. A name the inventory
// would not accept today (a hand-edited state file, or "all" from before it
// was refused) is left out: the answer goes in as an argument, where
// one starting with - would be read as a flag and "all" would pick
// everything.
func pickNames[T any](m map[string]T, kind string) []string {
	var names []string
	for n := range m {
		if inventory.ValidName(kind, n) == nil {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

func pickHostRows(st *store.State) []pickRow {
	var rows []pickRow
	for _, n := range pickNames(st.Hosts, "host") {
		rows = append(rows, pickRow{label: n, detail: pickHostDetail(st, st.Hosts[n]), value: n})
	}
	return rows
}

// pickViaHosts are the servers a service or another server can be reached
// through: a WinRM server carries commands only, no tunnel (sshx/winrm.go),
// so it is never offered as a way there.
func pickViaHosts(st *store.State) []string {
	return slices.DeleteFunc(pickNames(st.Hosts, "host"), func(n string) bool { return st.Hosts[n].WinRM() })
}

// pickConnRows is the conns of one family ("db"), or all with "".
func pickConnRows(st *store.State, family string) []pickRow {
	var rows []pickRow
	for _, n := range pickNames(st.Conns, "conn") {
		c := st.Conns[n]
		if family != "" && inventory.ConnFamily(c) != family {
			continue
		}
		rows = append(rows, pickRow{label: n, detail: pickConnDetail(st, c), value: n})
	}
	return rows
}

func pickVpnRows(st *store.State) []pickRow {
	var rows []pickRow
	for _, n := range pickNames(st.Vpns, "vpn") {
		v := st.Vpns[n]
		parts := []string{"vpn " + v.Kind}
		if pickVpnUp(st, n) {
			parts = []string{"connected", "vpn " + v.Kind}
		}
		if w := vpnWhere(v); w != "-" {
			parts = append(parts, w)
		}
		rows = append(rows, pickRow{label: n, detail: pickDetail(parts, v.Groups, v.Tags), value: n})
	}
	return rows
}

// pickHostDetail is whether the server is protected (first, so it is the
// last of the details a narrow screen cuts off), user@address[:port], the
// way there and its groups and tags.
func pickHostDetail(st *store.State, h *store.Host) string {
	addr := h.Address
	if h.User != "" {
		addr = h.User + "@" + addr
	}
	if h.Port != 0 && h.Port != 22 {
		addr += fmt.Sprintf(":%d", h.Port)
	}
	var parts []string
	if pickProtectedHost(st, h) {
		parts = append(parts, "protected")
	}
	parts = append(parts, addr)
	if h.Via != "" {
		parts = append(parts, "via "+h.Via)
	}
	return pickDetail(parts, h.Groups, h.Tags)
}

// pickConnDetail is protected, kind and where, as `komando list` shows
// them: never the URL itself, which may hold a user or a password.
func pickConnDetail(st *store.State, c *store.Conn) string {
	var parts []string
	if pickProtectedConn(st, c) {
		parts = append(parts, "protected")
	}
	parts = append(parts, c.Kind)
	if t, err := driver.Parse(c.URL); err == nil {
		parts = append(parts, t.Where())
	}
	if c.Via != "" {
		parts = append(parts, "via "+c.Via)
	}
	return pickDetail(parts, c.Groups, c.Tags)
}

// pickProtectedHost is protectedHost without asking DNS: the server's own
// mark, or a protected server at the same address and port, written the
// same way. protectedHost also looks names up (2s at most each), and the
// list must draw at once; the question before the command still checks
// everything.
func pickProtectedHost(st *store.State, h *store.Host) bool {
	if h.Protected {
		return true
	}
	for _, o := range st.Hosts {
		if o.Protected && o.EffectivePort() == h.EffectivePort() && sameHostName(o.Address, h.Address) {
			return true
		}
	}
	return false
}

// pickProtectedConn is protectedConn the same way: the conn's own mark, or
// a protected conn of the same family at the same address (or file, or
// bucket), written the same way.
func pickProtectedConn(st *store.State, c *store.Conn) bool {
	key := func(c *store.Conn) string {
		t, err := driver.Parse(c.URL)
		switch {
		case err != nil:
			return ""
		case t.Kind.File:
			return "file " + t.Path
		case t.Bucket != "":
			return "bucket " + normHostPort(t.Address) + "/" + t.Bucket
		}
		return t.Kind.Family + " " + normHostPort(t.Address)
	}
	if c.Protected {
		return true
	}
	k := key(c)
	for _, o := range st.Conns {
		if o.Protected && k != "" && key(o) == k {
			return true
		}
	}
	// an SFTP conn is an SSH server: protected when a protected host is it
	h := sftpHost(c)
	return h != nil && pickProtectedHost(st, h)
}

// pickDetail adds groups and tags, and cleans it all for the screen.
func pickDetail(parts, groups, tags []string) string {
	for _, g := range groups {
		parts = append(parts, "@"+g)
	}
	parts = append(parts, tags...)
	return term.CleanText(strings.Join(parts, "  "))
}

// pickRunOne runs one komando command on this terminal: its exit code, -1
// when a signal ended it.
func pickRunOne(cl *call, self string, args []string) (int, error) {
	err := pickRun(pickCommand(cl, self, args))
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee):
		return ee.ExitCode(), nil
	}
	return 0, err
}

// pickRun runs a command pickCommand made and waits for it. While it runs,
// a Ctrl-C is the command's own: the terminal sends it to both, the command
// stops, and komando goes on (it says what is left, or goes back to the
// menu) instead of ending with it.
func pickRun(c *exec.Cmd) error {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	defer signal.Stop(ch)
	return c.Run()
}

// pickCommandLine is args as a person would type them: a word a shell
// would read differently is quoted, so the line can be copied.
func pickCommandLine(args []string) string {
	words := make([]string, len(args))
	for i, a := range args {
		words[i] = a
		safe := a != "" && !strings.ContainsFunc(a, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./_-", r))
		})
		if !safe {
			words[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return term.CleanText(strings.Join(words, " "))
}

// pickCommandLineHome is pickCommandLine for a line shown to a person while
// it runs: the person's home folder is written as ~ in a path word (`--identity=/Users/me/key`
// is `--identity=~/key`), which komando reads as the home folder again. Only
// the picture changes; the words that run are the ones given.
func pickCommandLineHome(args []string) string {
	home, err := os.UserHomeDir()
	if err != nil || len(home) < 2 {
		return pickCommandLine(args)
	}
	words := make([]string, len(args))
	for i, a := range args {
		words[i] = pickCommandLine([]string{a})
		if words[i] == a { // a word that needs no quotes: a path does not
			words[i] = homeAsTilde(a, home)
		}
	}
	return term.CleanText(strings.Join(words, " "))
}

// homeAsTilde is w with a leading home folder written as ~, also after the = of an option.
func homeAsTilde(w, home string) string {
	if i := strings.Index(w, "="); strings.HasPrefix(w, "--") && i > 0 {
		return w[:i+1] + homeAsTilde(w[i+1:], home)
	}
	if w == home {
		return "~"
	}
	if rest, ok := strings.CutPrefix(w, home+"/"); ok {
		return "~/" + rest
	}
	return w
}

// pickCommand is a komando command a question runs, on this terminal. It
// is not tied to a context: Ctrl-C stops the command, not komando. Its
// environment is komando's own (vault.SelfEnv): komando took
// KOMANDO_VAULT_PASS out of its environment when it started, and the
// command needs it to open a passphrase vault, as it would when typed. The
// command takes it out again before it starts anything else.
func pickCommand(cl *call, self string, args []string) *exec.Cmd {
	c := exec.Command(self, args...)
	c.Env = vault.SelfEnv()
	c.Stdin, c.Stdout, c.Stderr = cl.stdin, cl.out.W, cl.out.Err
	return c
}

// pickVpnUp: komando keeps a session of this VPN up. The process is checked
// by its pid only, as `komando status --short` does: the list must draw at once.
func pickVpnUp(st *store.State, name string) bool {
	s := st.Sessions[name]
	return s != nil && netx.Alive(s.PID)
}

// pickWrap cuts text into lines of at most width columns, between words.
func pickWrap(text string, width int) []string {
	var lines []string
	line := ""
	for _, w := range strings.Fields(text) {
		if line != "" && term.DisplayWidth(line)+1+term.DisplayWidth(w) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += w
	}
	return append(lines, line)
}

// scopeChoices keeps the saved entries a list offers to the ones of the
// command's own provider: under `database mysql query` a PostgreSQL
// database is not offered, under `host winrm exec` an SSH server is not.
// Groups and "all" stay (a verb acts once per provider and skips the
// others), and so does what is not the command's own type (the server a
// database is reached through).
func scopeChoices(key string, qs []formQ) {
	w := strings.Fields(key)
	if len(w) < 3 || !slices.Contains(scopedTypes, w[0]) {
		return
	}
	typ, prov := w[0], w[1]
	for i := range qs {
		if qs[i].choices == nil {
			continue
		}
		pick := qs[i].choices
		qs[i].choices = func(st *store.State, a formAnswers) []pickRow {
			return slices.DeleteFunc(pick(st, a), func(r pickRow) bool { return !entryInScope(st, typ, prov, r.value) })
		}
	}
}

// scopedTypes are the types whose providers a path names.
var scopedTypes = []string{"host", "database", "cache", "queue", "storage", "cluster", "registry", "site", "vpn"}

// entryInScope: name is not a saved entry of type typ that belongs to
// another provider than prov.
func entryInScope(st *store.State, typ, prov, name string) bool {
	if st == nil {
		return true
	}
	switch typ {
	case "host":
		if h, ok := st.Hosts[name]; ok {
			return h.WinRM() == (prov == "winrm")
		}
	case "vpn":
		if v, ok := st.Vpns[name]; ok {
			return v.Kind == prov
		}
	default:
		if c, ok := st.Conns[name]; ok {
			if ew := entryWords(c); len(ew) == 2 && ew[0] == typ {
				return ew[1] == prov
			}
		}
	}
	return true
}

// What a pick of saved things says when nothing is saved (UX pass 1, item
// 2): one line, and the command that adds one. The interactive mode shows it
// in place of a list with no row, or with only all (screenEmpty).

// emptyFamily is one kind of saved thing: its name in the line ("servers"),
// its type in the command words, and the command that adds one when the
// command taking it does not name a provider ("" type: any of them).
type emptyFamily struct {
	noun string
	typ  string   // the type word of the commands of this kind (host, database ...)
	add  []string // the add command to offer when the path names no provider; nil: none
}

// emptyFamilies is by pick (formPickRows). A pick with no entry here is no
// family of saved things (a group, a tunnel, a setting): nothing is said for it.
var emptyFamilies = map[string]emptyFamily{
	"server":   {"servers", "host", []string{"host", "ssh", "add"}},
	"host":     {"servers", "host", []string{"host", "ssh", "add"}},
	"files":    {"servers", "host", []string{"host", "ssh", "add"}},
	"target":   {"", "", []string{"host", "ssh", "add"}},
	"conn":     {"services", "", nil},
	"db":       {"databases", "database", nil},
	"cache":    {"caches", "cache", nil},
	"queue":    {"queues", "queue", nil},
	"storage":  {"buckets or file servers", "storage", nil},
	"cluster":  {"clusters", "cluster", nil},
	"registry": {"registries", "registry", nil},
	"site":     {"sites", "site", nil},
	"vpn":      {"VPNs", "vpn", nil},
	"secret":   {"passwords", "credential", []string{"credential", "password", "add"}},
	"key":      {"keys", "credential", []string{"credential", "key", "add"}},
}

// emptyOffer is what the argument asking for pick says when nothing of its
// kind is saved: the line, and the add command to open (nil: none to offer).
// The command taking the argument names the provider when it can (database
// postgres query adds with database postgres add).
func emptyOffer(pick string, leaf capability.Leaf) (text string, add []string, ok bool) {
	fam, ok := emptyFamilies[pick]
	if !ok {
		return "", nil, false
	}
	add = fam.add
	if p := leaf.Key.Path(); fam.typ != "" && len(p) >= 2 && p[0] == fam.typ {
		if l, found := leafAt(append(slices.Clone(p[:2]), "add")); found && l.State == capability.Built {
			add = l.Key.Path()
		}
	}
	switch {
	case fam.noun == "" && add != nil: // a target: any of them
		return "Nothing saved yet. Enter adds a server (komando " + strings.Join(add, " ") + ").", add, true
	case add != nil:
		return "No " + fam.noun + " yet. Enter adds one (komando " + strings.Join(add, " ") + ").", add, true
	}
	return "No " + fam.noun + " yet. Save one first, with its add command (komando " + fam.typ + " PROVIDER add).", nil, true
}

// formLeaveRow gives a flag or an argument that may stay empty and is
// picked from a list, with no default, a first row for no answer, so Enter
// on it chooses nothing: "Leave it as it is" for a flag of an edit, with
// what the entry has now beside it, "None" for other flags, "Leave it
// empty" for an argument. Without it Enter took the first saved key
// and the first server, and an edit applied them. A switch that keeps its
// value (keep) has that row already and gets what it is now beside it. A
// list of saved things with nothing in it that takes no typed answer is not
// asked.
func formLeaveRow(q formQ, edit bool) formQ {
	name, isFlag := strings.CutPrefix(q.key, "flag:")
	if !isFlag && !strings.HasPrefix(q.key, "arg") || !q.optional || q.choices == nil || q.def != nil {
		return q
	}
	rows := q.choices
	q.choices = func(st *store.State, a formAnswers) []pickRow {
		list := rows(st, a)
		now := ""
		if edit {
			now = formNow(st, a["arg0"], name)
		}
		if i := slices.IndexFunc(list, func(r pickRow) bool { return r.value == "" }); i >= 0 {
			if now != "" && list[i].detail == "" {
				list = slices.Clone(list)
				list[i].detail = now
			}
			return list
		}
		leave := pickRow{label: "None", value: ""}
		if !isFlag { // an argument left out: the command says what it then does (list: everything)
			leave.label = "Leave it empty"
		}
		if edit && isFlag {
			leave = pickRow{label: "Leave it as it is", detail: now, value: ""}
		}
		return append([]pickRow{leave}, list...)
	}
	if !q.free && q.pick != "" { // a list of saved things can be empty; a fixed list never is
		when := q.when
		q.when = func(st *store.State) bool { return (when == nil || when(st)) && len(rows(st, formAnswers{})) > 0 }
	}
	return q
}

// formNow says what the one saved server or service name has now for the
// flag an edit asks, as "now: ..."; "" when name is not one of them or the
// flag is not one this knows.
func formNow(st *store.State, name, flag string) string {
	if st == nil || name == "" {
		return ""
	}
	var via, login string
	var groups []string
	var protected bool
	switch {
	case st.Hosts[name] != nil:
		h := st.Hosts[name]
		via, groups, protected = h.Via, h.Groups, h.Protected
		switch {
		case h.Key != "":
			login = "the komando key " + h.Key
		case h.Identity != "":
			login = "the key file " + h.Identity
		case h.PasswordRef != "":
			login = "a saved password"
		case h.AskLogin():
			login = "a password typed each time"
		default:
			login = "your SSH key"
		}
	case st.Conns[name] != nil:
		c := st.Conns[name]
		via, groups, protected = c.Via, c.Groups, c.Protected
	default:
		return ""
	}
	switch flag {
	case "via":
		if via == "" {
			return "now: reached directly"
		}
		return "now: through " + via
	case "key":
		if login != "" {
			return "now: logs in with " + login
		}
	case "add-group":
		if len(groups) == 0 {
			return "now: in no group"
		}
		return "now: in " + strings.Join(groups, ", ")
	case "protected":
		if protected {
			return "now: yes"
		}
		return "now: no"
	}
	return ""
}
