package cli

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// Every command as questions: a person at a terminal who types a command
// with something missing is asked for it (prompter_fill.go), its arguments
// first (a server, a database ... picked from a list) and the flags it
// needs. The questions come from the command itself (its Use line and its
// flags), so a new command or flag shows up here on its own; a formHint
// makes one read better (its help on ?, its list, what it needs).

// formHint makes one command's questions read well.
type formHint struct {
	args  []formArg  // by position; a missing one is a typed answer named from Use
	flags []formFlag // asked in this order; every other flag waits under More options
	hide  []string   // flags never offered here, besides formNeverFlags
	// form is a hand-made form used instead (a server, a conn type, a VPN)
	form func(cl *call) []formGroup
	// skip: nobody is ever asked its questions (ssh-gate: sshd runs it)
	skip bool
	// next are the commands that usually follow, {} the first argument:
	// shown on stderr as Next: after it ends well for a person at a terminal
	next []string
	// says: the command only says it cannot do what it is named for (host
	// winrm shell): a person at a terminal is told this and nothing is asked
	says string
}

// formArg is how one argument is asked.
type formArg struct {
	ask, help, example, def string
	label                   string // its short name on the review; "" takes it from Use
	// pick is the list it is picked from: server (one server), host
	// (servers, groups, all), target, conn, db, cache, storage, cluster,
	// queue, registry, vpn, key, group, tunnel, secret; "" typed
	pick    string
	free    bool     // with pick: something not in the list may be typed (tag:prod)
	local   bool     // a path on this computer: ~/ is your home folder
	choices []string // the values it takes, when they are few
	// show asks it only while it says true, from the answers so far
	// (keys: arg0, arg1 ... and flag:NAME)
	show func(a formAnswers) bool
	// need: an optional argument a command typed without it is asked for
	// at a person's terminal while this says true (db query's SQL, unless
	// --file gives it)
	need func(a formAnswers) bool
	// taken: the name is a NEW one, typed (no list of the old ones); a name
	// already in use of this kind ("secret") is refused as taken
	taken string
	// required: asked at a person's terminal although its Use line marks it
	// optional, and not answered with nothing (a move's destination)
	required bool
}

// formFlag is how one flag is asked, when it is asked before More options.
type formFlag struct {
	name, ask, help, example, def string
	required                      bool
	choices                       []string                 // the values it takes, when they are few
	pick                          string                   // as formArg.pick
	show                          func(a formAnswers) bool // as formArg.show
	local                         bool                     // as formArg.local
	empty                         bool                     // an empty answer is sent (--new= removes the text)
	// keep makes a switch three-way for edits: leave it, Yes, or No
	// (--name=false), since No alone would change nothing
	keep bool
	// need, as formArg.need: asked at a person's terminal, when missing,
	// while it says true (required asks it always)
	need func(a formAnswers) bool
}

// formHints is keyed by the command path without "komando " (db query).
var formHints = map[string]formHint{}

// addFormHints registers hints; a path given twice is a mistake. An entry
// with only next (an area's Next: lines) joins the questions given for
// the same path elsewhere, in either order, unless both give next.
func addFormHints(m map[string]formHint) {
	for k, v := range m {
		if old, dup := formHints[k]; dup {
			switch {
			case nextOnly(v) && len(old.next) == 0:
				old.next = v.next
				v = old
			case nextOnly(old) && len(v.next) == 0:
				v.next = old.next
			default:
				panic("form hint twice: " + k)
			}
		}
		formHints[k] = v
	}
}

// winrmVerbs are the verbs of `host ssh VERB` that `host winrm VERB` has too.
var winrmVerbs = []string{"add", "edit", "list", "remove", "rename", "show", "test", "exec", "shell"}

// winrmLacks are the flags of `host ssh VERB` that a WinRM server has no use for:
// no sudo, no ssh key.
var winrmLacks = []string{"sudo", "key"}

// withWinRM is m and, for each hint of a verb that both host providers have,
// the same hint for `host winrm VERB`.
func withWinRM(m map[string]formHint) map[string]formHint {
	all := maps.Clone(m)
	for _, v := range winrmVerbs {
		if h, ok := m["host ssh "+v]; ok {
			h.flags = slices.DeleteFunc(slices.Clone(h.flags), func(f formFlag) bool { return slices.Contains(winrmLacks, f.name) })
			all["host winrm "+v] = winrmWording(v, h)
		}
	}
	return all
}

// winrmWording words the questions of a `host ssh VERB` hint for a WinRM
// server: PowerShell where it says a shell command, the WinRM port where it
// says the SSH port.
func winrmWording(verb string, h formHint) formHint {
	h.args, h.flags = slices.Clone(h.args), slices.Clone(h.flags)
	switch verb {
	case "exec":
		if len(h.args) > 1 {
			h.args[1].example = "Get-PSDrive C"
			h.args[1].help = "Type it as you would in PowerShell on the server itself, pipes and all. Leave it empty to run a script file from this computer instead."
		}
		for i, f := range h.flags {
			if f.name == "read-only" {
				h.flags[i].help = "Not sure? Say no. Yes is only for commands that read, like Get-Date or Get-Service."
			}
		}
	case "shell":
		h.says = "A Windows server has no interactive shell over WinRM. Run a command with `komando host winrm exec NAME -- COMMAND`, or turn on OpenSSH on the server and use `komando host ssh shell NAME`."
	case "edit":
		for i, f := range h.flags {
			if f.name == "port" {
				h.flags[i].ask, h.flags[i].example = "New WinRM port?", "5986"
				h.flags[i].help = "Usually 5986 (HTTPS) or 5985 (HTTP). Leave empty to keep it."
			}
		}
	}
	return h
}

// nextOnly: h gives Next: lines and nothing else.
func nextOnly(h formHint) bool {
	return len(h.next) > 0 && h.args == nil && h.flags == nil && h.hide == nil &&
		h.form == nil && !h.skip
}

// formNeverFlags are never asked or added by a question. A person approves what needs
// a yes when the command asks (or in its window); output is for scripts.
var formNeverFlags = []string{"help", "yes", "allow-dangerous", "reveal", "output", "dry-run"}

// formUseArg is one argument of a Use line: "[SQL]" is optional, "NAME..."
// takes several, "[--]" puts -- before the rest.
type formUseArg struct {
	name           string
	optional, many bool
	dashes         bool // -- comes before this one
}

// formUseArgs reads the arguments from a Use line. A flag in it is skipped
// with its value ("--old TEXT"); a choice of flags in parentheses ends it.
func formUseArgs(use string, flags *pflag.FlagSet) []formUseArg {
	f := strings.Fields(use)
	var out []formUseArg
	dashes, skip, optRest := false, false, false
	for _, w := range f[min(1, len(f)):] {
		switch {
		case skip:
			skip = false
			continue
		case w == "|":
			continue
		case w == "[--]" || w == "--":
			dashes = true
			continue
		case w == "[--": // [-- COMMAND...]: an optional rest after --
			dashes, optRest = true, true
			continue
		case w == "[flags]" || strings.HasPrefix(w, "("):
			return out
		case strings.HasPrefix(w, "-") || strings.HasPrefix(w, "[-"):
			name := strings.TrimLeft(strings.Trim(w, "[]"), "-")
			fl := (*pflag.Flag)(nil)
			if flags != nil {
				fl = flags.Lookup(name)
				if fl == nil && len(name) == 1 {
					fl = flags.ShorthandLookup(name)
				}
			}
			skip = fl == nil || fl.Value.Type() != "bool"
			continue
		}
		a := formUseArg{optional: strings.HasPrefix(w, "[") && strings.HasSuffix(w, "]") && balanced(w[1:len(w)-1]) || optRest, dashes: dashes}
		if a.optional && strings.HasPrefix(w, "[") {
			w = w[1 : len(w)-1]
		}
		a.many = strings.HasSuffix(strings.TrimRight(w, "]"), "...")
		// the word without its optional parts: [USER@]ADDRESS[:PORT] is ADDRESS
		a.name = optionalPart.ReplaceAllString(strings.ReplaceAll(w, "...", ""), "")
		if i := strings.IndexAny(a.name, "[|"); i > 0 {
			a.name = a.name[:i]
		}
		a.name = strings.Trim(a.name, "[]") // the ] of an optional rest after --
		out = append(out, a)
	}
	return out
}

// optionalPart is an optional piece inside a Use word ([USER@], [:PORT]).
var optionalPart = regexp.MustCompile(`\[[^\[\]]*\]`)

// balanced: s opens and closes its brackets in order.
func balanced(s string) bool {
	n := 0
	for _, r := range s {
		switch r {
		case '[':
			n++
		case ']':
			if n--; n < 0 {
				return false
			}
		}
	}
	return n == 0
}

// takenNames are the names in use of a kind: "secret", the saved credentials.
func takenNames(_ *store.State, kind string) []string {
	if kind == "secret" {
		return secretNames()
	}
	return nil
}

// formArgPick is the list an argument is picked from when no hint says.
func formArgPick(name string) (string, bool) {
	switch name {
	case "TARGET":
		return "target", true
	case "SERVER":
		return "server", false
	case "CONN":
		return "conn", false
	case "VPN":
		return "vpn", false
	case "GROUP":
		return "group", true
	case "TUNNEL":
		return "tunnel", true
	}
	return "", false
}

// formPickRows is what a picker offers.
func formPickRows(st *store.State, pick string) []pickRow {
	var rows []pickRow
	switch pick {
	case "server":
		rows = pickHostRows(st)
	case "files": // where files go: servers, groups, all, file storage
		rows = append(formPickRows(st, "host"), pickConnRows(st, "storage")...)
	case "host", "target":
		rows = pickHostRows(st)
		if pick == "target" {
			rows = append(append(rows, pickConnRows(st, "")...), pickVpnRows(st)...)
		}
		gl := allGroups(st)
		for _, g := range slices.Sorted(maps.Keys(gl.Groups)) {
			rows = append(rows, pickRow{label: "@" + g, detail: "group: " + strings.Join(gl.Groups[g], ", "), value: "@" + g})
		}
		rows = append(rows, pickRow{label: "all", detail: "everything komando knows", value: "all"})
	case "conn":
		rows = pickConnRows(st, "")
	case "db", "cache", "queue", "storage", "cluster", "registry":
		rows = pickConnRows(st, pick)
	case "vpn":
		rows = pickVpnRows(st)
	case "group":
		for _, g := range slices.Sorted(maps.Keys(allGroups(st).Groups)) {
			rows = append(rows, pickRow{label: g, value: g})
		}
	case "key":
		for _, n := range pickNames(st.Keys, "key") {
			rows = append(rows, pickRow{label: n, value: n})
		}
	case "tunnel":
		for _, n := range slices.Sorted(maps.Keys(st.Tunnels)) {
			rows = append(rows, pickRow{label: n, value: n})
		}
	case "secret": // names only: the vault is not opened
		for _, n := range secretNames() {
			rows = append(rows, pickRow{label: n, value: n})
		}
	case "recipe": // saved commands
		for _, n := range slices.Sorted(maps.Keys(st.Snippets)) {
			rows = append(rows, pickRow{label: n, value: n})
		}
	case "via": // what a server or service is reached through
		for _, r := range pickHostRows(st) {
			if !st.Hosts[r.value].WinRM() { // WinRM carries commands only, no tunnel
				rows = append(rows, r)
			}
		}
		rows = append(rows, pickVpnRows(st)...)
	case "setting":
		for _, n := range settingKeys() {
			rows = append(rows, pickRow{label: n, value: n})
		}
	}
	return rows
}

// formWords is a Use name as a person reads it: SQL stays, TARGET is
// "Target", SRC_CONN:IMAGE is "Src conn image".
func formWords(name string) string {
	name = strings.Trim(strings.NewReplacer("[", "", "]", "", ":", " ", "_", " ").Replace(name), " ")
	if slices.Contains(formAcronyms, name) {
		return name
	}
	n := strings.ToLower(strings.Join(strings.Fields(name), " "))
	if n == "" {
		return name
	}
	return strings.ToUpper(n[:1]) + n[1:]
}

// formAcronyms stay in capitals as labels.
var formAcronyms = []string{"SQL", "URL", "PID", "TTL", "ID", "IP", "CSV", "DNS", "OS"}

// formCmdSpec makes the questions for one command.
func formCmdSpec(cmd *cobra.Command) formSpec {
	key := commandKey(cmd)
	h, _ := hintOf(key)
	sp := formSpec{title: cmd.Short}
	uses := formUseArgs(cmd.Use, cmd.Flags())
	for i, u := range uses {
		q := formArgQ(i, u, h)
		// TARGET says which kinds it picks, and offers only those (C-A04)
		if kinds := targetKinds(cmd); u.name == "TARGET" && kinds != "" {
			if i >= len(h.args) || h.args[i].label == "" {
				q.label = "Target (" + kinds + ")"
			}
			if i >= len(h.args) || h.args[i].pick == "" && h.args[i].ask == "" {
				pick := targetPick(kinds)
				q.choices = func(st *store.State, _ formAnswers) []pickRow { return formPickRows(st, pick) }
				q.pick = pick
			}
		}
		sp.qs = append(sp.qs, q)
	}
	asked := map[string]bool{}
	for _, ff := range h.flags {
		if slices.Contains(formNeverFlags, ff.name) {
			continue // a hint never brings in --yes, --allow-dangerous or --reveal
		}
		if f := cmd.Flags().Lookup(ff.name); f != nil {
			u, ok := providerUsage(key, f.Name, f.Usage)
			if !ok {
				asked[ff.name] = true // another provider's option: not asked
				continue
			}
			sp.qs = append(sp.qs, formFlagQ(withUsage(f, u), ff, false))
			asked[ff.name] = true
		}
	}
	globals := cmd.Root().PersistentFlags()
	cmd.Flags().VisitAll(func(f *pflag.Flag) { // its own flags and a parent's (docker --sudo)
		if asked[f.Name] || f.Hidden || slices.Contains(formNeverFlags, f.Name) ||
			slices.Contains(h.hide, f.Name) || globals.Lookup(f.Name) != nil {
			return
		}
		u, ok := providerUsage(key, f.Name, f.Usage)
		if !ok {
			return
		}
		sp.qs = append(sp.qs, formFlagQ(withUsage(f, u), formFlag{name: f.Name}, true))
	})
	sp.build = func(_ *store.State, a formAnswers) [][]string { return [][]string{formCmdArgs(cmd, uses, h, a)} }
	scopeChoices(commandKey(cmd), sp.qs)
	for i := range sp.qs {
		sp.qs[i] = formLeaveRow(sp.qs[i], cmd.Name() == "edit")
	}
	return sp
}

// formLeaveRow gives a flag or an argument that may stay empty and is
// picked from a list, with no default, a first row for no answer, so Enter
// on it chooses nothing: "Leave it as it is" for a flag of an edit, with
// what the entry has now beside it, "None" for other flags, "Leave it
// empty" for an argument. Without it Enter took the first saved key
// and the first server, and an edit applied them. A switch that keeps its
// value (keep) has that row already and gets what it is now beside it. A
// list with nothing to pick that takes no typed answer is not asked.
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
	if !q.free {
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

// formArgQ is the question for argument i.
func formArgQ(i int, u formUseArg, h formHint) formQ {
	var ah formArg
	if i < len(h.args) {
		ah = h.args[i]
	}
	if ah.pick == "" && ah.ask == "" {
		ah.pick, ah.free = formArgPick(u.name)
	}
	q := formQ{key: "arg" + strconv.Itoa(i), label: cmp.Or(ah.label, formWords(u.name)), optional: u.optional && !ah.required,
		ask: ah.ask, help: ah.help, example: ah.example, bare: ah.ask == "", autoLabel: ah.label == ""}
	if q.ask == "" {
		q.ask = formWords(u.name) + "?"
		if u.many {
			q.ask = formWords(u.name) + "? (several: separate them with spaces)"
		}
	}
	if ah.def != "" {
		def := ah.def
		q.def = func(*store.State, formAnswers) string { return def }
	}
	if ah.pick != "" {
		pick := ah.pick
		q.choices = func(st *store.State, _ formAnswers) []pickRow { return formPickRows(st, pick) }
		q.pick, q.free = pick, ah.free || u.many
	}
	if len(ah.choices) > 0 {
		q.choices = formValueRows(ah.choices)
	}
	q.show = ah.show
	if !u.dashes { // a word starting with - would be read as a flag
		many := u.many
		q.check = func(_ *store.State, _ formAnswers, v string) string {
			words := []string{strings.TrimSpace(v)}
			if many {
				words = formSplitWords(v)
			}
			for _, w := range words {
				if strings.HasPrefix(w, "-") {
					return "an answer here cannot start with -"
				}
			}
			return ""
		}
	}
	if ah.taken != "" {
		kind, base := ah.taken, q.check
		q.choices, q.free = nil, false
		q.check = func(st *store.State, a formAnswers, v string) string {
			if base != nil {
				if p := base(st, a, v); p != "" {
					return p
				}
			}
			if names := takenNames(st, kind); slices.Contains(names, strings.TrimSpace(v)) {
				return "taken: " + strings.TrimSpace(v) + " is in use already (in use: " + strings.Join(names, ", ") + "); type another name"
			}
			return ""
		}
	}
	return q
}

// formFlagQ is the question for one flag: yes or no for a switch, a line to
// type (or a list of its values) for the rest, checked as the flag would.
func formFlagQ(f *pflag.Flag, ff formFlag, advanced bool) formQ {
	q := formQ{key: "flag:" + f.Name, label: "--" + f.Name, advanced: advanced, optional: !ff.required || ff.empty,
		ask: ff.ask, help: ff.help, example: ff.example, bare: ff.ask == "", usage: f.Usage, autoLabel: true}
	if q.ask == "" {
		q.ask = formSentence(f.Usage)
	} else if q.help == "" && f.Usage != "" {
		q.help = formSentence(f.Usage)
	}
	def := ff.def
	if def == "" && f.DefValue != "" && f.DefValue != "[]" && f.DefValue != "0" && f.DefValue != "0s" && f.DefValue != "-1" {
		def = f.DefValue
	}
	switch {
	case f.Value.Type() == "bool" && ff.keep:
		def, q.optional = "", true
		q.choices = func(*store.State, formAnswers) []pickRow {
			return []pickRow{{label: "Leave it as it is", value: ""}, {label: "Yes", value: "true"}, {label: "No", value: "false"}}
		}
	case f.Value.Type() == "bool":
		if def == "" {
			def = "false"
		}
		q.optional = false // a switch is always yes or no
		q.choices = func(*store.State, formAnswers) []pickRow {
			return []pickRow{{label: "No", value: "false"}, {label: "Yes", value: "true"}}
		}
	case len(ff.choices) > 0:
		q.choices = formValueRows(ff.choices)
	case ff.pick != "" || formFlagPick[f.Name] != "" && f.Value.Type() == "string":
		pick := cmp.Or(ff.pick, formFlagPick[f.Name])
		q.choices = func(st *store.State, _ formAnswers) []pickRow { return formPickRows(st, pick) }
		q.free = true
	case strings.HasSuffix(f.Name, "-ref"): // a reference, never the secret itself
		q.check = func(_ *store.State, _ formAnswers, v string) string { return formRefProblem(v) }
	default:
		typ := f.Value.Type()
		q.check = func(_ *store.State, _ formAnswers, v string) string { return formValueProblem(typ, v) }
		if vc, ok := f.Value.(valueChecker); ok { // the flag's own check, in its own words
			q.check = func(_ *store.State, _ formAnswers, v string) string {
				if err := vc.check(v); err != nil {
					msg, _, _ := strings.Cut(err.Error(), flagHintSep)
					return msg
				}
				return ""
			}
		}
	}
	if def != "" {
		q.def = func(*store.State, formAnswers) string { return def }
	}
	q.show = ff.show
	return q
}

// formFlagPick is the list a flag is picked from when no hint says: the
// same names shell completion offers for it.
var formFlagPick = map[string]string{"via": "via", "key": "key"}

// formValueRows is a fixed list of values to pick from.
func formValueRows(vals []string) func(*store.State, formAnswers) []pickRow {
	return func(*store.State, formAnswers) []pickRow {
		rows := make([]pickRow, 0, len(vals))
		for _, v := range vals {
			rows = append(rows, pickRow{label: v, value: v})
		}
		return rows
	}
}

// formSentence is a flag's help as a question line: capital first letter.
func formSentence(s string) string {
	if s == "" {
		return "Value?"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// formRefProblem checks a secret reference (credential:NAME, env:VAR ...): a
// pasted password or token is refused before it reaches a command line.
func formRefProblem(v string) string {
	if !vault.ValidRef(v) {
		return "type where the secret is kept, like credential:NAME (komando credential list), not the secret itself"
	}
	return ""
}

// formValueProblem checks a typed value as the flag's type would read it.
func formValueProblem(typ, v string) string {
	switch {
	case typ == "duration":
		if _, err := parseSpan(v); err != nil {
			return "type a time like 30s, 5m, 2h or 7d"
		}
	case strings.HasPrefix(typ, "int") || strings.HasPrefix(typ, "uint"):
		if _, err := strconv.ParseInt(v, 10, 64); err != nil {
			return "type a whole number"
		}
	case typ == "float64" || typ == "float32":
		if _, err := strconv.ParseFloat(v, 64); err != nil {
			return "type a number"
		}
	}
	return ""
}

// formJoined are the commands that join the words after -- into one
// shell line themselves: their command is passed as one word, as typed.
var formJoined = []string{"host ssh exec", "host winrm exec"}

// formCmdArgs is the command line for the answers: the command, its
// arguments in order, then each flag that differs from its default.
func formCmdArgs(cmd *cobra.Command, uses []formUseArg, h formHint, a formAnswers) []string {
	key := commandKey(cmd)
	args := strings.Fields(key)
	for i, u := range uses {
		v := a["arg"+strconv.Itoa(i)]
		if v == "" {
			continue
		}
		var ah formArg
		if i < len(h.args) {
			ah = h.args[i]
		}
		if u.dashes && !slices.Contains(args, "--") {
			args = append(args, "--")
		}
		args = append(args, formArgWords(key, u, ah, v)...)
	}
	var flags []string
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		v, ok := a["flag:"+f.Name]
		ff := formFlagHint(h, f.Name)
		if ok && (v != f.DefValue || ff.keep) {
			flags = append(flags, formFlagWords(f, ff, v)...)
		}
	})
	if i := slices.Index(args, "--"); i >= 0 { // flags go before --, the rest is the command's
		return append(append(slices.Clone(args[:i]), flags...), args[i:]...)
	}
	return append(args, flags...)
}

// formFlagWords is one flag's answer as command line words: none for an
// empty answer (or an approval flag), --name for a yes, --name=value as one
// word, so a value starting with - stays a value.
func formFlagWords(f *pflag.Flag, ff formFlag, v string) []string {
	switch {
	case f == nil || slices.Contains(formNeverFlags, f.Name):
		return nil
	case strings.TrimSpace(v) == "" && ff.empty:
		return []string{"--" + f.Name + "="}
	case strings.TrimSpace(v) == "": // a stray space is no answer
		return nil
	case f.Value.Type() == "bool" && v == "true":
		return []string{"--" + f.Name}
	case f.Value.Type() == "bool":
		return []string{"--" + f.Name + "=false"}
	case ff.local:
		return []string{"--" + f.Name + "=" + inventory.ExpandHome(v)}
	}
	return []string{"--" + f.Name + "=" + v}
}

// formFlagHint is the hint for one flag, or none.
func formFlagHint(h formHint, name string) formFlag {
	for _, f := range h.flags {
		if f.name == name {
			return f
		}
	}
	return formFlag{}
}

// formArgWords is one answer as command line words: several names typed
// with spaces become one selector (web1,web2), the words of a command are
// split as a shell would (quotes kept together), and ~/ in a local path is
// your home folder.
func formArgWords(key string, u formUseArg, ah formArg, v string) []string {
	pick := ah.pick
	if pick == "" && ah.ask == "" {
		pick, _ = formArgPick(u.name)
	}
	switch {
	case u.many && u.name == "COMMAND" && slices.Contains(formJoined, key):
		return []string{v}
	case u.many:
		words := formSplitWords(v)
		if ah.local {
			for i := range words {
				words[i] = inventory.ExpandHome(words[i])
			}
		}
		return words
	case pick == "host" || pick == "target" || pick == "files":
		return []string{strings.Join(strings.Fields(v), ",")}
	case ah.local:
		return []string{inventory.ExpandHome(v)}
	}
	return []string{v}
}

// formSplitWords splits a line into words as a shell does: spaces part
// words, '...' and "..." keep spaces (the quotes go), \ keeps the next
// character.
func formSplitWords(v string) []string {
	var words []string
	var w strings.Builder
	inWord, quote, esc := false, rune(0), false
	for _, r := range v {
		switch {
		case esc:
			w.WriteRune(r)
			esc = false
		case r == '\\' && quote != '\'':
			esc, inWord = true, true
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			w.WriteRune(r)
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t':
			if inWord {
				words = append(words, w.String())
				w.Reset()
				inWord = false
			}
		default:
			w.WriteRune(r)
			inWord = true
		}
	}
	if inWord {
		words = append(words, w.String())
	}
	return words
}

// formListed: it has questions. A group command (cache, cluster
// helm) that only shows its help is left out; its subcommands are listed.
func formListed(c *cobra.Command) bool {
	h, hinted := hintOf(commandKey(c))
	switch {
	case !c.Runnable() || c.Hidden || h.skip:
		return false
	case c.HasSubCommands() && !hinted:
		return len(formUseArgs(c.Use, c.Flags())) > 0
	}
	return true
}

// screenWords are a field's one-line label, its example and its help
// (owner, 2026-12-01: the one-line form of the old add questions,
// "Name, like web1:"). The label: the command's own (an add form's, a
// hint's), else the capability table's (internal/capability/words.go),
// else the Use word or the flag's name as words. The help, shown only
// after ?: the question sentence, then what it is. Each part takes the
// command's own words first, then the capability table's, then the Use
// line's or the flag's own help.
func screenWords(q formQ, leaf capability.Leaf) (label, example, help string) {
	name := screenWordName(q.key, leaf)
	w := leaf.WordsFor(name)
	label = q.label
	if q.autoLabel {
		label = cmp.Or(w.Label, formWords(strings.ReplaceAll(name, "-", "_")), q.label)
	}
	ask, help := q.ask, q.help
	if q.bare && w.Ask != "" {
		ask = w.Ask
	}
	if help == "" {
		help = formSentence(w.Help)
	}
	if help == "" || strings.EqualFold(strings.TrimSuffix(help, "."), strings.TrimSuffix(ask, ".")) {
		help = ""
		if u := formSentence(q.usage); q.usage != "" && !strings.EqualFold(u, ask) {
			help = u
		}
	}
	return label, cmp.Or(q.example, w.Example), strings.TrimSpace(ask + " " + help)
}

// screenWordName is the name the capability table knows a question by:
// the option's name (flag:limit, or an add form's own key k2:port), or the
// argument's Use word (arg1 of database postgres query is SQL).
func screenWordName(key string, leaf capability.Leaf) string {
	if i, ok := strings.CutPrefix(key, "arg"); ok {
		if n, err := strconv.Atoi(i); err == nil && n < len(leaf.Args) {
			return leaf.Args[n].Name
		}
		return ""
	}
	if _, rest, ok := strings.Cut(key, ":"); ok {
		return rest
	}
	return key
}
