package cli

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/interactive"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// Questions: a command's arguments and flags (form_cmd.go), or an add
// command's own (form_kinds.go and form_<family>.go), each with a check, a
// default and, where there is one, a list to pick from. A person at a
// terminal who leaves something out is asked them (prompter_fill.go,
// prompter_add.go); the answers build an ordinary komando command line,
// shown before it runs. Passwords are never asked here: the command asks
// them itself, hidden (--ask-password) (docs/design/principles.md, section 11).

// formAnswers are the answers so far, by question key.
type formAnswers map[string]string

// formQ is one question.
type formQ struct {
	key     string // the answer's key
	label   string // its short name in the answers and the review ("Address")
	ask     string // the question ("What is the server's address?")
	help    string // one dim line under it: what it is, where to find it
	example string // shown while nothing is typed: "for example: 10.0.0.5"
	// bare: ask is only made from the Use word or the flag's usage (no
	// hand-written question); usage is the flag's own help text
	bare  bool
	usage string
	// autoLabel: label is only made from the Use word or the flag's name;
	// the capability table's label goes first
	autoLabel bool
	optional  bool // an empty answer is fine
	advanced  bool // asked only under More options on the review
	addr      bool // a pasted user:password@ is taken out at once
	free      bool // with choices: an answer not in the list may be typed
	// def is what Enter takes when nothing is typed (nil: nothing)
	def func(st *store.State, a formAnswers) string
	// choices makes it a list to pick from instead of a line to type
	choices func(st *store.State, a formAnswers) []pickRow
	// pick names the list of what is saved that choices picks from (server,
	// host, db ...; formPickRows), "" for any other list
	pick string
	// show: asked only while it says true (nil: always)
	show func(a formAnswers) bool
	// when: asked only while the inventory allows it (nil: always), like
	// "through which server" while komando knows a server
	when func(st *store.State) bool
	// check says what is wrong with an answer, "" when it is fine
	check func(st *store.State, a formAnswers, v string) string
}

// formSpec is one kind of thing to add: its questions and how the answers
// become commands (the add, then the test or login that shows it works).
type formSpec struct {
	title string // "Add a server"
	qs    []formQ
	build func(st *store.State, a formAnswers) [][]string
	// notes: what to tell the person before the lines run, one line each
	// (nil: nothing); like build it sees only the answers that show
	notes func(st *store.State, a formAnswers) []string
	// after: the commands to run once an import line has run, for the names
	// that import returned (nil: none); like build it sees only the answers that show
	after func(a formAnswers, imported []string) [][]string
}

// formKind is one row of the "what is it?" lists.
type formKind struct {
	label, detail string
	spec          func(cl *call) formSpec
}

// formGroup is a row of the first list: Server, Database, Cache, ...
type formGroup struct {
	label, detail string
	kinds         []formKind
	ask           string // the question above its kinds ("Which database?")
}

// visible says whether q is asked with these answers.
func (q formQ) visible(st *store.State, a formAnswers) bool {
	return (q.show == nil || q.show(a)) && (q.when == nil || q.when(st))
}

// formDefault is q's default with these answers, or "".
func formDefault(st *store.State, q formQ, a formAnswers) string {
	if q.def == nil {
		return ""
	}
	return q.def(st, a)
}

// formShown keeps the answers of the questions that show: an answer to a
// question an edit has hidden is not used.
func formShown(st *store.State, sp formSpec, a formAnswers) formAnswers {
	shown := formAnswers{}
	for _, q := range sp.qs {
		if v, ok := a[q.key]; ok && q.visible(st, a) {
			shown[q.key] = v
		}
	}
	return shown
}

// formBuild builds the commands from the answers of the questions that show.
func formBuild(st *store.State, sp formSpec, a formAnswers) [][]string {
	return sp.build(st, formShown(st, sp, a))
}

// formAfter are the commands that follow an import line, for the names it returned.
func formAfter(st *store.State, sp formSpec, a formAnswers, imported []string) [][]string {
	if sp.after == nil {
		return nil
	}
	return sp.after(formShown(st, sp, a), imported)
}

// formNotes are the lines the form tells the person with the commands.
func formNotes(st *store.State, sp formSpec, a formAnswers) []string {
	if sp.notes == nil {
		return nil
	}
	return sp.notes(st, formShown(st, sp, a))
}

// formDry is the command Try it first runs: the first one that is not a
// credential password add (which would ask for the secret), with --dry-run before any
// --, where it is still a flag and not a word of the remote command.
func formDry(cmds [][]string) []string {
	c := cmds[0]
	for _, x := range cmds {
		if !slices.Equal(x[:min(len(x), 3)], []string{"credential", "password", "add"}) {
			c = x
			break
		}
	}
	if i := slices.Index(c, "--"); i >= 0 {
		return slices.Insert(slices.Clone(c), i, "--dry-run")
	}
	return append(slices.Clone(c), "--dry-run")
}

// formEmptyRow: q's list has a row for no answer ("Directly"), so having
// none is a choice already made.
func formEmptyRow(st *store.State, q formQ, a formAnswers) bool {
	return q.choices != nil && slices.ContainsFunc(q.choices(st, a), func(r pickRow) bool { return r.value == "" })
}

// formArgs lets an add command take no arguments, for the questions; with
// any argument the usual rule holds.
func formArgs(rule cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return nil
		}
		return rule(cmd, args)
	}
}

// formOrUsage is an add command typed with nothing after it: the questions
// for a person at a terminal (asked before the command runs, prompter_add.go), the usual
// usage error for everyone else, AI agents and scripts included.
func formOrUsage(cmd *cobra.Command, kind, example string) error {
	return out.Errf(out.ExitUsage, "USAGE",
		"for example: "+example+". A person can type `komando "+kind+" add` alone at a terminal to be asked step by step",
		"komando %s add needs a name and what to add", kind)
}

// The forms of the interactive mode (design note 2026-11-25, sections 2.1
// and 3): the command a person took from the menu is asked on one screen,
// its fields made from the command itself, the same questions the line
// prompts ask (formCmdSpec, or the add form its hint carries). The answers
// make an ordinary command line, shown on the review before it runs. This
// file only makes the fields and the line: nothing here runs, opens the
// vault or writes the store (TestScreenFormRunsNothing).

// screenYes is what the audit says the person said yes to when Enter on
// the review ran the line: the review's own question.
const screenYes = "Run this?"

// screenForms makes the form of each command the menu offers. The store
// is read once, when the first form is made, as promptFill reads it.
type screenForms struct {
	cl     *call
	st     *store.State
	loaded bool
	// add is the add form whose line was reviewed last: once the screen is
	// gone its lines run as promptAdd runs them (the add, then the test).
	// nil when the last line reviewed was a command's own.
	add *screenAdd
	// last is the line the review showed last; nil after a form was made
	// or answered with no line since
	last []string
}

// reviewed says whether words are the line the review showed last: the
// person saw it whole and pressed Enter. Words from a command with no
// form (the line questions ask the rest) were not reviewed.
func (s *screenForms) reviewed(words []string) bool {
	return s.last != nil && slices.Equal(words, s.last)
}

// screenAdd is an add form's answers, for promptAddRun.
type screenAdd struct {
	st   *store.State
	sp   formSpec
	a    formAnswers
	cmds [][]string
}

// state is the store as the questions read it: the move to format 3 is
// not made here (promptFill does the same). nil when it cannot be read:
// then no form is made and the line questions say why.
func (s *screenForms) state() *store.State {
	if !s.loaded {
		s.loaded = true
		s.cl.noMove.Store(true)
		st, err := loadState()
		s.cl.noMove.Store(false)
		if err == nil {
			s.st = st
		}
	}
	return s.st
}

// form is Options.Form of interactive.Build: the form of the command at
// path. false gives the command's words alone, and the line questions ask
// the rest, as before: a command the line questions skip or hide, a store
// that cannot be read, or an add command that would ask which kind first.
func (s *screenForms) form(path []string) (interactive.FormSpec, bool) {
	s.add, s.last = nil, nil
	st := s.state()
	if st == nil || len(path) == 0 || slices.Contains(promptSkip, path[0]) {
		return interactive.FormSpec{}, false
	}
	root := newRootFor(s.cl, path)
	cmd, rest, err := root.Find(path)
	if err != nil || len(rest) != 0 || cmd == root || !cmd.Runnable() || cmd.Hidden || cmd.ParseFlags(nil) != nil {
		return interactive.FormSpec{}, false
	}
	leaf, _ := leafAt(path)
	if formAddCmd(cmd) {
		return s.addForm(st, cmd, leaf)
	}
	return s.cmdForm(st, cmd, leaf), true
}

// typed is the form of a command a person typed with something missing
// (design note 1.2): what promptFill would ask, on one screen, the rest of
// the line kept as typed. An add command typed alone is its add form.
// false: nothing is missing, or the command is one the line questions
// skip; the line goes on as it is.
func (s *screenForms) typed(args []string) (interactive.FormSpec, bool) {
	s.add, s.last = nil, nil
	st := s.state()
	if st == nil {
		return interactive.FormSpec{}, false
	}
	root := newRootFor(s.cl, args)
	cmd, rest, err := root.Find(args)
	if err != nil || cmd == root || !cmd.Runnable() || cmd.Hidden || slices.Contains(promptSkip, strings.Fields(commandKey(cmd))[0]) ||
		cmd.ParseFlags(rest) != nil {
		return interactive.FormSpec{}, false
	}
	if h, _ := cmd.Flags().GetBool("help"); h {
		return interactive.FormSpec{}, false
	}
	leaf, _ := leafAt(strings.Fields(commandKey(cmd)))
	if formAddCmd(cmd) {
		local := false
		cmd.LocalFlags().Visit(func(*pflag.Flag) { local = true })
		if len(cmd.Flags().Args()) > 0 || local {
			return interactive.FormSpec{}, false // part typed: the usage error says what is missing
		}
		return s.addForm(st, cmd, leaf)
	}
	f := newFill(st, cmd)
	if len(f.missing) == 0 {
		return interactive.FormSpec{}, false
	}
	given := formAnswers{}
	for k, v := range f.a {
		given[k] = v
	}
	// what is missing now, and what an answer can make needed (import's
	// FILE once the kind is csv): every one of them on the form, so no
	// question is left for a line after the review (second read, N2)
	var fields []interactive.Field
	for i, q := range f.sp.qs {
		missing := slices.Contains(f.missing, i)
		need, dynamic := f.needOf(q)
		if f.given[q.key] || !missing && !dynamic {
			continue
		}
		if screenSecret(leaf, q.key) {
			if missing {
				return interactive.FormSpec{}, false // the command reads it hidden: never on a screen
			}
			continue
		}
		x := screenField(st, q, leaf, given)
		x.Advanced = false
		if missing && !dynamic {
			x.Required = true // the command cannot do without it
		} else {
			x.Needed = func(a interactive.Answers) bool { return need(withGiven(given, a)) }
		}
		fields = append(fields, x)
	}
	return interactive.FormSpec{Title: "komando " + f.key, Fields: fields, Line: func(a interactive.Answers) interactive.Line {
		s.last = nil
		f.a = withGiven(given, a)
		for _, q := range f.sp.qs { // one review, of the whole line: nothing is asked after it
			if f.a[q.key] == "" && !f.given[q.key] && q.visible(st, f.a) && f.needed(q) {
				return interactive.Line{Problem: q.label + " is still needed"}
			}
		}
		words := f.argv(args)
		if p := screenLineProblem(s.cl, f, f.a, words, false); p != "" {
			return interactive.Line{Problem: p}
		}
		s.last = words
		return interactive.Line{Words: words, Shown: []string{screenShown(words)}, Tier: screenTierIn(st, words)}
	}}, true
}

// leafAt is the capability leaf at path.
func leafAt(path []string) (capability.Leaf, bool) {
	for _, l := range capability.All() {
		if slices.Equal(l.Key.Path(), path) {
			return l, true
		}
	}
	return capability.Leaf{}, false
}

// cmdForm is the form of a command's own arguments and flags: the
// questions promptFill asks when one is missing, all of them, the ones a
// command cannot do without marked so.
func (s *screenForms) cmdForm(st *store.State, cmd *cobra.Command, leaf capability.Leaf) interactive.FormSpec {
	f := newFill(st, cmd)
	var fields []interactive.Field
	for _, q := range f.sp.qs {
		if screenSecret(leaf, q.key) {
			continue // a secret is never a field: the command reads it hidden (design 3.3)
		}
		x := screenField(st, q, leaf, nil)
		if need, dynamic := f.needOf(q); dynamic {
			x.Needed = func(a interactive.Answers) bool { return need(formAnswers(a)) }
		} else {
			x.Required = need(formAnswers{})
		}
		if q.choices != nil && (x.Required || x.Needed != nil) {
			rows := x.Rows
			x.Rows = func(a interactive.Answers) []interactive.Row { // no row for "no answer"
				return slices.DeleteFunc(rows(a), func(r interactive.Row) bool { return r.Value == "" })
			}
		}
		fields = append(fields, x)
	}
	return interactive.FormSpec{Title: "komando " + f.key, Fields: fields, Reads: capability.Highest(leaf.Key) == capability.Read,
		Unreviewed: func() { s.last = nil }, Line: func(a interactive.Answers) interactive.Line {
			s.add, s.last = nil, nil
			words := formBuild(st, f.sp, formAnswers(a))[0]
			if p := screenLineProblem(s.cl, f, formAnswers(a), words, true); p != "" {
				return interactive.Line{Problem: p}
			}
			s.last = words
			return interactive.Line{Words: words, Shown: []string{screenShown(words)}, Tier: screenTierIn(st, words)}
		}}
}

// addForm is the add form a hint carries (a server, a conn type, a VPN),
// when the path already says which kind: v2.7 paths do (host ssh add,
// database postgres add), so the form never asks it. Where the path names
// the command and the hint still offers several forms of it (registry oci
// add: Docker Hub, GitHub, GitLab, ... are all OCI registries), the first
// field picks one and the questions of that one follow.
func (s *screenForms) addForm(st *store.State, cmd *cobra.Command, leaf capability.Leaf) (interactive.FormSpec, bool) {
	groups := formAddGroups(cmd)
	if len(groups) != 1 || len(groups[0].kinds) == 0 {
		return interactive.FormSpec{}, false
	}
	title := "komando " + commandKey(cmd)
	kinds := groups[0].kinds
	if len(kinds) == 1 {
		sp := kinds[0].spec(s.cl)
		return interactive.FormSpec{Title: title, Fields: screenAddFields(st, sp, leaf, ""), Line: func(a interactive.Answers) interactive.Line {
			return s.addLine(st, sp, formAnswers(a))
		}}, true
	}
	specs := make([]formSpec, len(kinds))
	rows := make([]interactive.Row, len(kinds))
	for i, k := range kinds {
		specs[i] = k.spec(s.cl)
		rows[i] = interactive.Row{Value: strconv.Itoa(i), Label: k.label, Detail: k.detail}
	}
	fields := []interactive.Field{{Key: "kind", Ask: cmp.Or(leaf.WordsFor("kind").Label, "Kind"), Help: groups[0].ask, Required: true,
		Rows: func(interactive.Answers) []interactive.Row { return rows }}}
	for i, sp := range specs {
		fields = append(fields, screenAddFields(st, sp, leaf, strconv.Itoa(i))...)
	}
	return interactive.FormSpec{Title: title, Fields: fields, Line: func(a interactive.Answers) interactive.Line {
		i, err := strconv.Atoi(a["kind"])
		if err != nil || i < 0 || i >= len(specs) {
			s.add, s.last = nil, nil
			return interactive.Line{Problem: "pick one from the list"}
		}
		return s.addLine(st, specs[i], formAnswers(screenKindAnswers(a, i)))
	}}, true
}

// screenAddFields are the questions of an add form as fields; kind is ""
// for the only form of a path, else the number of the form the first
// field picks, and each field then shows only while that one is picked.
func screenAddFields(st *store.State, sp formSpec, leaf capability.Leaf, kind string) []interactive.Field {
	var fields []interactive.Field
	for _, q := range sp.qs {
		if screenSecret(leaf, q.key) {
			continue
		}
		x := screenField(st, q, leaf, nil)
		x.Required = !q.optional && !formEmptyRow(st, q, formAnswers{})
		if kind != "" {
			x = screenKindField(x, kind)
		}
		fields = append(fields, x)
	}
	return fields
}

// screenKindField is a field of one of several add forms on one screen:
// its key carries the form's number (k2:user), it shows only while the
// first field picked that form, and its own functions read that form's
// answers alone, under their own keys.
func screenKindField(x interactive.Field, kind string) interactive.Field {
	n, _ := strconv.Atoi(kind)
	view := func(a interactive.Answers) interactive.Answers { return screenKindAnswers(a, n) }
	x.Key = "k" + kind + ":" + x.Key
	show := x.Show
	x.Show = func(a interactive.Answers) bool { return a["kind"] == kind && (show == nil || show(view(a))) }
	if def := x.Default; def != nil {
		x.Default = func(a interactive.Answers) string { return def(view(a)) }
	}
	if rows := x.Rows; rows != nil {
		x.Rows = func(a interactive.Answers) []interactive.Row { return rows(view(a)) }
	}
	if need := x.Needed; need != nil {
		x.Needed = func(a interactive.Answers) bool { return need(view(a)) }
	}
	if check := x.Check; check != nil {
		x.Check = func(a interactive.Answers, v string) string { return check(view(a), v) }
	}
	return x
}

// screenKindAnswers are the answers of form n of a screen with several,
// under their own keys.
func screenKindAnswers(a interactive.Answers, n int) interactive.Answers {
	prefix := "k" + strconv.Itoa(n) + ":"
	out := interactive.Answers{}
	for k, v := range a {
		if rest, ok := strings.CutPrefix(k, prefix); ok {
			out[rest] = v
		}
	}
	return out
}

// addLine is the line an add form's answers make: the add, then the
// test, each with its values inside their flags, kept to run once the
// screen is gone.
func (s *screenForms) addLine(st *store.State, sp formSpec, a formAnswers) interactive.Line {
	s.add, s.last = nil, nil
	answers := screenAddDefaults(st, sp, a)
	cmds := formBuild(st, sp, answers)
	if len(cmds) == 0 {
		return interactive.Line{Problem: "these answers make no command"}
	}
	var shown []string
	for i, c := range cmds {
		c, p := screenJoinFlags(s.cl, c)
		if p == "" {
			p = screenFlagProblem(c)
		}
		for _, q := range sp.qs { // whatever way a value came in: never a flag, never a password on the line
			if v := answers[q.key]; p == "" && v != "" && q.visible(st, answers) {
				p = dashProblem(q.label, v, c)
				if p == "" && loginField(q.key, q.addr) {
					p = secretProblem(q.label, v, c)
				}
			}
		}
		if p != "" {
			return interactive.Line{Problem: p}
		}
		cmds[i] = c
		shown = append(shown, screenShown(c))
	}
	tier := screenTierIn(st, cmds[0])
	if notes := formNotes(st, sp, answers); len(notes) > 0 {
		tier += " " + strings.Join(notes, " ")
	}
	s.add, s.last = &screenAdd{st: st, sp: sp, a: answers, cmds: cmds}, cmds[0]
	return interactive.Line{Words: cmds[0], Shown: shown, Tier: tier}
}

// screenAddDefaults are the answers with the default of every shown
// question left empty filled in, as promptAdd takes the default of a rarer
// option it does not ask.
func screenAddDefaults(st *store.State, sp formSpec, a formAnswers) formAnswers {
	all := formAnswers{}
	for k, v := range a {
		all[k] = v
	}
	for _, q := range sp.qs {
		if _, ok := all[q.key]; !ok && q.visible(st, all) {
			if d := formDefault(st, q, all); d != "" {
				all[q.key] = d
			}
		}
	}
	return all
}

// screenField is one question as a field of the screen. The question and
// its help are the command's own words: the option's Ask in the capability
// table when it has one, else the form hint's, else the flag's help.
//
// given are answers typed on the command line: each function of the field
// reads them with the form's own.
func screenField(st *store.State, q formQ, leaf capability.Leaf, given formAnswers) interactive.Field {
	with := func(a interactive.Answers) formAnswers { return withGiven(given, a) }
	x := interactive.Field{Key: q.key, Free: q.free, Advanced: q.advanced}
	x.Ask, x.Example, x.Help = screenWords(q, leaf)
	name, isFlag := strings.CutPrefix(q.key, "flag:")
	o, hasOpt := leaf.Option(name)
	if q.def != nil {
		x.Default = func(a interactive.Answers) string { return q.def(st, with(a)) }
	}
	switch {
	case q.choices != nil:
		x.Rows = func(a interactive.Answers) []interactive.Row { return screenRows(q.choices(st, with(a))) }
	case isFlag && hasOpt && o.Kind == capability.Enum && len(o.Enum) > 0:
		x.Rows = func(interactive.Answers) []interactive.Row {
			return screenRows(formValueRows(o.Enum)(st, nil))
		}
	}
	x.Show = func(a interactive.Answers) bool { return q.visible(st, with(a)) }
	if q.check != nil {
		x.Check = func(a interactive.Answers, v string) string { return q.check(st, with(a), v) }
	}
	if loginField(screenWordName(q.key, leaf), q.addr) { // a password pasted into a login is taken out, and refused if it stays
		x.Clean = pastedSecret
		check := x.Check
		x.Check = func(a interactive.Answers, v string) string {
			if credentialShaped(v) {
				return "type it without the password: komando asks for it itself, hidden"
			}
			if check != nil {
				return check(a, v)
			}
			return ""
		}
	}
	screenEmpty(&x, q, leaf)
	return x
}

// withGiven is the answers typed on the command line with the form's.
func withGiven(given formAnswers, a interactive.Answers) formAnswers {
	all := formAnswers{}
	for k, v := range given {
		all[k] = v
	}
	for k, v := range a {
		all[k] = v
	}
	return all
}

// screenRows are pick rows as the screen's rows.
func screenRows(rows []pickRow) []interactive.Row {
	out := make([]interactive.Row, 0, len(rows))
	for _, r := range rows {
		out = append(out, interactive.Row{Value: r.value, Label: r.label, Detail: r.detail})
	}
	return out
}

// screenSecret says whether the question with this key asks a value the
// capability table marks sensitive. A secret never goes on a command line:
// it is not a field, and the command reads it hidden once the screen is
// gone (design note 3.3).
func screenSecret(leaf capability.Leaf, key string) bool {
	name, ok := strings.CutPrefix(key, "flag:")
	if !ok {
		return false
	}
	o, found := leaf.Option(name)
	return found && (o.Sensitive || o.Generated)
}

// needOf says whether q must have an answer: from the answers when the
// hint makes it depend on them (dynamic), else always or never.
func (f *fill) needOf(q formQ) (need func(formAnswers) bool, dynamic bool) {
	if i, ok := strings.CutPrefix(q.key, "arg"); ok {
		n, _ := strconv.Atoi(i)
		dynamic = n < len(f.h.args) && f.h.args[n].need != nil
	} else {
		dynamic = formFlagHint(f.h, strings.TrimPrefix(q.key, "flag:")).need != nil
	}
	return func(a formAnswers) bool {
		old := f.a
		f.a = a
		defer func() { f.a = old }()
		return f.needed(q)
	}, dynamic
}

// screenLineProblem is why the words the form built cannot run as they
// are, or "". A picked or typed value never becomes a flag (Audit I-1):
// an argument that starts with - is refused, no approval flag is in the
// line, and, when the form built the whole line (whole), every word before
// -- that starts with - is a flag the form chose (a typed line keeps the
// person's own -o text). The line must parse as its command's line.
func screenLineProblem(cl *call, f *fill, a formAnswers, words []string, whole bool) string {
	for n, u := range f.uses {
		v := a["arg"+strconv.Itoa(n)]
		if v == "" || u.dashes {
			continue
		}
		for _, w := range f.argWords(n, v) {
			if strings.HasPrefix(w, "-") {
				return f.uses[n].name + " cannot start with -: it would be read as a flag"
			}
		}
	}
	for _, q := range f.sp.qs { // a password only in a login or an address, whatever way it came in
		if loginField(screenWordName(q.key, leafOf(f)), q.addr) {
			if p := secretProblem(q.label, a[q.key], words); p != "" {
				return p
			}
		}
	}
	if p := screenFlagProblem(words); p != "" && (whole || carriesApproval(screenHead(words))) {
		return p
	}
	root := newRootFor(cl, words)
	cmd, rest, err := root.Find(words)
	if err != nil || cmd == root {
		return "these answers make no command"
	}
	if err := cmd.ParseFlags(rest); err != nil {
		return "these answers make no command: " + err.Error()
	}
	return ""
}

// screenShown is a line as the review shows it and komando prints it:
// quoted as a person would type it, the home folder as ~, secrets masked.
func screenShown(words []string) string {
	return out.MaskSecrets(pickCommandLineHome(words))
}

// screenTier says in words what running the line does, from the rule
// table the run itself applies (riskOfLine). It is information only: the
// command's own question decides.
func screenTier(words []string) string { return screenTierIn(nil, words) }

// screenTierIn is screenTier with the saved servers and services at hand, so
// the review can name a protected target and what is asked next (st nil:
// nothing is known of the store). One true sentence, from what the line and
// the store say; where komando cannot tell, it says so.
func screenTierIn(st *store.State, words []string) string {
	if cloud := screenCloudLogin(words); cloud != "" {
		return cloud
	}
	if pw := screenPasswordAdd(words); pw != "" {
		return pw
	}
	r := riskOfLine(words)
	if r.tier != tierRead {
		if read := screenWriteFlag(words); read != "" {
			return read
		}
	}
	if r.tier == tierChange || r.tier == tierProtected || r.dynamic != "" && (r.tier == tierDangerous || r.tier == tierSafety) {
		return screenWithProtected(st, words, screenTierBase(words, r))
	}
	return screenTierBase(words, r)
}

// screenPasswordAdd is the review of credential password add: it saves a
// password and asks for the value next, hidden. "" for any other line.
func screenPasswordAdd(words []string) string {
	if c, _, _ := lineWords(words); c != nil && c.CommandPath() == "komando credential password add" && !slices.Contains(words, "--dry-run") {
		return "This saves a password in komando's vault; it asks for the value next, hidden."
	}
	return ""
}

// screenWriteFlag is the review of a command that has a --write switch
// ("allow changes") when the line does not give it: without it the command
// refuses anything that would change data, so the line only reads. "" for
// any other line.
func screenWriteFlag(words []string) string {
	c, w, _ := lineWords(words)
	if c == nil || c.Flags().Lookup("write") == nil || givesFlag("write")(w) || slices.Contains(w, "--dry-run") {
		return ""
	}
	return "This only reads: without --write komando refuses anything that would change data."
}

// screenWithProtected adds to a review of a change which of the line's
// targets is protected and what is asked next: komando asks to confirm
// before it changes a protected server or service.
func screenWithProtected(st *store.State, words []string, text string) string {
	if st == nil {
		return text
	}
	_, _, pos := lineWords(words)
	var names []string
	for _, p := range pos {
		if h := st.Hosts[p]; h != nil && protectedHost(st, h) || st.Conns[p] != nil && protectedConn(st, st.Conns[p]) {
			names = append(names, p)
		}
	}
	if len(names) == 0 {
		return text
	}
	verb, who := "is", "it"
	if len(names) > 1 {
		verb, who = "are", "them"
	}
	return strings.TrimSuffix(text, ".") + "; " + strings.Join(names, ", ") + " " + verb + " protected, so komando asks you to confirm before it changes " + who + "."
}

// screenTierBase is the review text from the line's risk row alone.
func screenTierBase(words []string, r riskRow) string {
	if r.dynamic != "" && (r.tier == tierDangerous || r.tier == tierSafety) {
		return screenTierIf(words, r)
	}
	switch r.tier {
	case tierRead:
		return "This only reads: nothing changes."
	case tierChange:
		if r.dynamic == "" {
			if own := screenOwnList(words); own != "" {
				return own
			}
		}
		return "This changes something."
	case tierProtected:
		return "This changes something; a protected target asks you first."
	case tierDangerous:
		if r.what != "" {
			return "This " + r.what + ". It cannot be undone."
		}
		return "This cannot be undone."
	case tierSafety:
		return "This weakens komando's own safety checks."
	}
	return "Only a person at a terminal can run this."
}

// screenCloudLogin says what a cloud login or logout does before it runs:
// the sign-in opens the browser to confirm a code, the logout ends the login
// it names. Both are for a person at a terminal. "" for any other line.
func screenCloudLogin(words []string) string {
	c, w, _ := lineWords(words)
	if c == nil {
		return ""
	}
	switch c.CommandPath() {
	case "komando login aws":
		if slices.Contains(w, "--dry-run") {
			return "Only names the AWS sign-in page: nothing is signed in. A person at a terminal runs the real login."
		}
		return "Signs you in to AWS: it opens your browser to confirm the code it shows. Only a person at a terminal can run this."
	case "komando logout aws":
		return "Ends the AWS login on this computer (the sign-in page is not opened); komando login aws is needed again. Only a person at a terminal can run this."
	}
	return ""
}

// screenTierIf is the words for a tier that holds only when the command
// finds something as it runs (the row's dynamic condition): what it does
// otherwise, then the condition and what komando does then.
func screenTierIf(words []string, r riskRow) string {
	base := "This changes something."
	c, w, _ := lineWords(words)
	if c != nil {
		if k, ok := kindOf(c); ok && k.Kind == kindRead {
			base = "This reads."
		}
	}
	// a condition on a flag the line does not give cannot hold
	if flag, ok := strings.CutPrefix(strings.Fields(r.dynamic)[0], "--"); ok && !givesOption(flag)(w) {
		if own := screenOwnList(words); own != "" && base == "This changes something." {
			return own
		}
		return base
	}
	worse := "it cannot be undone, and komando asks you first."
	if r.tier == tierSafety {
		worse = "it weakens komando's own safety checks, and komando asks you first."
	}
	return base + " If " + r.dynamic + ", " + worse
}

// leafOf is the capability leaf of the command f fills.
func leafOf(f *fill) capability.Leaf {
	l, _ := leafAt(strings.Fields(f.key))
	return l
}
