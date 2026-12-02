package cli

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// A command typed with something missing, by a person at a terminal, is
// filled in before it runs: komando asks for each missing argument and
// required flag (and the few optional values a command is useless without,
// formArg.need), shows the whole command line, asks before a change, and
// then runs that line as if it had been typed. Every check, guard and
// question of the command works as it always does, and what runs is what
// was shown. A command typed in full runs as it always did; nobody else is
// ever asked (promptable).

// promptSkip are the commands never filled in, each for its own reason:
//
//	completion    prints a shell script for the shell to read
//	schema        prints the command tree for a program to read
//	guide         prints the guide for an AI agent
//	ssh-gate      sshd's entry for a restricted key; a person who picks it on
//	              the menu gets its help (interactiveStart)
//	login-holder  komando's own background process, never typed
//	version       prints one line, nothing to ask
var promptSkip = []string{"completion", "schema", "guide", "ssh-gate", "login-holder", "version"}

// fillDone: the command was handled while filling in (an add form ran its
// commands); its exit code is in code.
type fillDone struct{ code int }

func (f fillDone) Error() string { return "exit " + strconv.Itoa(f.code) }

// promptFill is args with what was missing asked and added, or args as
// they are. Its error is a cancel at a question (or fillDone).
func promptFill(cl *call, args []string) ([]string, error) {
	cl.promptConfirmed, cl.fillSeen, cl.nextNow = "", fillInfo{}, nil
	if !promptable(cl, outputFlag(cl)) {
		return args, nil
	}
	cl.fillSeen.person = true
	scratch := newRootFor(cl, args) // its flags are parsed here; the real run parses its own
	cmd, rest, err := scratch.Find(args)
	if err != nil || cmd == scratch || !cmd.Runnable() || slices.Contains(promptSkip, strings.Fields(commandKey(cmd))[0]) {
		return args, nil
	}
	// a hidden command is never filled in; a hidden show (tunnel show
	// TUNNEL) still lists the commands for its item afterwards
	if _, show := showKinds[commandKey(cmd)]; cmd.Hidden && !show {
		return args, nil
	}
	if err := cmd.ParseFlags(rest); err != nil {
		return args, nil // the run says what is wrong
	}
	if h, _ := cmd.Flags().GetBool("help"); h {
		return args, nil
	}
	cl.fillSeen.key = commandKey(cmd)
	if pos := cmd.Flags().Args(); len(pos) > 0 {
		cl.fillSeen.first, cl.fillSeen.args = pos[0], pos
	}
	if cmd.Hidden {
		return args, nil
	}
	// the questions only list entries, so a store of format 2 is never moved
	// here (migrateCallFor) and nothing is asked before `komando doctor` moves it
	cl.noMove.Store(true)
	st, err := loadState()
	cl.noMove.Store(false)
	if err != nil {
		if toErr(err).Code == "NEEDS_PERSON" && len(newFill(&store.State{}, cmd).missing) > 0 {
			fmt.Fprintln(promptW(cl), "komando: nothing is asked: the store is still to move to format 3\nrun `komando doctor` first")
		}
		return args, nil
	}
	cl.promptOn = true
	defer func() { cl.promptOn = false }()
	if formAddCmd(cmd) && len(cmd.Flags().Args()) == 0 {
		local := false
		cmd.LocalFlags().Visit(func(*pflag.Flag) { local = true })
		if local {
			return args, nil // part typed: the usage error says what is missing
		}
		return nil, promptAdd(st, cmd) // its own questions (prompter_add.go)
	}
	f := newFill(st, cmd)
	if len(f.missing) == 0 && cl.screenReviewed {
		// built on the interactive screen and seen whole on its review: it
		// is asked before it runs as a filled-in line is
		cl.fillSeen.prompted, cl.fillSeen.line = true, args
		return args, f.confirm(args)
	}
	if len(f.missing) == 0 {
		return args, nil
	}
	// something is still asked: that line was not the one on the review, so
	// the review is no yes for it; Run it? is asked, and the audit says so
	// (second read, N2)
	cl.screenReviewed = false
	if f.h.says != "" { // the command only says it cannot: no server to pick, no Run it?
		fmt.Fprintln(promptW(cl), f.h.says)
		return nil, errPromptCancel
	}
	for _, i := range f.missing {
		v, err := f.ask(i)
		if err != nil {
			return nil, err
		}
		f.a[f.sp.qs[i].key] = v
	}
	filled, err := f.line(args)
	if err != nil {
		return nil, err
	}
	cl.fillSeen.prompted, cl.fillSeen.line = true, filled
	if cl.fillSeen.first == "" && len(f.missing) > 0 && f.sp.qs[f.missing[0]].key == "arg0" {
		cl.fillSeen.first = f.a["arg0"]
	}
	if v, ok := f.a["arg1"]; ok && len(cl.fillSeen.args) < 2 { // rename's NEW, asked
		cl.fillSeen.args = []string{cl.fillSeen.first, v}
	}
	fmt.Fprintln(promptW(cl), "$ komando "+out.MaskSecrets(pickCommandLine(out.MaskWords(filled))))
	if err := f.confirm(filled); err != nil {
		return nil, err
	}
	return filled, nil
}

// fill is one command being filled in: its questions, the answers given on
// the command line and asked, and which questions are still missing.
type fill struct {
	cl      *call // the call it works for
	st      *store.State
	cmd     *cobra.Command
	key     string
	h       formHint
	uses    []formUseArg
	sp      formSpec
	a       formAnswers // given and asked, by question key
	given   map[string]bool
	missing []int // indexes into sp.qs, in order
}

func newFill(st *store.State, cmd *cobra.Command) *fill {
	cl := callOf(cmd)
	h, _ := hintOf(commandKey(cmd))
	f := &fill{cl: cl, st: st, cmd: cmd, key: commandKey(cmd), h: h,
		uses: formUseArgs(cmd.Use, cmd.Flags()), sp: formCmdSpec(cmd), a: formAnswers{}, given: map[string]bool{}}
	pos, dash := cmd.Flags().Args(), cmd.Flags().ArgsLenAtDash()
	before, after := pos, []string(nil)
	if dash >= 0 {
		before, after = pos[:dash], pos[dash:]
	}
	for i, u := range f.uses {
		seg := &before
		if u.dashes {
			seg = &after
		}
		if len(*seg) == 0 {
			continue
		}
		k := "arg" + strconv.Itoa(i)
		if u.many {
			f.a[k], *seg = strings.Join(*seg, " "), nil
		} else {
			f.a[k], *seg = (*seg)[0], (*seg)[1:]
		}
		f.given[k] = true
	}
	cmd.Flags().Visit(func(fl *pflag.Flag) {
		f.a["flag:"+fl.Name] = fl.Value.String()
		f.given["flag:"+fl.Name] = true
	})
	for i, q := range f.sp.qs {
		if f.given[q.key] || !q.visible(st, f.a) || !f.needed(q) {
			continue
		}
		f.missing = append(f.missing, i)
	}
	return f
}

// needed: a question the command cannot do without. An argument its Use
// line does not mark optional, a required flag, or one the hint says is
// needed with these answers (db query's SQL, unless --file gives it).
func (f *fill) needed(q formQ) bool {
	if i, ok := strings.CutPrefix(q.key, "arg"); ok {
		n, _ := strconv.Atoi(i)
		if n < len(f.h.args) && f.h.args[n].need != nil {
			return f.h.args[n].need(f.a)
		}
		if n < len(f.h.args) && f.h.args[n].required {
			return true
		}
		return !f.uses[n].optional
	}
	name := strings.TrimPrefix(q.key, "flag:")
	ff := formFlagHint(f.h, name)
	if ff.need != nil {
		return ff.need(f.a)
	}
	if fl := f.cmd.Flags().Lookup(name); fl != nil {
		if _, req := fl.Annotations[cobra.BashCompOneRequiredFlag]; req {
			return true
		}
	}
	return ff.required
}

// pick is the inventory list a question picks from, or "".
func (f *fill) pick(key string) string {
	if i, ok := strings.CutPrefix(key, "arg"); ok {
		n, _ := strconv.Atoi(i)
		var ah formArg
		if n < len(f.h.args) {
			ah = f.h.args[n]
		}
		if ah.pick == "" && ah.ask == "" {
			ah.pick, _ = formArgPick(f.uses[n].name)
		}
		return ah.pick
	}
	name := strings.TrimPrefix(key, "flag:")
	return cmp.Or(formFlagHint(f.h, name).pick, formFlagPick[name])
}

// promptKinds says, for a list of existing things, what they are called
// and how one is added; only these are ever picked for the person.
var promptKinds = map[string]struct{ noun, add string }{
	"server": {"servers", "komando host ssh add"}, "host": {"servers", "komando host ssh add"},
	"target": {"servers or services", "komando host ssh add"}, "files": {"servers or file storage", "komando host ssh add"},
	"db":    {"databases", "komando database postgres add"},
	"cache": {"caches", "komando cache redis add"}, "queue": {"message queues", "komando queue kafka add"},
	"storage": {"file storages", "komando storage s3 add"}, "cluster": {"clusters", "komando cluster kubernetes add"},
	"registry": {"registries", "komando registry oci add"}, "vpn": {"VPNs", "komando vpn KIND add"},
	"tunnel": {"tunnels", "komando host ssh tunnel start"}, "conn": {"services", "komando database postgres add"},
}

// label is a question's name as the command spells it: CONN (database),
// TARGET, --unit.
func (f *fill) label(i int) string {
	q := f.sp.qs[i]
	if name, ok := strings.CutPrefix(q.key, "flag:"); ok {
		return "--" + name
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(q.key, "arg"))
	l := f.uses[n].name
	if k := f.pick(q.key); l == "CONN" || l == "DATABASE" {
		if word := map[string]string{"db": "database", "cache": "cache", "queue": "message queue", "storage": "file storage", "cluster": "cluster", "registry": "registry"}[k]; word != "" {
			l += " (" + word + ")"
		}
	}
	return l
}

// addLine is the add command to tell a person who has none of what the
// command works on: under a provider (database mysql query) it is that
// provider's own add, not the first one of the type.
func (f *fill) addLine(add string) string {
	w, a := strings.Fields(f.key), strings.Fields(add)
	if len(w) >= 3 && len(a) == 4 && a[3] == "add" && a[1] == w[0] {
		return "komando " + w[0] + " " + w[1] + " add"
	}
	return add
}

// ask asks question i: from a list when it has one, else typed.
func (f *fill) ask(i int) (string, error) {
	q := f.sp.qs[i]
	pq := promptQ{label: f.label(i), def: formDefault(f.st, q, f.a), optional: q.optional,
		help: strings.TrimSpace(strings.Join([]string{q.ask, q.help, cmp.Or(map[bool]string{true: "For example: " + q.example}[q.example != ""], "")}, " "))}
	if q.check != nil {
		pq.check = func(v string) string { return q.check(f.st, f.a, v) }
	}
	if q.choices == nil {
		return askText(f.cl, pq)
	}
	rows := slices.DeleteFunc(q.choices(f.st, f.a), func(r pickRow) bool { return r.value == "" })
	if k, ok := promptKinds[f.pick(q.key)]; ok && !q.optional {
		var real []pickRow
		for _, r := range rows {
			if r.value != "all" && !strings.HasPrefix(r.value, "@") {
				real = append(real, r)
			}
		}
		switch {
		case len(real) == 0:
			noun, add := k.noun, f.addLine(k.add)
			if add != k.add { // under a provider: only its own entries are offered
				noun = strings.Fields(f.key)[1] + " " + noun
			}
			fmt.Fprintf(promptW(f.cl), "No %s yet: `%s`\n", noun, add)
			return "", errPromptCancel
		case len(real) == 1 && len(rows) <= 2 && !promptProtected(f.st, real[0].value):
			fmt.Fprintf(promptW(f.cl), "Using %s (the only one of your %s)\n", real[0].value, k.noun)
			return real[0].value, nil
		}
	}
	return askPick(f.cl, pq, rows, q.free)
}

// promptProtected: name is a protected server or service, which is never
// picked for the person.
func promptProtected(st *store.State, name string) bool {
	if h, ok := st.Hosts[name]; ok {
		return protectedHost(st, h)
	}
	if c, ok := st.Conns[name]; ok {
		return protectedConn(st, c)
	}
	return false
}

// argv is args with the answers added: the new arguments after those
// typed (before --, or after it for the words of a remote command), then
// the new flags. Nothing typed is changed or moved.
func (f *fill) argv(args []string) []string {
	dash := slices.Index(args, "--")
	head, tail := slices.Clone(args), []string(nil)
	if dash >= 0 {
		head, tail = slices.Clone(args[:dash]), slices.Clone(args[dash+1:])
	}
	var flags, dashed []string
	for _, i := range f.missing {
		q := f.sp.qs[i]
		v := f.a[q.key]
		if name, ok := strings.CutPrefix(q.key, "flag:"); ok {
			flags = append(flags, formFlagWords(f.cmd.Flags().Lookup(name), formFlagHint(f.h, name), v)...)
			continue
		}
		if v == "" {
			continue
		}
		n, _ := strconv.Atoi(strings.TrimPrefix(q.key, "arg"))
		words := f.argWords(n, v)
		if f.uses[n].dashes {
			dashed = append(dashed, words...)
		} else {
			head = append(head, words...)
		}
	}
	line := append(head, flags...)
	if dash >= 0 || len(dashed) > 0 {
		line = append(append(line, "--"), append(tail, dashed...)...)
	}
	return line
}

// line is the filled-in line. A new argument word that starts with -
// would be read as a flag, so it stops the fill, whatever put it there (a
// list row, a default). Typed answers are refused as they are given
// (formArgQ); this is the last check, on the line itself (Audit I-1).
func (f *fill) line(args []string) ([]string, error) {
	for _, i := range f.missing {
		key := f.sp.qs[i].key
		n, err := strconv.Atoi(strings.TrimPrefix(key, "arg"))
		if !strings.HasPrefix(key, "arg") || err != nil || f.uses[n].dashes || f.a[key] == "" {
			continue
		}
		for _, w := range f.argWords(n, f.a[key]) {
			if strings.HasPrefix(w, "-") {
				promptProblem(f.cl, fmt.Sprintf("%s %q starts with - and would be read as a flag: komando fills in nothing", f.uses[n].name, w))
				return nil, errPromptCancel
			}
		}
	}
	return f.argv(args), nil
}

// argWords is argument n's answer v as command line words.
func (f *fill) argWords(n int, v string) []string {
	var ah formArg
	if n < len(f.h.args) {
		ah = f.h.args[n]
	}
	return formArgWords(f.key, f.uses[n], ah, v)
}

// changes says whether the filled-in command changes something: a change,
// or a command that depends on a flag (--write, --read-only) set that way.
func (f *fill) changes() bool {
	k, ok := kindOf(f.cmd)
	switch {
	case !ok || k.Kind == kindChange:
		return true
	case k.Kind == kindRead:
		return false
	case f.cmd.Flags().Lookup("write") != nil:
		return f.a["flag:write"] == "true"
	}
	return f.a["flag:read-only"] != "true"
}

// targets are the servers and services the answers name.
func (f *fill) targets() []string {
	var names []string
	for k, v := range f.a {
		if p := f.pick(k); p != "" {
			if _, ok := promptKinds[p]; ok {
				names = append(names, strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })...)
			}
		}
	}
	slices.Sort(names)
	return names
}

// confirm asks before a filled-in change runs: Run it? (d runs it with
// --dry-run first and asks again). A step that cannot be undone (a T3 row
// of riskOf) then asks the typed name in the command itself, once (S-7.4);
// a T1 row a person types the name for (riskRow.typed: the command does
// not ask) asks it here instead of Run it?. A protected target asks [y/N]
// in the command itself, so it is not asked twice. A read, or a dry run,
// runs at once.
func (f *fill) confirm(filled []string) error {
	if !f.changes() || f.a["flag:dry-run"] == "true" || slices.Contains(filled, "--dry-run") {
		return nil
	}
	targets := f.targets()
	if slices.ContainsFunc(targets, func(n string) bool { return promptProtected(f.st, n) }) {
		return nil // the command asks: "web1 (protected): about to run `komando ...`, which can change it. Continue? [y/N]"
	}
	// the words after the command's own, whatever name or alias was typed
	_, words, items := lineWords(filled)
	if r := riskOf(f.cmd, words); r.typed != "" && len(targets) == 1 { // the rule table, risk.go
		if len(items) > 0 {
			items = items[1:] // what goes: the words after the target
		}
		of := r.items + " on " + targets[0]
		if len(items) == 0 {
			items, of = targets, "targets"
		}
		fmt.Fprintln(promptW(f.cl), "This "+r.typed+".")
		want, shown := typedAnswer(items, of)
		ok, err := askTypeName(f.cl, want, shown)
		if err != nil {
			return err
		}
		if !ok {
			return promptNo()
		}
		f.cl.promptConfirmed = "typed " + want + ": " + r.typed
		return nil
	}
	if f.cl.screenReviewed { // Enter on the review was the yes to Run it?
		f.cl.promptConfirmed = screenYes
		return nil
	}
	for {
		v, err := askRun(f.cl)
		if err != nil {
			return err
		}
		switch v {
		case "y":
			f.cl.promptConfirmed = "Run it?"
			return nil
		case "n":
			return promptNo()
		}
		dry := formDry([][]string{filled})
		fmt.Fprintln(promptW(f.cl), "$ komando "+out.MaskSecrets(pickCommandLine(out.MaskWords(dry))))
		if self, err := os.Executable(); err == nil {
			_, _ = pickRunOne(f.cl, self, dry)
		}
	}
}

// promptNo is a no to a question komando asked before running something:
// exit 6, like a no at any safety question (S-8.9). Ctrl-C there is
// promptStopped (CANCELLED, exit 1).
func promptNo() error {
	return (&out.Error{Code: "DECLINED", Message: "not run: the person said no; nothing was changed", Hint: "run it again to be asked again", Exit: out.ExitPolicy}).NoFlag().Cancel("Cancelled. Nothing was changed.")
}

// promptStopped is a stop at a question: Ctrl-C, no answer, too many wrong
// answers.
func promptStopped(err error) error {
	var oe *out.Error
	var done fillDone
	if errors.As(err, &oe) || errors.As(err, &done) {
		return err
	}
	return (&out.Error{Code: "CANCELLED", Message: "interrupted; nothing was run", Hint: "run it again", Exit: out.ExitError}).Cancel("Stopped. Nothing was run.")
}
