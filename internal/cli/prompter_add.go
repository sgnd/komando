package cli

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/store"
)

// `komando host ssh add` (database postgres add, cache redis add, vpn
// wireguard add ...) typed alone by a person at a terminal asks that
// kind's own questions, one line each: a name, the address or the parts of
// a URL, how to log in, whether it is production. The answers make
// ordinary command lines, shown before they run (the add, then the test
// that shows it works), so the person learns them. A password is never
// asked here: the add command asks it itself, hidden (--ask-password).

// formAddCmd says whether cmd is an add that has questions of its own: its
// hint carries a form (a server, a conn type's provider, a VPN kind).
func formAddCmd(cmd *cobra.Command) bool {
	h, ok := hintOf(commandKey(cmd))
	return ok && h.form != nil
}

// formAddGroups are the add forms an add command offers.
func formAddGroups(cmd *cobra.Command) []formGroup {
	h, _ := hintOf(commandKey(cmd))
	if h.form == nil {
		return nil
	}
	return h.form(callOf(cmd))
}

// promptAdd asks an add command's questions, shows the lines, asks Run it?
// and runs them here. It ends with fillDone and the exit code (or a cancel).
func promptAdd(st *store.State, cmd *cobra.Command) error {
	cl := callOf(cmd)
	sp, err := promptAddKind(cl, formAddGroups(cmd))
	if err != nil {
		return err
	}
	a := formAnswers{}
	for i, q := range sp.qs {
		if !q.visible(st, a) {
			continue
		}
		if q.advanced && (q.optional || formDefault(st, q, a) != "" || formEmptyRow(st, q, a)) {
			if d := formDefault(st, q, a); d != "" {
				a[q.key] = d
			}
			continue // a rarer option: its default, or typed on the command line later
		}
		v, err := promptAddAsk(cl, st, sp, a, i)
		if err != nil {
			return err
		}
		a[q.key] = v
	}
	return promptAddRun(cl, st, sp, a, formBuild(st, sp, a), false)
}

// promptAddRun shows an add form's lines, asks Run it? and runs them here,
// each as a komando command of its own. reviewed: the person saw the lines
// on the interactive screen's review and pressed Enter there, which is the
// yes to Run it?. It ends with fillDone and the exit code (or a cancel).
func promptAddRun(cl *call, st *store.State, sp formSpec, a formAnswers, cmds [][]string, reviewed bool) error {
	if !reviewed { // the review of the screen showed them, and each is printed as it runs
		for _, c := range cmds {
			fmt.Fprintln(promptW(cl), "$ komando "+screenShown(c))
		}
		for _, n := range formNotes(st, sp, a) {
			promptProblem(cl, n)
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cl.promptConfirmed = ""
	if reviewed {
		cl.promptConfirmed = screenYes
	}
	for cl.promptConfirmed == "" {
		v, err := askRun(cl)
		if err != nil {
			return err
		}
		switch v {
		case "n":
			return promptNo()
		case "y":
			cl.promptConfirmed = "Run it?"
		default:
			_, _ = pickRunOne(cl, self, formDry(cmds))
		}
	}
	code, reason, err := formRunSpec(cl, self, st, sp, a, cmds)
	if err != nil {
		return err
	}
	if rm := formRemoveCmd(cmds); code != 0 && reason != "" && rm != nil {
		path, name := rm[0]+" "+rm[1], rm[3]
		fmt.Fprintf(promptW(cl), "\n%s did not answer: %s\nIt stays in your list. What next:\n", name, reason)
		for _, l := range [][2]string{
			{"komando " + path + " edit " + name, "change how komando reaches it"},
			{"komando test " + name, "test it again"},
			{"komando " + rm[0] + " " + rm[1] + " remove " + name, "take it out of your list"}} {
			fmt.Fprintf(promptW(cl), "  %-*s  %s\n", len("komando "+path+" edit "+name), l[0], l[1])
		}
	}
	return fillDone{code: code}
}

// promptAddKind asks what to add when the command offers more than one
// kind: a database, then which one.
func promptAddKind(cl *call, groups []formGroup) (formSpec, error) {
	if len(groups) == 0 {
		return formSpec{}, errPromptCancel
	}
	g := groups[0]
	if len(groups) > 1 {
		var rows []pickRow
		for _, x := range groups {
			rows = append(rows, pickRow{label: x.label, detail: x.detail, value: x.label})
		}
		v, err := askPick(cl, promptQ{label: "KIND"}, rows, false)
		if err != nil {
			return formSpec{}, err
		}
		g = groups[slices.IndexFunc(groups, func(x formGroup) bool { return x.label == v })]
	}
	if len(g.kinds) == 1 {
		return g.kinds[0].spec(cl), nil
	}
	var rows []pickRow
	for _, k := range g.kinds {
		rows = append(rows, pickRow{label: k.label, detail: k.detail, value: k.label})
	}
	v, err := askPick(cl, promptQ{label: cmp.Or(strings.TrimSuffix(g.ask, "?"), "Which kind"), help: g.ask}, rows, false)
	if err != nil {
		return formSpec{}, err
	}
	return g.kinds[slices.IndexFunc(g.kinds, func(k formKind) bool { return k.label == v })].spec(cl), nil
}

// promptAddAsk asks one question of an add form: its short name, with an
// example, the question and its help on ?.
func promptAddAsk(cl *call, st *store.State, sp formSpec, a formAnswers, i int) (string, error) {
	q := sp.qs[i]
	label, def := q.label, formDefault(st, q, a)
	if q.example != "" && q.choices == nil && def == "" {
		label += ", like " + q.example
	}
	pq := promptQ{label: label, def: def, optional: q.optional, help: strings.TrimSpace(q.ask + " " + q.help)}
	check := func(v string) string {
		if q.check == nil {
			return ""
		}
		return q.check(st, a, v)
	}
	if q.choices == nil {
		pq.check = func(v string) string {
			if clean, found := pastedSecret(v); q.addr && found {
				v = clean
			}
			return check(v)
		}
		ask := askText
		if q.addr { // a pasted user:password@ is never drawn
			ask = func(cl *call, pq promptQ) (string, error) {
				return askMasked(cl, pq, func(s string) string { c, _ := pastedSecret(s); return c })
			}
		}
		v, err := ask(cl, pq)
		if clean, found := pastedSecret(v); q.addr && found {
			fmt.Fprintln(promptW(cl), "  ! a password was in it: komando took it out and kept nothing.\n    Pick A password below; komando then asks for it, hidden.")
			v = clean
		}
		return v, err
	}
	pq.check = check
	rows := q.choices(st, a)
	if !q.optional {
		rows = slices.DeleteFunc(slices.Clone(rows), func(r pickRow) bool { return r.value == "" && !formEmptyRow(st, q, a) })
	}
	if pq.def == "" && formEmptyRow(st, q, a) {
		pq.optional = true // its list has a row for no answer ("Directly")
	}
	return askPick(cl, pq, rows, q.free)
}
