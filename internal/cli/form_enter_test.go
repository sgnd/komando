package cli

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/store"
)

// formEnter is what Enter alone answers q with on a form: its default,
// else the row the list starts on (its first), else nothing.
func formEnter(st *store.State, q formQ, a formAnswers) string {
	if d := formDefault(st, q, a); d != "" {
		return d
	}
	if q.choices != nil {
		if rows := q.choices(st, a); len(rows) > 0 {
			return rows[0].value
		}
	}
	return ""
}

// enterState is a list with something in every pick list an edit offers:
// servers, a group, a saved key, a server that reaches through another.
func enterState() *store.State {
	st := testState()
	st.Keys = map[string]*store.Key{"my-vps-key": {Name: "my-vps-key", Path: "/keys/my-vps-key"}}
	st.Hosts["web-2"].Via = "web-1"
	return st
}

// F3 of the person end-to-end read: an edit walked with Enter alone, after
// its target, changes nothing: no flag on its line. Before, Enter took the
// first row of the Key and Reached lists, and `host ssh edit` turned a
// password server into a key server reached through another one. Every
// edit command of the tree, every question, More options too.
func TestEditFormEnterOnlyChangesNothing(t *testing.T) {
	st := enterState()
	n := 0
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, s := range c.Commands() {
			walk(s)
			if s.Name() != "edit" || !s.Runnable() || s.Hidden {
				continue
			}
			n++
			sp := formCmdSpec(s)
			a := formAnswers{}
			for _, q := range sp.qs {
				if !q.visible(st, a) {
					continue
				}
				if strings.HasPrefix(q.key, "arg") {
					a[q.key] = formSample(st, q, a) // the target the person picks
					continue
				}
				a[q.key] = formEnter(st, q, a)
			}
			for _, line := range sp.build(st, a) {
				for _, w := range line {
					if strings.HasPrefix(w, "-") {
						t.Errorf("%s: Enter alone changes %s: `komando %s`", commandKey(s), w, pickCommandLine(line))
					}
				}
			}
		}
	}
	walk(newRoot(tcl))
	if n < 10 {
		t.Errorf("only %d edit commands", n)
	}
}

// The same rule for every form: a question that may stay empty and is
// picked from a list, with no default, starts on a row for no answer, so
// Enter never picks a saved thing nobody chose. Command forms and the add
// forms both.
func TestFormOptionalListStartsEmpty(t *testing.T) {
	st := enterState()
	saveless := func(source string, sp formSpec) {
		a := formAnswers{}
		for _, q := range sp.qs {
			if !q.visible(st, a) {
				continue
			}
			if q.optional && q.choices != nil && formDefault(st, q, a) == "" {
				if rows := q.choices(st, a); len(rows) > 0 && rows[0].value != "" {
					t.Errorf("%s: %s starts on %q, which Enter takes", source, q.key, rows[0].value)
				}
			}
			a[q.key] = formSample(st, q, a)
		}
	}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, s := range c.Commands() {
			walk(s)
			if s.Runnable() && !s.Hidden && s.Name() != "help" {
				saveless(commandKey(s), formCmdSpec(s))
			}
		}
	}
	walk(newRoot(tcl))
	invHome(t)
	saveSecrets(t, "ca-1") // a saved credential the CA list of a cache offers
	for _, g := range formGroups(tcl) {
		for _, k := range g.kinds {
			sp := k.spec(tcl)
			saveless(sp.title, sp)
		}
	}
}

// An edit's "Leave it as it is" row says what the entry has now.
func TestEditFormShowsWhatItHasNow(t *testing.T) {
	st := enterState()
	root := newRoot(tcl)
	cmd := findCmd(t, root, "host", "ssh", "edit")
	sp := formCmdSpec(cmd)
	a := formAnswers{"arg0": "web-2"}
	for _, q := range sp.qs {
		if q.key != "flag:via" {
			continue
		}
		rows := q.choices(st, a)
		if len(rows) == 0 || rows[0].label != "Leave it as it is" || !strings.Contains(rows[0].detail, "web-1") {
			t.Errorf("the via list starts on %+v", rows)
		}
		return
	}
	t.Fatal("host ssh edit asks no --via")
}

// A blank answer (a stray space) is no answer: it never becomes a flag.
func TestFormBlankAnswerIsNoFlag(t *testing.T) {
	st := enterState()
	cmd := findCmd(t, newRoot(tcl), "host", "ssh", "edit")
	line := formCmdSpec(cmd).build(st, formAnswers{"arg0": "web-2", "flag:notes": " "})[0]
	if strings.Contains(strings.Join(line, " "), "--notes") {
		t.Errorf("`komando %s`", pickCommandLine(line))
	}
}

// A note typed with spaces around it is kept without them.
func TestFormNotesAreTrimmed(t *testing.T) {
	st := enterState()
	cmd := findCmd(t, newRoot(tcl), "host", "ssh", "edit")
	line := formCmdSpec(cmd).build(st, formAnswers{"arg0": "web-2", "flag:notes": " hello "})[0]
	if got := strings.Join(line, " "); !strings.Contains(got, "--notes=hello") || strings.Contains(got, "--notes= ") {
		t.Errorf("`komando %s`", got)
	}
}
