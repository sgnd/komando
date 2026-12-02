package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/interactive"
)

// emptyOf is the offer of the argument key of the command at path, on an
// empty data folder: its text and the command it adds with, and what the
// list under it holds.
func emptyOf(t *testing.T, key string, path ...string) (*interactive.Empty, []interactive.Row) {
	t.Helper()
	spec, _ := screenFormOf(t, path...)
	f := fieldOf(t, spec, key)
	if f.Rows == nil {
		t.Fatalf("%s %s is no pick list", strings.Join(path, " "), key)
	}
	return f.Empty, f.Rows(interactive.Answers{})
}

// On an empty data folder a pick of what is saved says so and offers the
// add command of that kind (UX pass 1, item 2): list and host ssh exec no
// longer show a list with the single row all.
func TestScreenFormEmptyFolderOffersToAdd(t *testing.T) {
	invHome(t)
	saved := promptable
	promptable = func(*call, string) bool { return true }
	t.Cleanup(func() { promptable = saved; endCommand() })
	for _, c := range []struct {
		path []string
		key  string
		want string
		add  []string
	}{
		{[]string{"host", "ssh", "exec"}, "arg0", "No servers yet. Enter adds one (komando host ssh add).", []string{"host", "ssh", "add"}},
		{[]string{"list"}, "arg0", "Nothing saved yet. Enter adds a server (komando host ssh add).", []string{"host", "ssh", "add"}},
		{[]string{"database", "postgres", "query"}, "arg0", "No databases yet. Enter adds one (komando database postgres add).", []string{"database", "postgres", "add"}},
		{[]string{"cache", "redis", "raw"}, "arg0", "No caches yet. Enter adds one (komando cache redis add).", []string{"cache", "redis", "add"}},
		{[]string{"credential", "password", "show"}, "arg0", "No passwords yet. Enter adds one (komando credential password add).", []string{"credential", "password", "add"}},
	} {
		e, rows := emptyOf(t, c.key, c.path...)
		name := strings.Join(c.path, " ")
		if len(rows) != 0 {
			t.Errorf("%s: an empty data folder gives a list of %d row(s): %v", name, len(rows), rows)
		}
		if e == nil || e.Text != c.want || !slices.Equal(e.Path, c.add) {
			t.Errorf("%s: offer %+v, want %q adding with %q", name, e, c.want, c.add)
		}
	}
}

// With one thing of the kind saved the list is a list again, rows and all.
func TestScreenFormSavedThingIsAList(t *testing.T) {
	fillTest(t)
	_, rows := emptyOf(t, "arg0", "host", "ssh", "exec")
	var values []string
	for _, r := range rows {
		values = append(values, r.Value)
	}
	if !slices.Contains(values, "web1") || !slices.Contains(values, "all") {
		t.Errorf("host ssh exec offers %q, want the saved servers and all", values)
	}
}

// Every command whose form picks something saved says so when there is
// nothing: no form has a list of only all, groups or no rows at all (the
// families: servers, databases, caches, queues, buckets, clusters,
// registries, VPNs, credentials), and the command an offer adds with is a
// built command with a form of its own.
func TestScreenFormEveryPickHasAnOfferWhenEmpty(t *testing.T) {
	invHome(t)
	saved := promptable
	promptable = func(*call, string) bool { return true }
	t.Cleanup(func() { promptable = saved; endCommand() })
	fams := map[string]bool{}
	for _, l := range treeLeaves(tcl) {
		s := &screenForms{cl: tcl}
		spec, ok := s.form(l.Key.Path())
		if !ok {
			continue
		}
		name := strings.Join(l.Key.Path(), " ")
		for _, f := range spec.Fields {
			if f.Rows == nil || !strings.HasPrefix(f.Key, "arg") || f.Show != nil && !f.Show(interactive.Answers{}) {
				continue
			}
			rows := f.Rows(interactive.Answers{})
			onlyAll := len(rows) > 0
			for _, r := range rows {
				onlyAll = onlyAll && (r.Value == "all" || strings.HasPrefix(r.Value, "@"))
			}
			switch {
			case f.Empty == nil && onlyAll:
				t.Errorf("%s %s: a list of only all on an empty data folder", name, f.Key)
			case f.Empty != nil && len(rows) != 0:
				t.Errorf("%s %s: has an offer and still %d row(s) with nothing saved", name, f.Key, len(rows))
			case f.Empty != nil:
				fams[f.Empty.Text] = true
				if !strings.HasPrefix(f.Empty.Text, "No ") && !strings.HasPrefix(f.Empty.Text, "Nothing saved yet") {
					t.Errorf("%s %s: the offer says %q", name, f.Key, f.Empty.Text)
				}
				if f.Empty.Path != nil {
					if add, ok := leafAt(f.Empty.Path); !ok || add.State != capability.Built || add.Verb != "add" {
						t.Errorf("%s %s: the offer adds with %v, which is no built add command", name, f.Key, f.Empty.Path)
					}
					if _, ok := (&screenForms{cl: tcl}).form(f.Empty.Path); !ok && !strings.HasPrefix(strings.Join(f.Empty.Path, " "), "credential") {
						t.Errorf("%s %s: the add command %v has no form", name, f.Key, f.Empty.Path)
					}
				}
			}
		}
	}
	if len(fams) == 0 {
		t.Fatal("no form offers anything on an empty data folder")
	}
}

// On the real tree, typing post on the first screen finds database postgres
// (UX pass 1, item 1), with the command's own short help beside it.
func TestFirstScreenSearchFindsDatabasePostgres(t *testing.T) {
	invHome(t)
	m := interactive.NewMenu(treeLeaves(tcl))
	m.SetText(treeText(tcl))
	m.SetGroups(screenGroups(), menuOutside)
	for _, r := range "/post" {
		m.Key(term.Key{Kind: term.KeyRune, Rune: r})
	}
	var labels []string
	for _, r := range m.List().Shown() {
		labels = append(labels, r.Label)
	}
	if len(labels) < 3 || labels[0] != "database › postgres" || !slices.Contains(labels, "database › postgres › add") {
		t.Fatalf("a search for post shows %q, want database › postgres first and its commands after", labels)
	}
	if m.List().Shown()[0].Detail == "" {
		t.Error("the row of database postgres has no text beside it")
	}
}

// The capability table says which commands only read: their forms carry it
// (UX pass 1, item 6), and no command that changes something does. A line
// taken with no review is not counted as one the person saw whole.
func TestScreenFormReadsComesFromTheCapabilityTable(t *testing.T) {
	fillTest(t)
	reads, changes := 0, 0
	for _, l := range treeLeaves(tcl) {
		s := &screenForms{cl: tcl}
		spec, ok := s.form(l.Key.Path())
		if !ok {
			continue
		}
		name := strings.Join(l.Key.Path(), " ")
		only := capability.Highest(l.Key) == capability.Read
		if spec.Reads && !only {
			t.Errorf("%s: the form says it only reads, the capability table says up to tier %v", name, capability.Highest(l.Key))
		}
		if spec.Reads {
			reads++
		} else {
			changes++
		}
	}
	if reads == 0 || changes == 0 {
		t.Fatalf("%d forms read, %d do not: want both kinds", reads, changes)
	}
	for _, path := range [][]string{{"doctor"}, {"status"}, {"host", "ssh", "list"}} {
		spec, _ := screenFormOf(t, path...)
		if !spec.Reads {
			t.Errorf("%s only reads but its form does not say so", strings.Join(path, " "))
		}
	}
	for _, path := range [][]string{{"host", "ssh", "exec"}, {"group", "create"}, {"host", "ssh", "remove"}} {
		spec, _ := screenFormOf(t, path...)
		if spec.Reads {
			t.Errorf("%s changes something but its form says it only reads", strings.Join(path, " "))
		}
	}
	spec, s := screenFormOf(t, "doctor")
	line := spec.Line(interactive.Answers{})
	if !s.reviewed(line.Words) {
		t.Fatal("the line built is not the one a review would show")
	}
	spec.Unreviewed()
	if s.reviewed(line.Words) {
		t.Error("a line taken with no review is counted as reviewed")
	}
}
