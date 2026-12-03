package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// Every form that offers a private key file offers the paste row next to
// it, both from keySourceRows: a list row (the add-server form's login) or
// a kind of the form (credential key add). A form that offers only a file
// fails here.
func TestFormKeyFileHasPaste(t *testing.T) {
	invHome(t)
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	st.Keys["k"] = &store.Key{Name: "k"} // so every key row shows
	file, paste := keySourceRows()[0], keySourceRows()[1]
	offersFile := func(label, detail string) bool {
		return strings.Contains(strings.ToLower(label+" "+detail), "key file")
	}
	groups := formGroups(tcl)
	for _, h := range formHints {
		if h.form != nil {
			groups = append(groups, h.form(tcl)...)
		}
	}
	found := 0
	for _, g := range groups {
		var kinds []string
		for _, k := range g.kinds {
			kinds = append(kinds, k.label)
		}
		for _, k := range g.kinds {
			if offersFile(k.label, k.detail) {
				found++
				if !slices.Contains(kinds, paste.label) {
					t.Errorf("%s offers %q without %q", g.label, k.label, paste.label)
				}
			}
			for _, q := range k.spec(tcl).qs {
				if q.choices == nil {
					continue
				}
				rows := q.choices(st, formAnswers{})
				for _, r := range rows {
					if offersFile(r.label, r.detail) {
						found++
						if !slices.Contains(rows, paste) || !slices.Contains(rows, file) {
							t.Errorf("%s, %s: %q offers a key file without the rows of keySourceRows", g.label, k.label, q.ask)
						}
					}
				}
			}
		}
	}
	if found < 2 { // the add-server form and the credential key add form
		t.Errorf("found %d forms that offer a key file, want at least 2", found)
	}
}

// The add-server form's paste row adds the key first, under its own name,
// then the server with --key, then the test; the key's text is in none of
// the lines (it is asked hidden when the first line runs).
func TestFormServerPastedKey(t *testing.T) {
	invHome(t)
	st, _ := loadState()
	sp := serverSSHForm(tcl)
	a := formAnswers{"name": "web1", "address": "10.0.0.5", "user": "root", "port": "22", "login": "paste", "keyname": "web1-key"}
	got := sp.build(st, a)
	want := [][]string{{"credential", "key", "add", "web1-key"}, {"host", "ssh", "add", "web1", "root@10.0.0.5", "--key", "web1-key"}, {"test", "web1"}}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("lines %q, want %q", got, want)
	}
	q := sp.qs[slices.IndexFunc(sp.qs, func(q formQ) bool { return q.key == "keyname" })]
	if !q.visible(st, a) || q.visible(st, formAnswers{"login": "file"}) {
		t.Error("the key's name is asked only for a pasted key")
	}
	if d := formDefault(st, q, a); d != "web1-key" {
		t.Errorf("default name %q", d)
	}
	st.Keys["web1-key"] = &store.Key{Name: "web1-key"}
	if p := q.check(st, a, "web1-key"); p == "" {
		t.Error("a taken key name is accepted")
	}
	if kept := formKept([][]string{{"credential", "key", "add", "web1-key"}}); len(kept) != 1 || !strings.Contains(kept[0], "web1-key") {
		t.Errorf("the key kept when the server add failed is not named: %q", kept)
	}
}

// The credential key add form picks the way first: a file builds the
// command with FILE, a pasted key without it.
func TestFormKeyAddKinds(t *testing.T) {
	invHome(t)
	st, _ := loadState()
	groups := keyAddForms(tcl)
	if len(groups) != 1 || len(groups[0].kinds) != 2 {
		t.Fatalf("%+v", groups)
	}
	file := groups[0].kinds[0].spec(tcl).build(st, formAnswers{"name": "work", "file": "/tmp/id_work", "pass": "work-pass"})
	paste := groups[0].kinds[1].spec(tcl).build(st, formAnswers{"name": "deploy"})
	if !slices.Equal(file[0], []string{"credential", "key", "add", "work", formAbs("/tmp/id_work"), "--passphrase-credential", "work-pass"}) ||
		len(paste) != 1 || !slices.Equal(paste[0], []string{"credential", "key", "add", "deploy"}) {
		t.Errorf("file %q, paste %q", file, paste)
	}
}
