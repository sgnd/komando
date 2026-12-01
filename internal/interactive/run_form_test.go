package interactive

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

// queryForm is the form internal/cli would make for database postgres
// query: a database picked from the saved names, the SQL typed. Its line
// is the command's words with the answers after them; lines counts the
// lines it was asked for.
func queryForm(lines *int) func(path []string) (FormSpec, bool) {
	return func(path []string) (FormSpec, bool) {
		if strings.Join(path, " ") != "database postgres query" {
			return FormSpec{Title: "komando " + strings.Join(path, " "), Line: func(Answers) Line {
				return Line{Words: path, Shown: []string{strings.Join(path, " ")}}
			}}, path[len(path)-1] != "exec"
		}
		return FormSpec{
			Title: "komando database postgres query",
			Fields: []Field{
				{Key: "arg0", Ask: "Database", Rows: rows(dbRows...), Required: true},
				{Key: "arg1", Ask: "Query", Example: "select 1", Required: true},
			},
			Line: func(a Answers) Line {
				if lines != nil {
					*lines++
				}
				w := append(slices.Clone(path), a["arg0"], a["arg1"])
				return Line{Words: w, Shown: []string{strings.Join(w, " ")}, Tier: "This only reads."}
			},
		}, true
	}
}

// The leaf opens its form, then the review; Enter on the review returns
// the whole line, with the answers, as the person would have typed it.
func TestBuildFormThenReview(t *testing.T) {
	// postgres opens; its leaves are list, query: down to query
	keys := join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyDown, term.KeyEnter),
		kinds(term.KeyDown, term.KeyEnter), text("select 1"), kinds(term.KeyEnter), // the form
		kinds(term.KeyEnter)) // the review
	f := newFake(keys...)
	got, err := Build(f, testLeaves(), Options{Form: queryForm(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"database", "postgres", "query", "users", "select 1"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q", got, want)
	}
	s := f.out.String()
	for _, want := range []string{"Database:", "Query, like select 1:", "Run this?", "$ komando database postgres query users select 1", "This only reads."} {
		if !strings.Contains(s, want) {
			t.Errorf("never drawn: %q\n%q", want, s)
		}
	}
	if !strings.HasSuffix(s, "\r\x1b[J") {
		t.Errorf("the rows stay on the screen: %q", s)
	}
}

// Esc on the review goes back to the form with every answer kept: Enter
// at once shows the review of the same line again.
func TestBuildReviewEscKeepsTheAnswers(t *testing.T) {
	n := 0
	keys := join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyDown, term.KeyEnter),
		kinds(term.KeyDown, term.KeyEnter), text("select 1"), kinds(term.KeyEnter),
		kinds(term.KeyEsc),   // back to the form, on its last field
		kinds(term.KeyEnter), // the SQL kept: the review again
		kinds(term.KeyEnter))
	got, err := Build(newFake(keys...), testLeaves(), Options{Form: queryForm(&n)})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"database", "postgres", "query", "users", "select 1"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q", got, want)
	}
	if n != 2 {
		t.Errorf("the line was built %d times, want 2 (once per review)", n)
	}
}

// Esc on the form's first field, with nothing typed, goes back to the menu
// where it was; Ctrl-C on the form or the review stops: nothing runs.
func TestBuildFormEscAndCtrlC(t *testing.T) {
	open := join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyDown, term.KeyEnter))
	// Esc on the database list: the menu of postgres again; Enter on list
	f := newFake(join(open, kinds(term.KeyEsc, term.KeyUp, term.KeyEnter, term.KeyEnter))...)
	got, err := Build(f, testLeaves(), Options{Form: queryForm(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"database", "postgres", "list"}; !slices.Equal(got, want) {
		t.Fatalf("after Esc on the form: words = %q, want %q", got, want)
	}
	for name, ks := range map[string][]term.Key{
		"form":   join(open, kinds(term.KeyInterrupt)),
		"review": join(open, kinds(term.KeyEnter), text("x"), kinds(term.KeyEnter, term.KeyInterrupt)),
	} {
		got, err := Build(newFake(ks...), testLeaves(), Options{Form: queryForm(nil)})
		if !errors.Is(err, ErrStop) || got != nil {
			t.Errorf("Ctrl-C on the %s: got %q, %v; want ErrStop", name, got, err)
		}
	}
}

// A command with nothing to ask goes straight to the review; Esc there
// goes back to the menu.
func TestBuildNoFieldsGoesToTheReview(t *testing.T) {
	// database postgres list: no fields. Esc on the review, Esc (menu up), then
	// database again, list, Enter on the review.
	keys := join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyEnter), // list
		kinds(term.KeyEsc), // the review of list: back to the postgres menu
		kinds(term.KeyEnter, term.KeyEnter))
	got, err := Build(newFake(keys...), testLeaves(), Options{Form: func(path []string) (FormSpec, bool) {
		return FormSpec{Title: "komando " + strings.Join(path, " "), Line: func(Answers) Line {
			return Line{Words: path, Shown: []string{strings.Join(path, " ")}}
		}}, true
	}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"database", "postgres", "list"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q", got, want)
	}
}

// A form internal/cli cannot make (false) gives the words of the command,
// as before: the line questions ask the rest.
func TestBuildNoFormGivesTheWords(t *testing.T) {
	keys := kinds(term.KeyDown, term.KeyEnter, term.KeyEnter, term.KeyEnter) // host ssh exec
	got, err := Build(newFake(keys...), testLeaves(), Options{Form: queryForm(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"host", "ssh", "exec"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q", got, want)
	}
}

// Answers that make no line keep the form open and say why; nothing is
// reviewed or returned.
func TestBuildLineProblemStaysOnTheForm(t *testing.T) {
	spec := func(path []string) (FormSpec, bool) {
		return FormSpec{Title: "komando x", Fields: []Field{{Key: "arg0", Ask: "Name?", Required: true}},
			Line: func(Answers) Line { return Line{Problem: "a name here cannot start with -"} }}, true
	}
	keys := join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyEnter), text("-x"), kinds(term.KeyEnter, term.KeyInterrupt))
	f := newFake(keys...)
	if got, err := Build(f, testLeaves(), Options{Form: spec}); !errors.Is(err, ErrStop) || got != nil {
		t.Fatalf("got %q, %v; want the form to stay until Ctrl-C", got, err)
	}
	if s := f.out.String(); !strings.Contains(s, "! a name here cannot start with -") || strings.Contains(s, "Run this?") {
		t.Errorf("the problem is not on the form, or a review was drawn:\n%q", s)
	}
}

// A field that is needed only with some answers stops Enter while it is
// empty, as a required one does.
func TestFormNeededField(t *testing.T) {
	f := NewForm("komando x", []Field{
		{Key: "flag:file", Ask: "File?"},
		{Key: "arg0", Ask: "SQL?", Needed: func(a Answers) bool { return a["flag:file"] == "" }},
	})
	fkey(f, term.KeyEnter) // no file
	if r, _ := fkey(f, term.KeyEnter); r != Stay || f.problem == "" {
		t.Fatalf("an empty needed field gave %v, problem %q", r, f.problem)
	}
	g := NewForm("komando x", []Field{
		{Key: "flag:file", Ask: "File?"},
		{Key: "arg0", Ask: "SQL?", Needed: func(a Answers) bool { return a["flag:file"] == "" }},
	})
	ftyped(g, "q.sql")
	fkey(g, term.KeyEnter)
	if r, a := fkey(g, term.KeyEnter); r != Take || a["flag:file"] != "q.sql" {
		t.Fatalf("with a file the SQL is not needed: %v %v", r, a)
	}
}

// A list in the form fits the window it is drawn in.
func TestFormListFitsTheWindow(t *testing.T) {
	var many []Row
	for i := range 40 {
		many = append(many, Row{Value: string(rune('a' + i%26)), Label: strings.Repeat("x", i%7+1)})
	}
	f := NewForm("komando x", []Field{{Key: "arg0", Ask: "Which?", Help: "one of them", Rows: rows(many...)}})
	for _, h := range []int{12, 19, 24} {
		f.Resize(80, h)
		if n := len(DrawForm(f, Style{Width: 80})); n > h-1 {
			t.Errorf("height %d: %d lines drawn", h, n)
		}
	}
}

// A form whose fields are all hidden with no answers asks nothing: the
// review comes at once, and Esc there goes back to the menu.
func TestBuildHiddenFieldsGoToTheReview(t *testing.T) {
	hidden := func(path []string) (FormSpec, bool) {
		return FormSpec{Title: "komando x", Fields: []Field{{Key: "arg0", Ask: "Name?", Show: func(Answers) bool { return false }}},
			Line: func(Answers) Line { return Line{Words: path, Shown: []string{strings.Join(path, " ")}} }}, true
	}
	keys := join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyEnter), kinds(term.KeyEsc, term.KeyEnter, term.KeyEnter))
	got, err := Build(newFake(keys...), testLeaves(), Options{Form: hidden})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"database", "postgres", "list"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q", got, want)
	}
}

// A command typed with something missing opens its form at once, with no
// menu; Esc out of it leaves, nothing runs.
func TestBuildPathOpensTheFormAtOnce(t *testing.T) {
	path := []string{"database", "postgres", "query"}
	keys := join(kinds(term.KeyEnter), text("select 1"), kinds(term.KeyEnter, term.KeyEnter))
	f := newFake(keys...)
	got, err := Build(f, nil, Options{Form: queryForm(nil), Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"database", "postgres", "query", "orders", "select 1"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q", got, want)
	}
	if strings.Contains(f.out.String(), "Enter open") {
		t.Errorf("the menu was drawn:\n%q", f.out.String())
	}
	got, err = Build(newFake(kinds(term.KeyEsc)...), nil, Options{Form: queryForm(nil), Path: path})
	if !errors.Is(err, ErrQuit) || got != nil {
		t.Errorf("Esc on the form: %q, %v; want ErrQuit", got, err)
	}
}

// N6 (second read): a list field below answered lines stays inside the
// window too, at its last field, with a refusal and with ?, at 80x12,
// 80x19 and 80x24: at most h-1 lines, the rule of every screen.
func TestFormListAfterAnswersFitsTheWindow(t *testing.T) {
	many := make([]Row, 40)
	for i := range many {
		many[i] = Row{Value: fmt.Sprint("db", i), Label: fmt.Sprint("db", i), Detail: "postgres"}
	}
	for _, h := range []int{12, 19, 24} {
		for _, extra := range []string{"", "refused", "?"} {
			fields := []Field{{Key: "name", Ask: "Name", Example: "x"}, {Key: "user", Ask: "User", Example: "x"}, {Key: "address", Ask: "Address", Example: "x"},
				{Key: "db", Ask: "Database", Rows: rows(many...), Check: func(_ Answers, v string) string {
					if v == "db0" {
						return "db0 is not offered here"
					}
					return ""
				}}}
			f := NewForm("komando x", fields)
			f.Resize(80, h)
			for _, a := range []string{"a", "b", "c"} {
				ftyped(f, a)
				fkey(f, term.KeyEnter)
			}
			switch extra {
			case "refused":
				fkey(f, term.KeyEnter) // db0
			case "?":
				ftyped(f, "?")
			}
			if lines := DrawForm(f, Style{Width: 80}); len(lines) > h-1 {
				t.Errorf("80x%d %s: %d lines:\n%s", h, extra, len(lines), strings.Join(lines, "\n"))
			}
		}
	}
}

// moreForm is a command with one main field and one advanced one.
func moreForm(reads bool, unreviewed *int) func([]string) (FormSpec, bool) {
	return func(path []string) (FormSpec, bool) {
		return FormSpec{Title: "komando x", Reads: reads, Unreviewed: func() { *unreviewed++ },
			Fields: []Field{{Key: "arg0", Ask: "Name", Required: true}, {Key: "flag:limit", Ask: "Limit", Advanced: true}},
			Line: func(a Answers) Line {
				words := append(slices.Clone(path), a["arg0"])
				if a["flag:limit"] != "" {
					words = append(words, "--limit="+a["flag:limit"])
				}
				return Line{Words: words, Shown: []string{strings.Join(words, " ")}}
			}}, true
	}
}

// After the last main field the review comes, with no More options? between;
// O on it asks the advanced field, and the review comes again with its answer.
func TestBuildOOnTheReviewAsksTheMoreOptions(t *testing.T) {
	var unreviewed int
	keys := join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyEnter), text("web1"), kinds(term.KeyEnter), text("o"), text("5"), kinds(term.KeyEnter, term.KeyEnter))
	f := newFake(keys...)
	got, err := Build(f, testLeaves(), Options{Form: moreForm(false, &unreviewed)})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"database", "postgres", "list", "web1", "--limit=5"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q", got, want)
	}
	if s := f.out.String(); strings.Contains(s, "More options?") || strings.Count(s, "Run this?") < 2 {
		t.Errorf("More options? was asked, or the review did not come twice:\n%q", s)
	}
	if unreviewed != 0 {
		t.Error("a reviewed line was counted as unreviewed")
	}
}

// A command with nothing to ask goes straight to the review (no More
// options? first); Esc there goes back to the menu.
func TestBuildNothingToAskGoesStraightToTheReview(t *testing.T) {
	var unreviewed int
	spec := func(path []string) (FormSpec, bool) {
		return FormSpec{Title: "komando doctor", Fields: []Field{{Key: "flag:fix", Ask: "Fix", Advanced: true}},
			Line: func(Answers) Line { return Line{Words: path, Shown: []string{strings.Join(path, " ")}} }}, true
	}
	_ = unreviewed
	keys := join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyEnter), kinds(term.KeyEnter))
	f := newFake(keys...)
	got, err := Build(f, testLeaves(), Options{Form: spec})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"database", "postgres", "list"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q", got, want)
	}
	if s := f.out.String(); strings.Contains(s, "More options?") || !strings.Contains(s, "Run this?") || !strings.Contains(s, "O more options") {
		t.Errorf("no review with O, or More options? asked:\n%q", s)
	}
}

// A command that only reads and has nothing to ask runs on Enter from the
// menu: no review is drawn, and the line is said to be unreviewed (UX pass 1,
// item 6). One that changes something keeps its review.
func TestBuildReadingCommandWithNothingToAskRunsAtOnce(t *testing.T) {
	for _, c := range []struct {
		reads       bool
		wantReview  bool
		unreviewed  int
		withAdvance bool
	}{{true, false, 1, false}, {false, true, 0, false}} {
		var unreviewed int
		spec := func(path []string) (FormSpec, bool) {
			return FormSpec{Title: "komando doctor", Reads: c.reads, Unreviewed: func() { unreviewed++ },
				Line: func(Answers) Line { return Line{Words: path, Shown: []string{strings.Join(path, " ")}} }}, true
		}
		keys := join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyEnter), kinds(term.KeyEnter))
		f := newFake(keys...)
		got, err := Build(f, testLeaves(), Options{Form: spec})
		if err != nil {
			t.Fatalf("reads %v: %v", c.reads, err)
		}
		if want := []string{"database", "postgres", "list"}; !slices.Equal(got, want) {
			t.Fatalf("reads %v: words = %q, want %q", c.reads, got, want)
		}
		if has := strings.Contains(f.out.String(), "Run this?"); has != c.wantReview {
			t.Errorf("reads %v: review drawn %v, want %v", c.reads, has, c.wantReview)
		}
		if unreviewed != c.unreviewed {
			t.Errorf("reads %v: Unreviewed called %d times, want %d", c.reads, unreviewed, c.unreviewed)
		}
	}
}

// A reading command that has something to ask keeps its review.
func TestBuildReadingCommandWithFieldsKeepsItsReview(t *testing.T) {
	var unreviewed int
	keys := join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyEnter), text("web1"), kinds(term.KeyEnter, term.KeyEnter))
	f := newFake(keys...)
	if _, err := Build(f, testLeaves(), Options{Form: moreForm(true, &unreviewed)}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.out.String(), "Run this?") || unreviewed != 0 {
		t.Errorf("the review was skipped for a command with something to ask:\n%q", f.out.String())
	}
}

// A reading command with options of its own (doctor) keeps its review, with
// O for the options, so every option stays reachable from the menu (chief,
// 2026-12-01); the line is a reviewed one.
func TestBuildReadingCommandWithOptionsKeepsItsReviewWithO(t *testing.T) {
	var unreviewed int
	spec := func(path []string) (FormSpec, bool) {
		return FormSpec{Title: "komando doctor", Reads: true, Unreviewed: func() { unreviewed++ },
			Fields: []Field{{Key: "flag:reseal-meta", Ask: "Reseal meta", Advanced: true}},
			Line: func(a Answers) Line {
				words := slices.Clone(path)
				if a["flag:reseal-meta"] != "" {
					words = append(words, "--reseal-meta="+a["flag:reseal-meta"])
				}
				return Line{Words: words, Shown: []string{strings.Join(words, " ")}}
			}}, true
	}
	f := newFake(join(text("datab"), kinds(term.KeyEnter, term.KeyEnter, term.KeyEnter), text("o"), text("true"), kinds(term.KeyEnter, term.KeyEnter))...)
	got, err := Build(f, testLeaves(), Options{Form: spec})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"database", "postgres", "list", "--reseal-meta=true"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q: O did not reach the option", got, want)
	}
	if s := f.out.String(); !strings.Contains(s, "Run this?") || !strings.Contains(s, "O more options") || unreviewed != 0 {
		t.Errorf("no review with O, or unreviewed %d:\n%q", unreviewed, s)
	}
}
