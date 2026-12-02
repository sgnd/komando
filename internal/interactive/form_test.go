package interactive

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

func testFields() []Field {
	return []Field{
		{Key: "arg0", Ask: "Database", Help: "Which database?", Rows: rows(dbRows...), Required: true},
		{Key: "arg1", Ask: "Query", Example: "select 1", Help: "Which SQL? One statement.", Required: true},
		{Key: "flag:limit", Ask: "Limit", Help: "How many rows at most?", Default: fixed("100"), Advanced: true},
		{Key: "flag:format", Ask: "Format", Help: "Which format?", Rows: rows(Row{Value: "table", Label: "table"}, Row{Value: "csv", Label: "csv"}), Advanced: true},
	}
}

var dbRows = []Row{{Value: "orders", Label: "orders"}, {Value: "users", Label: "users"}}

func rows(r ...Row) func(Answers) []Row { return func(Answers) []Row { return r } }

func fixed(v string) func(Answers) string { return func(Answers) string { return v } }

func fkey(f *Form, k term.KeyKind) (Result, map[string]string) { return f.Key(term.Key{Kind: k}) }

func ftyped(f *Form, s string) {
	for _, r := range s {
		f.Key(term.Key{Kind: term.KeyRune, Rune: r})
	}
}

// The required fields come first, in order; Enter takes each answer and
// moves on; after the last the form ends: no question about more options
// (UX pass 1, item 5), the advanced fields wait behind O on the review.
func TestFormFillsInOrder(t *testing.T) {
	f := NewForm("komando database postgres query", testFields())
	if got := f.Field().Key; got != "arg0" {
		t.Fatalf("first field %s, want arg0", got)
	}
	fkey(f, term.KeyDown) // users
	fkey(f, term.KeyEnter)
	ftyped(f, "select 1")
	r, a := fkey(f, term.KeyEnter)
	if r != Take {
		t.Fatalf("Enter on the last main field gave %v, want Take: the form ends there", r)
	}
	want := map[string]string{"arg0": "users", "arg1": "select 1"}
	if !maps.Equal(a, want) {
		t.Errorf("answers %v, want %v", a, want)
	}
	if !f.HasMore() {
		t.Error("the advanced fields are gone: the review offers them on O")
	}
}

// O on the review asks the advanced fields: a default stands when Enter is
// pressed on an empty field, and choices are picked from a list; then the
// form ends again.
func TestFormOpenMoreAsksTheAdvancedFields(t *testing.T) {
	f := NewForm("komando database postgres query", testFields())
	fkey(f, term.KeyEnter)
	ftyped(f, "select 1")
	fkey(f, term.KeyEnter)
	if r, _ := f.OpenMore(); r != Stay || f.Field().Key != "flag:limit" {
		t.Fatalf("OpenMore gave %v on %q, want Stay on flag:limit", r, f.Field().Key)
	}
	if f.HasMore() {
		t.Error("HasMore after OpenMore: the fields are asked now")
	}
	fkey(f, term.KeyEnter) // the default
	fkey(f, term.KeyDown)  // csv
	r, a := fkey(f, term.KeyEnter)
	if r != Take {
		t.Fatalf("Enter on the last field gave %v, want Take", r)
	}
	want := map[string]string{"arg0": "orders", "arg1": "select 1", "flag:limit": "100", "flag:format": "csv"}
	if !maps.Equal(a, want) {
		t.Errorf("answers %v, want %v", a, want)
	}
}

// A form with advanced fields only asks nothing at the start: Done, so the
// review comes at once, with O for the fields.
func TestFormOfAdvancedFieldsOnlyIsDone(t *testing.T) {
	f := NewForm("komando doctor", []Field{{Key: "flag:fix", Ask: "Fix", Advanced: true}})
	if !f.Done() || !f.HasMore() {
		t.Errorf("Done %v HasMore %v, want both", f.Done(), f.HasMore())
	}
	if g := NewForm("komando x", testFields()); g.Done() {
		t.Error("a form with a required field is done as it is made")
	}
	if h := NewForm("komando x", nil); !h.Done() || h.HasMore() {
		t.Errorf("a form with no field: Done %v HasMore %v, want true and false", h.Done(), h.HasMore())
	}
}

// The question "More options?" is no more: no screen of the form ever draws it.
func TestFormNeverAsksMoreOptions(t *testing.T) {
	unicodeMarks(t, true)
	f := NewForm("komando database postgres query", testFields())
	for _, in := range []string{"", "select 1"} {
		ftyped(f, in)
		for _, line := range DrawForm(f, Style{Width: 80}) {
			if strings.Contains(line, "More options") || strings.Contains(line, "review now") {
				t.Errorf("the form draws %q", line)
			}
		}
		fkey(f, term.KeyEnter)
	}
}

// A required field takes no empty answer: the form says why and stays.
func TestFormRequired(t *testing.T) {
	f := NewForm("komando database postgres query", testFields())
	fkey(f, term.KeyEnter)
	if r, _ := fkey(f, term.KeyEnter); r != Stay || f.Field().Key != "arg1" {
		t.Fatalf("empty Enter on a required field gave %v on %s", r, f.Field().Key)
	}
	if f.problem == "" {
		t.Error("no reason given for the empty required answer")
	}
	ftyped(f, "x")
	if f.problem != "" {
		t.Errorf("the reason %q stays after typing", f.problem)
	}
}

// Tab and Shift-Tab move between fields and keep what was typed.
func TestFormTab(t *testing.T) {
	f := NewForm("komando database postgres query", testFields())
	fkey(f, term.KeyTab)
	ftyped(f, "select 2")
	fkey(f, term.KeyBackTab)
	if got := f.Field().Key; got != "arg0" {
		t.Fatalf("Shift-Tab went to %s, want arg0", got)
	}
	fkey(f, term.KeyTab)
	if got := f.Text(); got != "select 2" {
		t.Errorf("back on arg1 the text is %q, want select 2", got)
	}
	fkey(f, term.KeyBackTab)
	fkey(f, term.KeyBackTab) // nothing before the first field
	if got := f.Field().Key; got != "arg0" {
		t.Errorf("Shift-Tab past the first field went to %s", got)
	}
}

// A free pick takes typed text that matches no row (a selector).
func TestFormFreePick(t *testing.T) {
	f := NewForm("komando host ssh exec", []Field{{Key: "arg0", Ask: "Which hosts?", Rows: rows(dbRows...), Free: true, Required: true}})
	ftyped(f, "tag:prod")
	r, a := fkey(f, term.KeyEnter)
	if r != Take || a["arg0"] != "tag:prod" {
		t.Errorf("a free pick gave %v %v, want Take tag:prod", r, a)
	}
}

// Esc clears what is typed first; on an empty field it goes to the field
// before, its answer kept; on the first field it is Back (to the menu);
// Ctrl-C quits at once.
func TestFormEscAndInterrupt(t *testing.T) {
	f := NewForm("komando database postgres query", testFields())
	fkey(f, term.KeyEnter)
	ftyped(f, "select 1")
	if r, _ := fkey(f, term.KeyEsc); r != Stay || f.Text() != "" {
		t.Fatalf("Esc with text gave %v and %q", r, f.Text())
	}
	if r, _ := fkey(f, term.KeyEsc); r != Stay || f.Field().Key != "arg0" {
		t.Errorf("Esc on an empty field gave %v on %s, want the field before", r, f.Field().Key)
	}
	if r, _ := fkey(f, term.KeyEsc); r != Back {
		t.Errorf("Esc on the first field gave %v, want Back (out of the form)", r)
	}
	if r, _ := fkey(f, term.KeyInterrupt); r != Quit {
		t.Errorf("Ctrl-C gave %v, want Quit", r)
	}
}

// Text editing: Backspace, Ctrl-U, a paste on one line. A typed field is
// one line until ? shows its help; ? again hides it (owner, 2026-12-01).
func TestFormTextEditing(t *testing.T) {
	f := NewForm("komando database postgres query", testFields())
	fkey(f, term.KeyTab)
	// the field skipped by Tab stays above as its line; the asked one is one line before the keys
	if got := DrawForm(f, Style{Width: 80}); len(got) != 4 || got[2] != "Query, like select 1:" || f.help {
		t.Fatalf("a typed field before ? is not one line:\n%s", strings.Join(got, "\n"))
	}
	ftyped(f, "?")
	if !f.help || f.Text() != "" || !slices.ContainsFunc(DrawForm(f, Style{Width: 80}), func(l string) bool { return strings.Contains(l, f.Field().Help) }) {
		t.Fatalf("? on an empty field: help %v, text %q", f.help, f.Text())
	}
	ftyped(f, "?")
	if f.help {
		t.Fatal("? again did not hide the help")
	}
	f.Key(term.Key{Kind: term.KeyPaste, Text: "select\n1\tx\x1b"})
	if got := f.Text(); got != "select 1 x" {
		t.Errorf("after the paste the text is %q, want lines and tabs as spaces, no control characters", got)
	}
	fkey(f, term.KeyBackspace)
	if got := f.Text(); got != "select 1 " {
		t.Errorf("after Backspace the text is %q", got)
	}
	fkey(f, term.KeyClear)
	if got := f.Text(); got != "" {
		t.Errorf("Ctrl-U left %q", got)
	}
}

// The answers hold only fields that were given a value.
func TestFormAnswersSkipEmpty(t *testing.T) {
	f := NewForm("komando x", []Field{{Key: "arg0", Ask: "Name?"}, {Key: "flag:note", Ask: "Note?"}})
	ftyped(f, "a")
	fkey(f, term.KeyEnter)
	_, a := fkey(f, term.KeyEnter)
	if keys := slices.Sorted(maps.Keys(a)); strings.Join(keys, ",") != "arg0" {
		t.Errorf("answers %v, want arg0 only", a)
	}
}

// A field whose Show says false is skipped, both ways, and its answer is
// left out; Default and Rows follow the answers given so far.
func TestFormFollowsAnswers(t *testing.T) {
	fields := []Field{
		{Key: "arg0", Ask: "Which kind?", Rows: rows(Row{Value: "postgres", Label: "postgres"}, Row{Value: "mysql", Label: "mysql"}), Required: true},
		{Key: "flag:schema", Ask: "Which schema?", Show: func(a Answers) bool { return a["arg0"] == "postgres" }},
		{Key: "flag:port", Ask: "Which port?", Default: func(a Answers) string {
			if a["arg0"] == "mysql" {
				return "3306"
			}
			return "5432"
		}},
		{Key: "flag:db", Ask: "Which database?", Rows: func(a Answers) []Row {
			return []Row{{Value: a["arg0"] + "-main", Label: a["arg0"] + "-main"}}
		}},
	}
	f := NewForm("komando x", fields)
	fkey(f, term.KeyDown) // mysql
	fkey(f, term.KeyEnter)
	if got := f.Field().Key; got != "flag:port" {
		t.Fatalf("after mysql the field is %s, want flag:port (schema is for postgres only)", got)
	}
	fkey(f, term.KeyEnter) // the default
	if got := f.Text(); got != "" {
		t.Fatalf("on the database field the text is %q", got)
	}
	r, a := fkey(f, term.KeyEnter)
	if r != Take {
		t.Fatalf("the last Enter gave %v", r)
	}
	want := map[string]string{"arg0": "mysql", "flag:port": "3306", "flag:db": "mysql-main"}
	if !maps.Equal(a, want) {
		t.Errorf("answers %v, want %v", a, want)
	}

	g := NewForm("komando x", fields)
	fkey(g, term.KeyEnter) // postgres
	ftyped(g, "public")
	fkey(g, term.KeyEnter)
	fkey(g, term.KeyBackTab)
	fkey(g, term.KeyBackTab)
	fkey(g, term.KeyDown) // mysql now
	fkey(g, term.KeyEnter)
	fkey(g, term.KeyEnter)
	_, a = fkey(g, term.KeyEnter)
	if _, ok := a["flag:schema"]; ok {
		t.Errorf("a hidden field's answer was kept: %v", a)
	}
	if a["flag:db"] != "mysql-main" {
		t.Errorf("the database list did not follow the new kind: %v", a)
	}
}

// Check refuses an answer with its reason, and the form stays on the
// field until the answer passes.
func TestFormCheck(t *testing.T) {
	f := NewForm("komando x", []Field{{Key: "flag:port", Ask: "Which port?", Check: func(_ Answers, v string) string {
		if strings.Trim(v, "0123456789") != "" {
			return "a port is a number"
		}
		return ""
	}}})
	ftyped(f, "http")
	if r, _ := fkey(f, term.KeyEnter); r != Stay || f.problem != "a port is a number" {
		t.Fatalf("a wrong port gave %v and %q", r, f.problem)
	}
	fkey(f, term.KeyClear)
	ftyped(f, "8080")
	if r, a := fkey(f, term.KeyEnter); r != Take || a["flag:port"] != "8080" {
		t.Errorf("a right port gave %v %v", r, a)
	}
}

// Clean keeps a pasted password out of the screen while it is typed, and
// takes it out of the answer on Enter, saying so.
func TestFormClean(t *testing.T) {
	clean := func(s string) (string, bool) {
		if i, j := strings.Index(s, ":"), strings.LastIndex(s, "@"); i >= 0 && j > i {
			return s[:i] + s[j:], true
		}
		return s, false
	}
	f := NewForm("komando x", []Field{{Key: "arg0", Ask: "Which address?", Clean: clean}, {Key: "arg1", Ask: "Name?"}})
	f.Key(term.Key{Kind: term.KeyPaste, Text: "root:hunter2@db.example.com"})
	for _, l := range DrawForm(f, Style{Width: 80}) {
		if strings.Contains(l, "hunter2") {
			t.Fatalf("the password is drawn: %q", l)
		}
	}
	fkey(f, term.KeyEnter)
	if got := f.text["arg0"]; got != "root@db.example.com" {
		t.Errorf("the answer is %q, want the password taken out", got)
	}
	if !strings.Contains(f.notice, "password") {
		t.Errorf("no notice that a password was taken out: %q", f.notice)
	}
}

// A password typed key by key into an address is hidden as it is typed,
// before the @ that lets Clean find it (A-C504-1): what follows ://user:
// is drawn as *** up to the @ or the end.
func TestFormHidesPasswordWhileTyped(t *testing.T) {
	clean := func(s string) (string, bool) {
		if i, j := strings.Index(s, "://"), strings.LastIndex(s, "@"); i >= 0 && j > i {
			if c := strings.Index(s[i+3:j], ":"); c >= 0 {
				return s[:i+3+c] + s[j:], true
			}
		}
		return s, false
	}
	tests := []struct{ typed, hidden, shown string }{
		{"postgres://u:sec", "sec", "postgres://u:***"},
		{"postgres://u:s", "u:s", "postgres://u:***"},
		{"postgres://u:sec@db", "sec", "postgres://u@db"},
		{"postgres://u@db:5432", "", "postgres://u@db:5432"},
		{"db.example.com", "", "db.example.com"},
	}
	for _, tt := range tests {
		f := NewForm("komando x", []Field{{Key: "arg0", Ask: "Which address?", Clean: clean}})
		ftyped(f, tt.typed)
		screen := strings.Join(DrawForm(f, Style{Width: 80}), "\n")
		if tt.hidden != "" && strings.Contains(screen, tt.hidden) {
			t.Errorf("typing %q draws %q:\n%s", tt.typed, tt.hidden, screen)
		}
		if !strings.Contains(screen, tt.shown) {
			t.Errorf("typing %q: want %q on the screen:\n%s", tt.typed, tt.shown, screen)
		}
	}
}

// hideTyped on its own, for text Clean left as it was.
func TestHideTyped(t *testing.T) {
	for in, want := range map[string]string{
		"a://u:p@h":      "a://u:***@h",
		"a://u:p":        "a://u:***",
		"a://u@h:5432":   "a://u@h:5432",
		"a://h":          "a://h",
		"u:p@h":          "u:p@h", // no scheme: Clean's job alone
		"a://u:p:q@h:22": "a://u:***@h:22",
	} {
		if got := hideTyped(in); got != want {
			t.Errorf("hideTyped(%q) = %q, want %q", in, got, want)
		}
	}
}

// A field is one line in the old add questions' form: the label, ", like
// EXAMPLE" while there is no default, the default in brackets, a colon. A
// refused answer is one line under it with the example; the field stays.
func TestFieldIsOneLine(t *testing.T) {
	name := Field{Key: "name", Ask: "Name", Example: "web1", Help: "What do you want to call this server?",
		Check: func(_ Answers, v string) string {
			if strings.Contains(v, " ") {
				return "use letters, digits, dot, dash and underscore"
			}
			return ""
		}}
	user := Field{Key: "user", Ask: "User", Example: "root", Default: func(Answers) string { return "deploy" }}
	f := NewForm("komando host ssh add", []Field{name, user})
	if got := DrawForm(f, Style{Width: 80}); got[1] != "Name, like web1:" {
		t.Errorf("got %q", got[1])
	}
	ftyped(f, "a b")
	fkey(f, term.KeyEnter)
	got := DrawForm(f, Style{Width: 80})
	if f.Field().Key != "name" || len(got) != 4 || got[2] != "  ! use letters, digits, dot, dash and underscore, like web1" {
		t.Errorf("the refusal:\n%s", strings.Join(got, "\n"))
	}
	fkey(f, term.KeyClear)
	ftyped(f, "web1")
	fkey(f, term.KeyEnter)
	if got := DrawForm(f, Style{Width: 80}); got[len(got)-2] != "User [deploy]:" {
		t.Errorf("with a default: %q", got[1])
	}
}

// A pick list of a form keeps its numbered rows, and a digit moves to the
// row; q and / stay letters (it is no menu). A free list takes digits as
// text.
func TestFormPickListIsNumbered(t *testing.T) {
	sys := Field{Key: "os", Ask: "System", Default: func(Answers) string { return "linux" },
		Rows: func(Answers) []Row {
			return []Row{{Value: "linux", Label: "Linux"}, {Value: "windows", Label: "Windows"}}
		}}
	f := NewForm("komando host ssh add", []Field{sys})
	got := DrawForm(f, Style{Width: 80})
	if got[1] != "System [Linux]:" || !strings.Contains(strings.Join(got, "\n"), "1. Linux") || !strings.Contains(strings.Join(got, "\n"), "2. Windows") {
		t.Fatalf("got:\n%s", strings.Join(got, "\n"))
	}
	ftyped(f, "2")
	if r, a := fkey(f, term.KeyEnter); r != Take || a["os"] != "windows" {
		t.Errorf("2 then Enter gave %v %v", r, a)
	}
	free := Field{Key: "port", Ask: "Port", Free: true, Rows: func(Answers) []Row { return []Row{{Value: "22", Label: "22"}} }}
	g := NewForm("x", []Field{free})
	ftyped(g, "8")
	if strings.Contains(strings.Join(DrawForm(g, Style{Width: 80}), "\n"), "1. 22") {
		t.Error("a free list drew numbers")
	}
}

// hostAddFields are the first four questions of host ssh add.
func hostAddFields() []Field {
	return []Field{
		{Key: "name", Ask: "Name", Example: "web1", Required: true},
		{Key: "address", Ask: "Address", Example: "203.0.113.20 or vps.example.com", Required: true},
		{Key: "user", Ask: "User", Example: "root", Required: true},
		{Key: "os", Ask: "System", Default: fixed("linux"), Rows: rows(Row{Value: "linux", Label: "Linux"}, Row{Value: "windows", Label: "Windows"})},
	}
}

// Every answered field stays above as its one line with the answer, as
// the line questions kept them; the field being asked is the last line
// before its rows and keys. Esc goes up one field, its answer kept.
func TestFormKeepsTheAnsweredLines(t *testing.T) {
	f := NewForm("komando host ssh add", hostAddFields())
	for _, a := range []string{"abc", "203.0.113.20", "root"} {
		ftyped(f, a)
		fkey(f, term.KeyEnter)
	}
	got := DrawForm(f, Style{Width: 80})
	want := []string{"komando host ssh add", "Name, like web1: abc", "Address, like 203.0.113.20 or vps.example.com: 203.0.113.20",
		"User, like root: root", "System [Linux]:"}
	if !slices.Equal(got[:len(want)], want) {
		t.Fatalf("got:\n%s", strings.Join(got, "\n"))
	}
	fkey(f, term.KeyEsc) // up to User, its answer kept for editing
	got = DrawForm(f, Style{Width: 80})
	if f.Field().Key != "user" || f.Text() != "root" || got[len(got)-2] != "User, like root: root" || got[2] != "Address, like 203.0.113.20 or vps.example.com: 203.0.113.20" {
		t.Fatalf("after Esc:\n%s", strings.Join(got, "\n"))
	}
	if slices.ContainsFunc(got, func(l string) bool { return strings.HasPrefix(l, "System") }) {
		t.Error("a field below the active one is drawn")
	}
	fkey(f, term.KeyEnter)
	fkey(f, term.KeyDown)
	if r, _ := fkey(f, term.KeyEnter); r != Take {
		t.Fatalf("the last field did not end the form: %v", r)
	}
}

// A pasted password in an answered address is never drawn; a picked row
// shows its label.
func TestFormAnsweredLinesHideAndLabel(t *testing.T) {
	clean := func(v string) (string, bool) {
		if c, found := strings.CutPrefix(v, "u:secret@"); found {
			return "u@" + c, true
		}
		return v, false
	}
	fields := append([]Field{{Key: "url", Ask: "URL", Example: "u@host", Clean: clean}}, hostAddFields()[3:]...)
	fields = append(fields, Field{Key: "notes", Ask: "Notes", Example: "x"})
	f := NewForm("komando x add", fields)
	ftyped(f, "u:secret@host")
	fkey(f, term.KeyEnter)
	ftyped(f, "2")
	fkey(f, term.KeyEnter)
	got := strings.Join(DrawForm(f, Style{Width: 80}), "\n")
	if strings.Contains(got, "secret") || !strings.Contains(got, "URL, like u@host: u@host") || !strings.Contains(got, "System [Linux]: Windows") {
		t.Fatalf("got:\n%s", got)
	}
}

// When the answered lines and the field do not fit the window, the oldest
// lines leave from the top and one line says how many are above.
func TestFormAnsweredLinesScroll(t *testing.T) {
	var fields []Field
	for i := range 9 {
		fields = append(fields, Field{Key: fmt.Sprint("f", i), Ask: fmt.Sprint("Field ", i), Example: "x"})
	}
	f := NewForm("komando x", fields)
	f.Resize(80, 6)
	for i := range 8 {
		ftyped(f, fmt.Sprint("a", i))
		fkey(f, term.KeyEnter)
	}
	got := DrawForm(f, Style{Width: 80})
	// at most h-1 lines, as every screen: one row of the window stays free
	if len(got) > 5 || got[1] != "  7 more above" || got[2] != "Field 7, like x: a7" || got[len(got)-2] != "Field 8, like x:" {
		t.Fatalf("got %d lines:\n%s", len(got), strings.Join(got, "\n"))
	}
	if c := DrawForm(f, Style{Width: 80, Color: true}); !strings.Contains(c[1], dim) {
		t.Errorf("the above line is not dim: %q", c[1])
	}
}

// checkedFields are one field of each kind a form has: typed with a check,
// typed with a clean-up (a password pasted into an address), a list, and
// a last typed field.
func checkedFields() []Field {
	noColon := func(_ Answers, v string) string {
		if strings.Contains(v, ":") {
			return "type only the user name"
		}
		return ""
	}
	clean := func(v string) (string, bool) {
		if at := strings.LastIndex(v, "@"); at > 0 {
			if u, _, ok := strings.Cut(v[:at], ":"); ok {
				return u + v[at:], true
			}
		}
		return v, false
	}
	return []Field{
		{Key: "name", Ask: "Name", Example: "web1"},
		{Key: "user", Ask: "User", Example: "root", Check: noColon},
		{Key: "address", Ask: "Address", Example: "10.0.0.5", Clean: clean},
		{Key: "os", Ask: "System", Rows: rows(Row{Value: "linux", Label: "Linux"})},
		{Key: "notes", Ask: "Notes", Example: "x", Check: noColon},
	}
}

// N1 (second read, 2026-12-01): no way out of a field skips its check or
// its clean-up. Every key that leaves a field, from a field with a check
// and from one with a clean-up: a refused value stays on its field, and a
// pasted password is taken out whichever key leaves.
func TestFormEveryWayOutRunsTheCheck(t *testing.T) {
	leave := map[string]term.Key{"Enter": {Kind: term.KeyEnter}, "Tab": {Kind: term.KeyTab}, "Down": {Kind: term.KeyDown},
		"Up": {Kind: term.KeyUp}, "Shift-Tab": {Kind: term.KeyBackTab}}
	for name, k := range leave {
		f := NewForm("komando host ssh add", checkedFields())
		ftyped(f, "web1")
		fkey(f, term.KeyEnter)
		ftyped(f, "deploy:hunter2")
		if r, _ := f.Key(k); r != Stay || f.Field().Key != "user" || f.problem == "" {
			t.Errorf("%s left a refused value: on %s, problem %q", name, f.Field().Key, f.problem)
		}
		fkey(f, term.KeyClear)
		ftyped(f, "deploy")
		fkey(f, term.KeyEnter)
		ftyped(f, "u:hunter2@10.0.0.5")
		f.Key(k)
		if got := f.text["address"]; strings.Contains(got, "hunter2") {
			t.Errorf("%s left the pasted password in the address: %q", name, got)
		}
	}
	// a paste is text in the field, never a way out of it
	f := NewForm("komando host ssh add", checkedFields())
	f.Key(term.Key{Kind: term.KeyPaste, Text: "web1\r"})
	if f.Field().Key != "name" {
		t.Errorf("a paste with a line break left the field: on %s", f.Field().Key)
	}
}

// The jump to the review checks every answer again: a value that got
// past its field by any way is refused there, and the form stays on it.
func TestFormFinishChecksEveryAnswer(t *testing.T) {
	f := NewForm("komando host ssh add", checkedFields())
	f.text["name"], f.text["user"], f.text["notes"] = "web1", "deploy:hunter2", "x"
	f.taken["os"] = "linux"
	if r, a := f.finish(); r == Take || f.Field().Key != "user" || f.problem == "" {
		t.Fatalf("finish took %v (%v), on %s", r, a, f.Field().Key)
	}
	f.text["user"], f.text["address"] = "deploy", "u:hunter2@10.0.0.5"
	if r, a := f.finish(); r != Take || strings.Contains(a["address"], "hunter2") {
		t.Fatalf("finish %v with %v", r, a)
	}
}

// A refusal that already gives its own example is not given the field's
// too: "pick another name, like t2", never "like t2, like web1".
func TestFormRefusalWithItsOwnExample(t *testing.T) {
	f := NewForm("komando x", []Field{{Key: "name", Ask: "Name", Example: "web1", Check: func(_ Answers, v string) string {
		return v + " is already a server; pick another name, like t2"
	}}})
	ftyped(f, "t1")
	fkey(f, term.KeyEnter)
	drawn := strings.Join(f.activeLines(Style{}, 80).Lines, "\n")
	if !strings.Contains(drawn, "pick another name, like t2") || strings.Contains(drawn, "like t2, like web1") {
		t.Errorf("the refusal (problem %q) reads:\n%s", f.problem, drawn)
	}
}
