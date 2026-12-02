package interactive

import (
	"maps"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/cli/kit/term"
)

// Answers are a form's answers by field key.
type Answers = map[string]string

// Field is one question of a form, as internal/cli describes it from the
// command and its form hint. A secret or a value komando makes is never a
// field: internal/cli leaves those out. The functions read the answers
// given so far and nothing else may change through them.
type Field struct {
	Key string // the answer's key: arg0, arg1 ... or flag:NAME
	// Ask is the field's short label, a noun ("Name", "Address"): the field
	// is one line, "Name, like web1:" (owner, 2026-12-01: the one-line form
	// of the old add questions). The question sentence goes in Help.
	Ask      string
	Example  string // drawn as ", like EXAMPLE" while there is no default; "" none
	Help     string // shown only after ?
	Required bool
	Free     bool // with Rows: other text may be typed (tag:prod)
	Advanced bool // asked only after "more options"

	Default func(Answers) string // what an empty Enter takes; nil: nothing
	Rows    func(Answers) []Row  // the list it is picked from; nil: typed
	Show    func(Answers) bool   // asked only while true; nil: always
	// Needed makes an empty answer wrong while it says true, as Required
	// does always: an optional argument the command cannot do without
	// with these answers (the SQL of a query, unless a file gives it)
	Needed func(Answers) bool

	// Empty, when set, is what the field says while its list has no row at
	// all: nothing of its kind is saved yet. The list is then not drawn.
	Empty *Empty

	// Check is why an answer is refused; "" takes it.
	Check func(a Answers, v string) string
	// Clean takes a password out of a pasted address (user:password@);
	// found says one was there. The screen never draws it.
	Clean func(v string) (clean string, found bool)
}

// Empty is the answer of a list that has nothing to pick: one line that
// says so, and the command that adds one (Enter opens its form). With no
// Path there is no way to offer: the line is all, and Esc goes back.
type Empty struct {
	Text string   // "No servers yet. Enter adds one (komando host ssh add)."
	Path []string // the command that adds one: host ssh add
}

// Form asks a command's fields one after another: the required ones
// first, then the other main ones; the advanced ones only when the person
// asks for more options. Its answers go back to internal/cli, which builds
// the line.
type Form struct {
	Title   string
	fields  []Field // asked, in order
	rest    []Field // the advanced fields, until more options
	cur     int
	text    map[string]string // typed answers, by key
	taken   map[string]string // answers picked from a list, by key
	lists   map[string]*List  // the list of a field, made when it is entered
	nothing *Empty            // the offer of the field being filled, when its list has no row
	help    bool              // ? shows the help line of the field; ? again hides it
	problem string            // why the last Enter did not go on
	notice  string            // said once, on the next screen
	w, h    int               // the window, once Resize said it; 0: not known
	ready   bool              // no field is asked: the form ended as it was made (Done)
}

// NewForm is a form on its first field.
func NewForm(title string, fields []Field) *Form {
	f := &Form{Title: title, text: map[string]string{}, taken: map[string]string{}, lists: map[string]*List{}}
	for _, pass := range []func(Field) bool{
		func(x Field) bool { return x.Required },
		func(x Field) bool { return !x.Required && !x.Advanced },
	} {
		for _, x := range fields {
			if pass(x) {
				f.fields = append(f.fields, x)
			}
		}
	}
	for _, x := range fields {
		if x.Advanced && !x.Required {
			f.rest = append(f.rest, x)
		}
	}
	f.cur = -1
	r, _ := f.step(1)
	f.ready = r == Take
	return f
}

// Field is the field being filled; the zero Field when none is.
func (f *Form) Field() Field {
	if f.cur < 0 || f.cur >= len(f.fields) {
		return Field{}
	}
	return f.fields[f.cur]
}

// Done says whether the form asks nothing as it is made: no main field is
// shown with no answers yet. Its review comes at once (the advanced fields,
// if any, wait behind O on the review).
func (f *Form) Done() bool { return f.ready }

// HasMore says whether advanced fields are still to be asked: the review
// offers them on a key (OpenMore).
func (f *Form) HasMore() bool { return len(f.rest) > 0 }

// OpenMore asks the advanced fields, after the ones asked: the form goes on
// from the first of them that is shown, and ends as it ends (Take with the
// answers) when none is.
func (f *Form) OpenMore() (Result, Answers) {
	f.cur = len(f.fields) - 1
	f.fields, f.rest = append(f.fields, f.rest...), nil
	return f.step(1)
}

// Place is the form's answers, for FormPlace.
func (f *Form) place(path []string) *FormPlace {
	return &FormPlace{Path: slices.Clone(path), Text: maps.Clone(f.text), Taken: maps.Clone(f.taken)}
}

// load puts the answers of an earlier form back and opens it on its last
// shown field, as Reopen does from the review.
func (f *Form) load(p *FormPlace) {
	f.text, f.taken = maps.Clone(p.Text), maps.Clone(p.Taken)
	if f.text == nil {
		f.text = map[string]string{}
	}
	if f.taken == nil {
		f.taken = map[string]string{}
	}
	f.Reopen("")
}

// Text is what is typed into the field being filled.
func (f *Form) Text() string { return f.text[f.Field().Key] }

// Key applies one key. Take comes with the answers: only shown fields
// that have a value.
func (f *Form) Key(k term.Key) (Result, Answers) {
	f.notice = ""
	f.problem = "" // a refusal stays until the next key, then goes; a key that is refused again says so again
	if f.nothing != nil {
		return f.nothingKey(k)
	}
	switch k.Kind {
	case term.KeyInterrupt:
		return Quit, nil
	case term.KeyTab:
		if x := f.Field(); x.Rows == nil && x.Key != "" && f.text[x.Key] == "" && x.Default != nil {
			f.text[x.Key] = x.Default(f.answers(f.cur)) // Tab keeps the default, as Enter on an empty field does
		}
		if !f.leave() {
			return Stay, nil
		}
		return f.step(1)
	case term.KeyBackTab:
		if f.leave() {
			f.back()
		}
		return Stay, nil
	}
	if l := f.list(); l != nil {
		r, v := l.Key(k)
		switch r {
		case Take:
			x := f.Field()
			if x.Check != nil {
				if p := x.Check(f.answers(f.cur), v); p != "" {
					f.problem = p
					return Stay, nil
				}
			}
			f.taken[x.Key] = v
			return f.step(1)
		case Back:
			return f.escBack(), nil
		case Quit:
			return r, nil
		}
		return Stay, nil
	}
	return f.textKey(k)
}

// nothingKey is a key on the offer of a list with nothing to pick: Enter asks
// for the add form, Esc goes back, Shift-Tab and Up go to the field before, Tab
// skips a field that is not needed (a command that may run without it).
func (f *Form) nothingKey(k term.Key) (Result, Answers) {
	switch k.Kind {
	case term.KeyInterrupt:
		return Quit, nil
	case term.KeyEnter:
		if f.nothing.Path != nil {
			return Switch, nil
		}
	case term.KeyEsc:
		return f.escBack(), nil
	case term.KeyBackTab, term.KeyUp:
		f.back()
	case term.KeyTab, term.KeyDown:
		if !f.needs(f.cur) {
			return f.step(1)
		}
	}
	return Stay, nil
}

// SwitchTo is the command whose form the person asked for on an offer: the
// words that add one. nil when no offer is open.
func (f *Form) SwitchTo() []string {
	if f.nothing == nil {
		return nil
	}
	return f.nothing.Path
}

// textKey edits a typed field.
func (f *Form) textKey(k term.Key) (Result, Answers) {
	key, t := f.Field().Key, f.Text()
	switch k.Kind {
	case term.KeyRune:
		if k.Rune == '?' && t == "" {
			f.help = !f.help
			return Stay, nil
		}
		f.text[key], f.help = t+string(k.Rune), false // typing closes the help paragraph
	case term.KeyPaste:
		f.text[key], f.help = t+oneLine(k.Text), false
	case term.KeyBackspace:
		if r := []rune(t); len(r) > 0 {
			f.text[key], f.help = string(r[:len(r)-1]), false
		}
	case term.KeyClear:
		f.text[key], f.help = "", false
	case term.KeyUp:
		if f.leave() {
			f.back()
		}
	case term.KeyDown:
		if !f.leave() {
			return Stay, nil
		}
		return f.step(1)
	case term.KeyEnter:
		x := f.Field()
		if x.Clean != nil {
			if c, found := x.Clean(t); found {
				t, f.text[key] = c, c
				f.notice = "a password was in it: komando took it out and kept nothing"
			}
		}
		if t == "" && x.Default != nil {
			t = x.Default(f.answers(f.cur))
			f.text[key] = t
		}
		if t == "" && f.needs(f.cur) {
			f.problem = "an answer is needed here"
			return Stay, nil
		}
		if x.Check != nil && t != "" {
			if p := x.Check(f.answers(f.cur), t); p != "" {
				f.problem = p
				return Stay, nil
			}
		}
		return f.step(1)
	case term.KeyEsc:
		if t == "" {
			return f.escBack(), nil
		}
		f.text[key] = ""
	}
	return Stay, nil
}

// step goes to the next shown field; past the last, to the end.
func (f *Form) step(d int) (Result, Answers) {
	f.help, f.problem, f.nothing = false, "", nil
	for i := f.cur + d; i >= 0 && i < len(f.fields); i += d {
		if f.shown(i) {
			f.enter(i)
			return Stay, nil
		}
	}
	if d < 0 {
		return Stay, nil
	}
	return f.finish()
}

// escBack is Esc on an empty field: the field before, its answer kept;
// on the first field, Back (out of the form).
func (f *Form) escBack() Result {
	for i := f.cur - 1; i >= 0; i-- {
		if f.shown(i) {
			f.back()
			return Stay
		}
	}
	return Back
}

// back goes to the shown field before.
func (f *Form) back() { f.step(-1) }

// needs says whether field i must have an answer with the answers before it.
func (f *Form) needs(i int) bool {
	x := f.fields[i]
	return x.Required || x.Needed != nil && x.Needed(f.answers(i))
}

// Resize fits the form's lists to a window of width columns and height
// rows: the line of the command's words is above them.
func (f *Form) Resize(width, height int) {
	f.w, f.h = width, height
	for _, l := range f.lists {
		f.fit(l)
	}
}

// fit fits a list under the heading and one line of the answers above
// (the newest, or how many are above it).
func (f *Form) fit(l *List) {
	if f.h > 0 {
		l.Resize(f.w, f.h-3) // the heading, one row free, one line of the answers above
	}
}

// Reopen goes back into the form from the review, every answer kept, on
// its last shown field; problem, when set, says why.
func (f *Form) Reopen(problem string) {
	f.cur = len(f.fields)
	f.step(-1)
	f.problem = problem
}

// shown says whether field i is asked with the answers before it.
func (f *Form) shown(i int) bool {
	x := f.fields[i]
	return x.Show == nil || x.Show(f.answers(i))
}

// enter makes field i the one being filled; its list is made from the
// answers before it, on its answer or its default.
func (f *Form) enter(i int) {
	f.cur = i
	x := f.fields[i]
	if x.Rows == nil {
		return
	}
	a := f.answers(i)
	rows := x.Rows(a)
	if x.Empty != nil && len(rows) == 0 {
		f.nothing = x.Empty
		delete(f.lists, x.Key)
		return
	}
	want := f.taken[x.Key]
	if want == "" && x.Default != nil {
		want = x.Default(a)
	}
	l := NewList(fieldLine(x, rowLabel(rows, want), false), x.Help, rows, x.Free)
	l.Digits = !x.Free // numbered rows, as the line lists were; a free list takes digits as text
	f.fit(l)
	for j, r := range rows {
		if r.Value == want && want != "" {
			l.move(j, len(rows))
		}
	}
	f.lists[x.Key] = l
}

// answers are the answers of the shown fields before field n, in order.
func (f *Form) answers(n int) Answers {
	a := Answers{}
	for _, x := range f.fields[:min(n, len(f.fields))] {
		if x.Show != nil && !x.Show(a) {
			continue
		}
		if v := f.value(x); v != "" {
			a[x.Key] = v
		}
	}
	return a
}

func (f *Form) value(x Field) string {
	if x.Rows != nil {
		return f.taken[x.Key]
	}
	return f.text[x.Key]
}

// finish ends the form, unless a shown required field has no answer:
// then it goes back to that field.
func (f *Form) finish() (Result, Answers) {
	for i := range f.fields { // every answer again, whatever way it came in
		if !f.shown(i) {
			continue
		}
		if p := f.settle(i); p != "" {
			f.enter(i)
			f.problem = p
			return Stay, nil
		}
	}
	for i, x := range f.fields {
		if f.needs(i) && f.shown(i) && f.value(x) == "" {
			f.enter(i)
			f.problem = "an answer is needed here"
			return Stay, nil
		}
	}
	return Take, f.answers(len(f.fields))
}

// list is the list of the field being filled; nil for a typed field.
func (f *Form) list() *List {
	if f.nothing != nil || f.Field().Rows == nil {
		return nil
	}
	return f.lists[f.Field().Key]
}

// oneLine is pasted text as one line: line breaks and tabs become spaces,
// other control characters go.
func oneLine(s string) string {
	return term.CleanText(strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ").Replace(s))
}

// FormSpec is the form of one command, as internal/cli makes it: its
// title (the command's words), its fields, and how the answers become the
// line. A command with nothing to ask has no fields: its review comes
// at once.
type FormSpec struct {
	Title  string
	Fields []Field
	Line   func(Answers) Line
	// Reads says the command only reads (the capability table says so): with
	// nothing to ask it runs on Enter from the menu, with no review.
	Reads bool
	// Unreviewed is called when the line is taken with no review shown, so the
	// caller does not count it as a line the person saw whole.
	Unreviewed func()
}

// Line is what a form's answers make. Words is the command line that runs,
// the words after komando; Shown is each line as the review prints it
// (quoted, secrets masked: an add form shows the add, then the test);
// Tier says in words what running it does. Problem, when set, is why the
// answers make no line: the form stays open and says it.
type Line struct {
	Words   []string
	Shown   []string
	Tier    string
	Problem string
}

// fieldLine is a field as its one line: the label, ", like EXAMPLE" while
// a typed field has no default, the default in square brackets, a colon
// ("Name, like web1:", "System [Linux]:"), as the old add questions read.
func fieldLine(x Field, def string, typed bool) string {
	line := x.Ask
	if typed && def == "" && x.Example != "" {
		line += ", like " + x.Example
	}
	if def != "" {
		line += " [" + def + "]"
	}
	return line + ":"
}

// rowLabel is the label of the row whose value is v (what a default
// names), else v.
func rowLabel(rows []Row, v string) string {
	for _, r := range rows {
		if r.Value == v && v != "" {
			return r.Label
		}
	}
	return v
}

// leave runs the clean-up and the check of the typed field being left, as
// Enter does, before any key moves away from it (Tab, Down, Shift-Tab,
// Up): false keeps the person on it, with the reason. No way out of a
// field skips them (second read, N1).
func (f *Form) leave() bool {
	if f.cur >= len(f.fields) {
		return true
	}
	if p := f.settle(f.cur); p != "" {
		f.problem = p
		return false
	}
	return true
}

// settle cleans field i's typed answer (a password pasted into an address
// comes out) and says why the answer is refused, or "". A picked row was
// checked when it was taken.
func (f *Form) settle(i int) string {
	x := f.fields[i]
	if x.Rows != nil {
		return ""
	}
	t := f.text[x.Key]
	if x.Clean != nil {
		if c, found := x.Clean(t); found {
			t, f.text[x.Key] = c, c
			f.notice = "a password was in it: komando took it out and kept nothing"
		}
	}
	if t == "" || x.Check == nil {
		return ""
	}
	return x.Check(f.answers(i), t)
}
