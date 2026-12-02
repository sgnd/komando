package cli

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/interactive"
	"github.com/sgnd/komando/internal/out"
)

// screenFormOf is the form the menu opens for path, on fillTest's
// inventory.
func screenFormOf(t *testing.T, path ...string) (interactive.FormSpec, *screenForms) {
	t.Helper()
	s := &screenForms{cl: tcl}
	spec, ok := s.form(path)
	if !ok {
		t.Fatalf("%s has no form", strings.Join(path, " "))
	}
	return spec, s
}

func fieldKeys(spec interactive.FormSpec) []string {
	var keys []string
	for _, f := range spec.Fields {
		keys = append(keys, f.Key)
	}
	return keys
}

func fieldOf(t *testing.T, spec interactive.FormSpec, key string) interactive.Field {
	t.Helper()
	for _, f := range spec.Fields {
		if f.Key == key {
			return f
		}
	}
	t.Fatalf("%s has no field %s: %q", spec.Title, key, fieldKeys(spec))
	return interactive.Field{}
}

// The form of a command is made from the command: its arguments first,
// required, the target picked from the saved names, its flags after them;
// the line its answers make is the command's own line, shown on the review
// as komando prints it, with what running it does in words.
func TestScreenFormFromTheCommand(t *testing.T) {
	fillTest(t)
	spec, s := screenFormOf(t, "database", "postgres", "query")
	if spec.Title != "komando database postgres query" {
		t.Errorf("title %q", spec.Title)
	}
	db := fieldOf(t, spec, "arg0")
	if !db.Required || db.Rows == nil {
		t.Fatalf("the database is not a required pick list: %+v", db)
	}
	var names []string
	for _, r := range db.Rows(interactive.Answers{}) {
		names = append(names, r.Value)
	}
	if !slices.Equal(names, []string{"app-db"}) {
		t.Errorf("the database list is %q, want the saved one", names)
	}
	sql := fieldOf(t, spec, "arg1")
	if sql.Required || sql.Needed == nil || !sql.Needed(interactive.Answers{}) || sql.Needed(interactive.Answers{"flag:file": "q.sql"}) {
		t.Errorf("the SQL is not needed exactly while no file gives it")
	}
	line := spec.Line(interactive.Answers{"arg0": "app-db", "arg1": "select 1"})
	if line.Problem != "" {
		t.Fatal(line.Problem)
	}
	if want := []string{"database", "postgres", "query", "app-db", "select 1"}; !slices.Equal(line.Words, want) {
		t.Errorf("words %q, want %q", line.Words, want)
	}
	if want := []string{"database postgres query app-db 'select 1'"}; !slices.Equal(line.Shown, want) {
		t.Errorf("shown %q, want %q", line.Shown, want)
	}
	if line.Tier == "" {
		t.Error("the review does not say what running it does")
	}
	if !s.reviewed(line.Words) {
		t.Error("the line built is not the one the review showed")
	}
	if s.add != nil {
		t.Error("a command's own form counts as an add form")
	}
}

// A choice that belongs to the command (an enum) is a pick list of its
// values; a switch is a pick of No and Yes.
func TestScreenFormChoicesArePickLists(t *testing.T) {
	fillTest(t)
	for _, c := range []struct {
		path []string
		key  string
		want []string
	}{
		{[]string{"host", "ssh", "exec"}, "arg0", []string{"web1", "prod1"}},
	} {
		spec, _ := screenFormOf(t, c.path...)
		f := fieldOf(t, spec, c.key)
		if f.Rows == nil {
			t.Fatalf("%s %s is typed, want a pick list", strings.Join(c.path, " "), c.key)
		}
		var got []string
		for _, r := range f.Rows(interactive.Answers{}) {
			got = append(got, r.Value)
		}
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("%s %s offers %q, want %s among them", strings.Join(c.path, " "), c.key, got, w)
			}
		}
	}
	// every enum option of every leaf with a form is a pick list
	for _, l := range treeLeaves(tcl) {
		spec, ok := (&screenForms{cl: tcl}).form(l.Key.Path())
		if !ok {
			continue
		}
		for _, f := range spec.Fields {
			name, isFlag := strings.CutPrefix(f.Key, "flag:")
			if o, has := l.Option(name); isFlag && has && o.Kind == capability.Enum && f.Rows == nil {
				t.Errorf("%s --%s is an enum and typed", strings.Join(l.Key.Path(), " "), name)
			}
		}
	}
}

// A sensitive option, or one komando makes, is never a field of any form,
// and no form ever has a field for an approval flag or the output format.
func TestScreenFormNoSecretField(t *testing.T) {
	fillTest(t)
	leaf := capability.Leaf{Options: []capability.Option{{Name: "token", Sensitive: true}, {Name: "psk", Generated: true}, {Name: "user"}}}
	if !screenSecret(leaf, "flag:token") || !screenSecret(leaf, "flag:psk") || screenSecret(leaf, "flag:user") || screenSecret(leaf, "arg0") {
		t.Fatal("screenSecret does not tell a secret from the rest")
	}
	never := append(slices.Clone(formNeverFlags), "password")
	for _, l := range treeLeaves(tcl) {
		spec, ok := (&screenForms{cl: tcl}).form(l.Key.Path())
		if !ok {
			continue
		}
		for _, f := range spec.Fields {
			name, isFlag := strings.CutPrefix(f.Key, "flag:")
			if !isFlag {
				continue
			}
			if slices.Contains(never, name) {
				t.Errorf("%s asks --%s", strings.Join(l.Key.Path(), " "), name)
			}
			if o, has := l.Option(name); has && (o.Sensitive || o.Generated) {
				t.Errorf("%s asks the secret --%s", strings.Join(l.Key.Path(), " "), name)
			}
		}
	}
}

// A picked or typed value never becomes a flag (Audit I-1): an argument
// that starts with - makes no line, a flag's value stays inside its
// --name=value word, and no built line carries an approval flag.
func TestScreenFormValueNeverAFlag(t *testing.T) {
	fillTest(t)
	spec, s := screenFormOf(t, "database", "postgres", "query")
	for _, bad := range []string{"--allow-dangerous", "--yes", "-y", "--reveal"} {
		line := spec.Line(interactive.Answers{"arg0": bad, "arg1": "select 1"})
		if line.Problem == "" || line.Words != nil {
			t.Errorf("database %q: line %q, want a problem", bad, line.Words)
		}
		if s.reviewed([]string{"database", "postgres", "query", bad, "select 1"}) {
			t.Errorf("database %q: counted as reviewed", bad)
		}
		line = spec.Line(interactive.Answers{"arg0": "app-db", "arg1": "select 1", "flag:file": bad})
		if line.Problem == "" && slices.ContainsFunc(line.Words, func(w string) bool { return w == bad }) {
			t.Errorf("--file %q became a word of its own: %q", bad, line.Words)
		}
	}
	for _, words := range [][]string{
		{"database", "postgres", "query", "app-db", "--yes"},
		{"database", "postgres", "query", "app-db", "--allow-dangerous=true"},
		{"database", "postgres", "query", "app-db", "-y"},
		{"--reveal", "credential", "show", "x"},
	} {
		if screenFlagProblem(words) == "" {
			t.Errorf("%q passes", words)
		}
	}
	// after -- the words are the remote command's: -y there is its own
	if p := screenFlagProblem([]string{"host", "ssh", "exec", "web1", "--", "apt-get", "-y", "install", "htop"}); p != "" {
		t.Errorf("a remote command's -y refused: %s", p)
	}
}

// Every command the menu offers gets a form, or says it has none, and the
// answers a person would give (a default, the first row, a short word)
// make a line its own command parses.
func TestScreenFormEveryLeafBuildsALine(t *testing.T) {
	fillTest(t)
	file := filepath.Join(t.TempDir(), "x.conf")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	tries := []string{"web1", "1", "30s", "credential:x", "x", file, "10.0.0.7", "my-project", "us-east-1"}
	// the line an add form makes may start with another command: the
	// kubeconfig form imports the file
	starts := map[string][]string{"cluster kubernetes add": {"import", "kubeconfig"}}
	// open: leaves whose form does not yet make its own line (none now: the
	// WinRM add form, once open here, makes `host winrm add` since
	// fix/interactive-form-paths)
	open := map[string]bool{}
	made, tried := 0, 0
	for _, l := range treeLeaves(tcl) {
		path := l.Key.Path()
		key := strings.Join(path, " ")
		s := &screenForms{cl: tcl}
		spec, ok := s.form(path)
		if !ok {
			continue
		}
		made++
		a, unanswered := interactive.Answers{}, ""
		for _, f := range spec.Fields {
			if f.Show != nil && !f.Show(a) || !f.Required && (f.Needed == nil || !f.Needed(a)) {
				continue
			}
			v := ""
			if f.Default != nil {
				v = f.Default(a)
			}
			if v == "" && f.Rows != nil {
				for _, r := range f.Rows(a) {
					if r.Value != "" {
						v = r.Value
						break
					}
				}
			}
			for _, try := range tries {
				if v != "" {
					break
				}
				if f.Check == nil || f.Check(a, try) == "" {
					v = try
				}
			}
			if v == "" {
				unanswered = f.Key
				break
			}
			a[f.Key] = v
		}
		if unanswered != "" {
			t.Logf("%s: not tried, no test answer for %s", key, unanswered)
			continue
		}
		tried++
		line := spec.Line(a)
		want := path
		if w, ok := starts[key]; ok {
			want = w
		}
		good := line.Problem == "" && len(line.Words) >= len(want) && slices.Equal(line.Words[:len(want)], want)
		switch {
		case open[key] && good:
			t.Errorf("%s now makes its own line: remove it from open", key)
		case open[key]:
			t.Logf("%s: open (fix/interactive-form-paths): %q %s", key, line.Words, line.Problem)
		case line.Problem != "":
			t.Errorf("%s with %v: %s", key, a, line.Problem)
		case !good:
			t.Errorf("%s: the line %q is not the command's", key, line.Words)
		}
	}
	if made < 50 || tried < made*9/10 {
		t.Errorf("%d commands have a form, %d were tried", made, tried)
	}
}

// An add command whose path names the kind (host ssh add, database
// postgres add) is a form too, never asking which kind: the lines are the
// add, then the test.
func TestScreenFormAddForms(t *testing.T) {
	fillTest(t)
	for _, path := range [][]string{{"host", "ssh", "add"}, {"database", "postgres", "add"}} {
		spec, s := screenFormOf(t, path...)
		keys := fieldKeys(spec)
		if !slices.Contains(keys, "name") {
			t.Errorf("%s: no name field: %q", strings.Join(path, " "), keys)
		}
		for _, f := range spec.Fields {
			if strings.EqualFold(f.Ask, "Which database?") || strings.Contains(strings.ToLower(f.Ask), "what kind") {
				t.Errorf("%s asks what the path says: %q", strings.Join(path, " "), f.Ask)
			}
		}
		a := interactive.Answers{}
		for _, f := range spec.Fields {
			if f.Show != nil && !f.Show(a) || !f.Required {
				continue
			}
			switch {
			case f.Key == "name":
				a[f.Key] = "new1"
			case f.Default != nil && f.Default(a) != "":
				a[f.Key] = f.Default(a)
			case f.Rows != nil && len(f.Rows(a)) > 0:
				a[f.Key] = f.Rows(a)[0].Value
			default:
				a[f.Key] = "10.0.0.7"
			}
		}
		line := spec.Line(a)
		if line.Problem != "" {
			t.Errorf("%s with %v: %s", strings.Join(path, " "), a, line.Problem)
			continue
		}
		if s.add == nil || !s.reviewed(line.Words) {
			t.Errorf("%s: the add form's lines are not kept to run", strings.Join(path, " "))
		}
		if !slices.Equal(line.Words[:len(path)], path) || len(line.Shown) < 1 {
			t.Errorf("%s: words %q shown %q", strings.Join(path, " "), line.Words, line.Shown)
		}
	}
}

// After the screen, a line seen whole on the review is not asked Run it?
// again: Enter there was the yes, and the audit says so. A step a person
// types the name for is still asked.
func TestPromptFillAfterTheReview(t *testing.T) {
	fillTest(t)
	t.Cleanup(func() { tcl.screenReviewed, tcl.askedScreen = false, false })
	tcl.screenReviewed, tcl.askedScreen = true, true
	drawn := promptFake(t)
	line := []string{"host", "ssh", "exec", "web1", "--", "uptime"}
	got, err := promptFill(tcl, line)
	if err != nil || !slices.Equal(got, line) {
		t.Fatalf("got %q, %v\n%s", got, err, drawn)
	}
	if strings.Contains(drawn.String(), "Run it?") || tcl.promptConfirmed != screenYes {
		t.Errorf("asked again, or the yes is not the review's (%q):\n%s", tcl.promptConfirmed, drawn)
	}
	if !tcl.fillSeen.prompted || !slices.Equal(tcl.fillSeen.line, line) {
		t.Error("Next time: will not show the line")
	}
	// no command of the tree has a row that asks for a typed name any more
	// (the commands that had one left in v0.19.0), so the test gives group
	// create one for its run
	gc, _, err := newRoot(tcl).Find([]string{"group", "create"})
	if err != nil || gc == nil {
		t.Fatalf("group create: %v", err)
	}
	was := riskRows
	t.Cleanup(func() { riskRows = was })
	riskRows = append(slices.Clone(was), riskRow{key: cmdKeys[cmdID(gc)], tier: tierChange, what: "changes the group",
		typed: "changes the group", items: "servers"})
	drawn = promptFake(t, "web1")
	if _, err := promptFill(tcl, []string{"group", "create", "web", "web1"}); err != nil {
		t.Fatalf("%v\n%s", err, drawn)
	}
	if !strings.Contains(drawn.String(), " to continue") {
		t.Errorf("the typed name was not asked after the review:\n%s", drawn)
	}
	riskRows = was
	// a typed line, no screen: runs as it always did
	tcl.screenReviewed, tcl.askedScreen = false, false
	drawn = promptFake(t)
	if _, err := promptFill(tcl, line); err != nil || drawn.Len() != 0 || tcl.promptConfirmed != "" {
		t.Errorf("a typed line was asked something: %v %q\n%s", err, tcl.promptConfirmed, drawn)
	}
}

// interactiveStart with a form: the words of the reviewed line come back,
// the call says the review showed them, and the line printed is the one
// shown.
func TestInteractiveStartFormAndReview(t *testing.T) {
	fillTest(t)
	// the stub menu has one command, host ssh list, under its group: Enter
	// opens each level, the form (no fields) and then runs the review
	s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
	errBuf := useScreen(t, s)
	interactiveForm = func(forms *screenForms) func([]string) (interactive.FormSpec, bool) {
		return func(path []string) (interactive.FormSpec, bool) {
			words := append(slices.Clone(path), "--tag=web")
			return interactive.FormSpec{Title: "komando host ssh list", Line: func(interactive.Answers) interactive.Line {
				forms.last = words // as every form's Line does: the line the review shows
				return interactive.Line{Words: words, Shown: []string{screenShown(words)}, Tier: screenTier(words)}
			}}, true
		}
	}
	got, err := interactiveStart(tcl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"host", "ssh", "list", "--tag=web"}; !slices.Equal(got, want) {
		t.Fatalf("words %q, want %q", got, want)
	}
	if !strings.Contains(s.out.String(), "Run this?") {
		t.Errorf("no review drawn:\n%q", s.out.String())
	}
	if !tcl.askedScreen || !tcl.screenReviewed {
		t.Error("the call does not say the review showed the line")
	}
	if !strings.HasSuffix(errBuf.String(), "$ komando host ssh list --tag=web\n") {
		t.Errorf("printed %q", errBuf.String())
	}
}

// The forms only make fields and lines: the file runs nothing, starts no
// process, opens no vault and writes nothing (design note 3.1).
func TestScreenFormRunsNothing(t *testing.T) {
	src, err := os.ReadFile("form.go")
	if err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "form.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	banned := []string{"pickRunOne", "pickCommand", "formRunSpec", "promptAddRun", "ExecuteContextC", "Execute", "Command", "Save", "saveState", "openVault", "askRun", "askText", "askPick"}
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := ""
		switch fn := c.Fun.(type) {
		case *ast.Ident:
			name = fn.Name
		case *ast.SelectorExpr:
			name = fn.Sel.Name
			if x, ok := fn.X.(*ast.Ident); ok && (x.Name == "exec" || x.Name == "os" && fn.Sel.Name != "ReadFile") {
				t.Errorf("form.go calls %s.%s", x.Name, name)
			}
		}
		if slices.Contains(banned, name) {
			t.Errorf("form.go calls %s", name)
		}
		return true
	})
}

// A command typed with something missing gets a form of what is missing
// only; the line keeps every typed word where it was, global flags too.
func TestScreenFormTyped(t *testing.T) {
	fillTest(t)
	s := &screenForms{cl: tcl}
	for _, args := range [][]string{{"host", "ssh", "list"}, {"database", "postgres", "query", "app-db", "--file", "q.sql"}, {"version"}} {
		if _, ok := s.typed(args); ok {
			t.Errorf("%q: a form for a line with nothing missing", args)
		}
	}
	spec, ok := s.typed([]string{"-o", "text", "group", "create", "web"})
	if !ok {
		t.Fatal("group create web: no form for the missing members")
	}
	if keys := fieldKeys(spec); len(keys) != 1 || !spec.Fields[0].Required {
		t.Fatalf("fields %q, want the one missing, required", keys)
	}
	line := spec.Line(interactive.Answers{spec.Fields[0].Key: "web1 web2"})
	if want := []string{"-o", "text", "group", "create", "web", "web1", "web2"}; line.Problem != "" || !slices.Equal(line.Words, want) {
		t.Errorf("line %q (%s), want %q", line.Words, line.Problem, want)
	}
	if !s.reviewed(line.Words) {
		t.Error("the typed form's line is not the one reviewed")
	}
	spec, ok = s.typed([]string{"database", "postgres", "query"})
	if !ok {
		t.Fatal("database postgres query: no form")
	}
	if line := spec.Line(interactive.Answers{"arg0": "--yes", "arg1": "select 1"}); line.Problem == "" {
		t.Errorf("a database named --yes made the line %q", line.Words)
	}
}

// TestScreenFormsGolden pins the real screens of a few commands: the first
// screen of the form and the review of a line, at 80 and 120 columns,
// with colour and without. The forms are made from the commands
// themselves, so a changed question or flag text shows here.
func TestScreenFormsGolden(t *testing.T) {
	fillTest(t)
	was := out.UnicodeOK
	out.UnicodeOK = func() bool { return true }
	t.Cleanup(func() { out.UnicodeOK = was })
	var b strings.Builder
	for _, c := range []struct {
		path []string
		a    interactive.Answers
	}{
		{[]string{"database", "postgres", "query"}, interactive.Answers{"arg0": "app-db", "arg1": "select * from orders"}},
		{[]string{"host", "ssh", "exec"}, interactive.Answers{"arg0": "web1", "arg1": "systemctl restart nginx"}},
		{[]string{"group", "create"}, interactive.Answers{"arg0": "web", "arg1": "web1"}},
		{[]string{"host", "ssh", "add"}, interactive.Answers{"name": "web2", "address": "10.0.0.7", "user": "deploy"}},
	} {
		spec, _ := screenFormOf(t, c.path...)
		line := spec.Line(c.a)
		for _, st := range []struct {
			name string
			s    interactive.Style
		}{{"w80-plain", interactive.Style{Width: 80}}, {"w80-color", interactive.Style{Width: 80, Color: true}},
			{"w120-plain", interactive.Style{Width: 120}}, {"w120-color", interactive.Style{Width: 120, Color: true}}} {
			form := interactive.NewForm(spec.Title, spec.Fields)
			form.Resize(st.s.Width, 24)
			fmt.Fprintf(&b, "### %s form %s\n%s\n", strings.Join(c.path, " "), st.name, strings.Join(interactive.DrawForm(form, st.s), "\n"))
			if line.Problem != "" {
				fmt.Fprintf(&b, "### %s review %s\nproblem: %s\n", strings.Join(c.path, " "), st.name, line.Problem)
				continue
			}
			fmt.Fprintf(&b, "### %s review %s\n%s\n", strings.Join(c.path, " "), st.name,
				strings.Join(interactive.DrawReview(interactive.NewReview(line.Tier, line.Shown...), st.s), "\n"))
		}
	}
	matchGolden(t, "testdata/screen_forms_golden.txt", strings.ReplaceAll(b.String(), "\x1b", "^["))
}

// An add form's typed or picked value never becomes a flag (Audit I-1):
// notes that read --yes stay inside --notes= (confirm read, N11), a value
// that would stand as a word of its own and starts with - makes no line
// (TestScreenAddFormDashOnlyWhereItIsAWord), and the joining of flags is
// the last line of defence: a word before -- that is no flag of the
// command makes no line.
func TestScreenAddFormValueNeverAFlag(t *testing.T) {
	fillTest(t)
	spec, s := screenFormOf(t, "host", "ssh", "add")
	for _, bad := range []string{"--yes", "--allow-dangerous", "-y", "--reveal=true"} {
		line := spec.Line(interactive.Answers{"name": "new1", "address": "10.0.0.7", "user": "deploy", "notes": bad})
		if line.Problem != "" || !slices.Contains(line.Words, "--notes="+bad) || carriesApproval(line.Words) {
			t.Errorf("notes %q: %q %s", bad, line.Words, line.Problem)
		}
		if s.add == nil || !slices.Equal(s.add.cmds[0], line.Words) {
			t.Errorf("notes %q: the line run is not the line shown", bad)
		}
	}
	for _, words := range [][]string{
		{"host", "ssh", "add", "new1", "deploy@10.0.0.7", "--bogus", "x"},
		{"host", "ssh", "add", "new1", "-y"},
		{"host", "ssh", "add", "new1", "deploy@10.0.0.7", "--port"},
	} {
		got, p := screenJoinFlags(tcl, words)
		if p == "" {
			p = screenFlagProblem(got)
		}
		if p == "" {
			t.Errorf("%q passes as %q", words, got)
		}
	}
	// a short flag a form writes (-g) becomes its long word with the value in it
	if got, p := screenJoinFlags(tcl, []string{"import", "kubeconfig", "-g", "web"}); p != "" || !slices.Equal(got, []string{"import", "kubeconfig", "--group=web"}) {
		t.Errorf("-g web: %q %q", got, p)
	}
	got, p := screenJoinFlags(tcl, []string{"host", "ssh", "add", "new1", "deploy@10.0.0.7", "--port", "2222", "--protected", "--notes", "--yes"})
	if want := []string{"host", "ssh", "add", "new1", "deploy@10.0.0.7", "--port=2222", "--protected", "--notes=--yes"}; p != "" || !slices.Equal(got, want) {
		t.Errorf("got %q %q, want %q", got, p, want)
	}
}

// Every command the menu offers opens a form (design note 2.1, changed
// 2026-12-01: every leaf opens the Form, then the Review); the line
// questions are only the fallback of section 2.4.
func TestScreenFormEveryLeafHasAForm(t *testing.T) {
	fillTest(t)
	var none []string
	for _, l := range treeLeaves(tcl) {
		s := &screenForms{cl: tcl}
		p := l.Key.Path()
		if _, ok := s.form(p); !ok && !slices.ContainsFunc(menuNotBuilt, func(nb []string) bool { return slices.Equal(nb, p) }) {
			none = append(none, strings.Join(p, " ")) // login gcp and login azure say they are not built yet: no form
		}
	}
	if len(none) > 0 {
		t.Errorf("no form (%d): %s", len(none), strings.Join(none, ", "))
	}
}

// An add command whose path names the command, with several forms of it
// (registry oci add: Docker Hub, GitHub, ...), picks the form in its first
// field; the questions of the other forms never show, and the line is the
// picked form's.
func TestScreenFormAddPicksItsKind(t *testing.T) {
	fillTest(t)
	spec, s := screenFormOf(t, "registry", "oci", "add")
	kind := fieldOf(t, spec, "kind")
	rows := kind.Rows(interactive.Answers{})
	if len(rows) < 2 || !kind.Required {
		t.Fatalf("the first field picks no form: %+v", rows)
	}
	if line := spec.Line(interactive.Answers{}); line.Problem == "" {
		t.Errorf("a line with no form picked: %q", line.Words)
	}
	a := interactive.Answers{"kind": rows[0].Value}
	for _, f := range spec.Fields[1:] {
		on := f.Show(a)
		if on && !strings.HasPrefix(f.Key, "k"+rows[0].Value+":") {
			t.Errorf("%s shows while %s is picked", f.Key, rows[0].Label)
		}
		if !on || !f.Required {
			continue
		}
		v := ""
		if f.Default != nil {
			v = f.Default(a)
		}
		if v == "" && f.Rows != nil && len(f.Rows(a)) > 0 {
			v = f.Rows(a)[0].Value
		}
		if v == "" {
			v = "new1"
		}
		a[f.Key] = v
	}
	line := spec.Line(a)
	if line.Problem != "" {
		t.Fatalf("with %v: %s", a, line.Problem)
	}
	if !slices.Equal(line.Words[:3], []string{"registry", "oci", "add"}) || s.add == nil || !s.reviewed(line.Words) {
		t.Errorf("the line %q is not kept as the add's", line.Words)
	}
}

// The review says what running the line does in words. A tier that holds
// only when the command finds something (a query that deletes data, a
// command that matches a destructive rule) is said with its condition,
// never as a certainty: a select is not "cannot be undone".
func TestScreenTierSaysWhenItHolds(t *testing.T) {
	fillTest(t)
	for _, c := range []struct {
		words      []string
		want, deny string
	}{
		{[]string{"database", "postgres", "query", "app-db", "select 1"}, "If the query deletes data", "This cannot be undone."},
		{[]string{"host", "ssh", "exec", "web1", "--", "systemctl", "restart", "nginx"}, "If the command matches a destructive rule", "This cannot be undone."},
		{[]string{"group", "create", "web", "web1"}, "This changes something.", "If "},
		{[]string{"audit", "list"}, "This only reads", "If "},
		// the condition names a flag the line does not give: it cannot hold
		{[]string{"host", "ssh", "add", "web2", "root@10.0.0.7"}, "Saves web2 in komando's list. Nothing changes on the server.", "If "},
		{[]string{"host", "ssh", "remove", "web1"}, "Takes web1 off komando's list. Nothing changes on the server.", "If "},
		{[]string{"host", "ssh", "edit", "web1", "--port", "2222"}, "Changes web1 in komando's list. Nothing changes on the server.", "If "},
		{[]string{"host", "ssh", "rename", "web1", "web9"}, "Renames web1 to web9 in komando's list. Nothing changes on the server.", "If "},
	} {
		got := screenTier(c.words)
		if !strings.Contains(got, c.want) || strings.Contains(got, c.deny) {
			t.Errorf("%q: %q, want %q and no %q", c.words, got, c.want, c.deny)
		}
	}
}

// Every field of every form is one line in the old add questions' form
// (owner, 2026-12-01: "Name, like web1:"): a short noun label, never the
// Use line's upper-case word or a flag's name, never a question, at most
// about 40 characters, with nothing more drawn until ? (flow audit F12).
// Its question and help sit behind ?, and a typed field has an example.
func TestScreenFormFieldsAreWorded(t *testing.T) {
	fillTest(t)
	var bad []string
	for _, l := range treeLeaves(tcl) {
		s := &screenForms{cl: tcl}
		spec, ok := s.form(l.Key.Path())
		if !ok {
			continue
		}
		for _, f := range spec.Fields {
			at := strings.Join(l.Key.Path(), " ") + " " + f.Key + " (" + f.Ask + ")"
			label := strings.TrimSpace(f.Ask)
			use := ""
			if i, ok := strings.CutPrefix(f.Key, "arg"); ok {
				if n, err := strconv.Atoi(i); err == nil && n < len(l.Args) {
					use = l.Args[n].Name
				}
			}
			switch {
			case label == "" || label == use || strings.HasPrefix(label, "-"):
				bad = append(bad, at+": the bare placeholder")
			case strings.HasSuffix(label, "?"):
				bad = append(bad, at+": a question, not a label")
			case len([]rune(label)) > 40:
				bad = append(bad, at+": longer than 40 characters")
			}
			if strings.TrimSpace(f.Help) == "" {
				bad = append(bad, at+": no help behind ?")
			}
			if f.Rows == nil && f.Example == "" {
				bad = append(bad, at+": typed with no example")
			}
			one := f
			one.Show, one.Advanced, one.Needed = nil, false, nil
			form := interactive.NewForm(spec.Title, []interactive.Field{one})
			drawn := interactive.DrawForm(form, interactive.Style{Width: 80})
			help := strings.Join(strings.Fields(f.Help), " ")
			for _, line := range drawn[1:] {
				if len(help) > 20 && strings.Contains(strings.Join(strings.Fields(line), " "), help[:20]) {
					bad = append(bad, at+": the help is drawn before ?")
				}
			}
			if f.Rows == nil && len(drawn) != 3 {
				bad = append(bad, at+fmt.Sprintf(": %d lines before ?", len(drawn)-2))
			}
		}
	}
	if len(bad) > 0 {
		t.Errorf("%d fields:\n%s", len(bad), strings.Join(bad, "\n"))
	}
}

// object move needs where to (flow audit F14): the destination is asked
// unless --mode (SFTP: change the permissions instead) is given.
func TestScreenFormObjectMoveAsksTheDestination(t *testing.T) {
	fillTest(t)
	for _, p := range []string{"s3", "gcs", "azblob", "sftp", "ftp", "smb", "webdav"} {
		spec, _ := screenFormOf(t, "storage", p, "object", "move")
		dst := fieldOf(t, spec, "arg2")
		a := interactive.Answers{"arg0": "bucket1", "arg1": "logs/app.log"}
		if !dst.Required && (dst.Needed == nil || !dst.Needed(a)) {
			t.Errorf("%s: the destination is not asked", p)
		}
		if p == "sftp" {
			a["flag:mode"] = "0640"
			if dst.Needed == nil || dst.Needed(a) {
				t.Errorf("sftp: the destination is still needed with --mode")
			}
		}
	}
}

// N1 (second read, 2026-12-01): a password typed into host ssh add's user
// never leaves its field by any key, never reaches the review and never
// reaches the argument list of the child processes the add runs; a value
// shaped like a flag never becomes one.
func TestScreenFormSecretNeverReachesTheLine(t *testing.T) {
	fillTest(t)
	spec, s := screenFormOf(t, "host", "ssh", "add")
	keys := map[string]term.Key{"Enter": {Kind: term.KeyEnter}, "Tab": {Kind: term.KeyTab}, "Down": {Kind: term.KeyDown},
		"Up": {Kind: term.KeyUp}, "Shift-Tab": {Kind: term.KeyBackTab}}
	for _, bad := range []string{"deploy:hunter2", "--group=x"} {
		for name, k := range keys {
			form := interactive.NewForm(spec.Title, spec.Fields)
			for _, v := range []string{"new1", "10.0.0.7"} {
				for _, r := range v {
					form.Key(term.Key{Kind: term.KeyRune, Rune: r})
				}
				form.Key(term.Key{Kind: term.KeyEnter})
			}
			if form.Field().Key != "user" {
				t.Fatalf("the third field is %s", form.Field().Key)
			}
			form.Key(term.Key{Kind: term.KeyClear})
			for _, r := range bad {
				form.Key(term.Key{Kind: term.KeyRune, Rune: r})
			}
			if r, _ := form.Key(k); r != interactive.Stay || form.Field().Key != "user" {
				t.Errorf("%q then %s left the user field (now %s)", bad, name, form.Field().Key)
			}
		}
		// the last check, whatever way a value comes in: no line, nothing kept to run
		line := spec.Line(interactive.Answers{"name": "new1", "address": "10.0.0.7", "user": bad})
		if line.Problem == "" || s.add != nil || s.last != nil {
			t.Errorf("user %q: line %q, kept %v", bad, line.Words, s.add)
		}
	}
	// a good line: the arguments every child gets hold no planted secret
	line := spec.Line(interactive.Answers{"name": "new1", "address": "10.0.0.7", "user": "deploy"})
	if line.Problem != "" || s.add == nil {
		t.Fatalf("a good line: %s", line.Problem)
	}
	for _, c := range append(s.add.cmds, line.Words, line.Shown) {
		if strings.Contains(strings.Join(c, " "), "hunter2") {
			t.Errorf("the planted secret is in %q", c)
		}
	}
}

// N2 (second read): a typed command with a word missing gathers every
// answer on its form, the ones an answer makes needed too (import, then
// csv, needs the file), and its review is of the whole line only.
func TestScreenFormTypedAsksWhatAnAnswerMakesNeeded(t *testing.T) {
	fillTest(t)
	s := &screenForms{cl: tcl}
	spec, ok := s.typed([]string{"import"})
	if !ok {
		t.Fatal("import typed alone has no form")
	}
	file := fieldOf(t, spec, "arg1")
	if file.Needed == nil || !file.Needed(interactive.Answers{"arg0": "csv"}) {
		t.Fatal("the file is not needed on the form once csv is picked")
	}
	if line := spec.Line(interactive.Answers{"arg0": "csv"}); line.Problem == "" || s.reviewed(line.Words) {
		t.Errorf("a half-built line went to the review: %q", line.Words)
	}
	if line := spec.Line(interactive.Answers{"arg0": "csv", "arg1": "./x.csv"}); line.Problem != "" || !s.reviewed(line.Words) {
		t.Errorf("the whole line: %q %s", line.Words, line.Problem)
	}
}

// N2: a question still asked on a line after the review makes the review
// no yes for it: Run it? is asked, and the audit records that yes.
func TestPromptFillAsksRunItAfterALateQuestion(t *testing.T) {
	fillTest(t)
	t.Cleanup(func() { tcl.screenReviewed, tcl.askedScreen = false, false })
	tcl.screenReviewed, tcl.askedScreen = true, true
	drawn := promptFake(t, "./x.csv", "n")
	if _, err := promptFill(tcl, []string{"import", "csv"}); err == nil {
		t.Fatalf("it ran with no yes:\n%s", drawn)
	}
	if !strings.Contains(drawn.String(), "Run it?") || tcl.promptConfirmed == screenYes {
		t.Errorf("Run it? was not asked (confirmed %q):\n%s", tcl.promptConfirmed, drawn)
	}
}

// N7 (second read): reviewed is true only for the very words the review
// showed last.
func TestScreenReviewedIsTheSameWords(t *testing.T) {
	s := &screenForms{last: []string{"group", "create", "web", "web1"}}
	for _, words := range [][]string{{"group", "create", "web", "web2"}, {"group", "create", "web"}, {"group", "create", "web", "web1", "web2"}, nil} {
		if s.reviewed(words) {
			t.Errorf("%q counted as reviewed", words)
		}
	}
	if !s.reviewed([]string{"group", "create", "web", "web1"}) {
		t.Error("the words shown are not reviewed")
	}
}

// N10 (confirm read, 2026-12-01): the password check looks only at the
// fields that hold an address or a login, and only at a value shaped
// USER:SECRET@HOST or SCHEME://USER:SECRET@HOST. SQL, filters, notes,
// image names and free text that hold a colon and an at-sign are never
// refused by it; a real one in an address or a login still is.
func TestScreenSecretCheckOnlyOnLogins(t *testing.T) {
	fillTest(t)
	for _, c := range []struct {
		path    []string
		answers interactive.Answers
		refused bool
	}{
		// the reader's four examples: allowed
		{[]string{"database", "postgres", "query"}, interactive.Answers{"arg0": "app-db", "arg1": "select name::text from users where email = 'bob@corp.com'"}, false},
		{[]string{"database", "mongodb", "query"}, interactive.Answers{"arg0": "app-db", "arg1": `{"email": "bob:x@corp.com"}`}, false},
		{[]string{"host", "ssh", "add"}, interactive.Answers{"name": "new1", "address": "10.0.0.7", "user": "deploy", "notes": "Owner: alice@corp.com"}, false},
		{[]string{"registry", "oci", "image", "show"}, interactive.Answers{"arg0": "reg1", "arg1": "myorg/api:1.4.2@sha256:0123abcd"}, false},
		// a real one in an address or a login: refused
		{[]string{"host", "ssh", "add"}, interactive.Answers{"name": "new1", "address": "root:hunter2@10.0.0.7", "user": "deploy"}, true},
		{[]string{"host", "ssh", "add"}, interactive.Answers{"name": "new1", "address": "ssh://root:hunter2@10.0.0.7", "user": "deploy"}, true},
		{[]string{"host", "ssh", "add"}, interactive.Answers{"name": "new1", "address": "10.0.0.7", "user": "deploy:hunter2"}, true},
	} {
		spec, s := screenFormOf(t, c.path...)
		line := spec.Line(c.answers)
		if c.refused && (line.Problem == "" || s.last != nil) {
			t.Errorf("%s %v: not refused, line %q", strings.Join(c.path, " "), c.answers, line.Words)
		}
		if !c.refused && strings.Contains(line.Problem, "password") {
			t.Errorf("%s %v: refused as a password: %s", strings.Join(c.path, " "), c.answers, line.Problem)
		}
	}
	// the shape, one value at a time (L4 of the read at c819272a: a port with
	// an @ later in the path is a URL, and a secret that starts with / or
	// holds a space is still a secret)
	for v, want := range map[string]bool{
		"root:hunter2@10.0.0.7": true, "postgres://app:pw@db:5432/shop": true, "ssh://u:p@h": true,
		"user:/pw@host": true, "user:pa ss@host": true, "user:p@ss@host": true, "user:12345@host": true,
		"https://user:/pw@host/path": true, "ftp://u:a b c@files.example.com:21/pub": true,
		// D1 of the delta read: / ? # and @ inside the secret; D2: a secret never starts with a space
		"app:pa/ss@db.example.com": true, "app:pa?ss@db.example.com": true, "deploy:pa#ss@db.example.com": true,
		"ssh://u:p/w@h:22": true, "https://u:pa/ss@example.com": true, "alice@corp.example.com:pw@host": true,
		"app:pa/ss/more?x=1#y@db.example.com:5432": true, "postgres://app:pa/ss@db:5432/shop": true,
		"user: pw@host:22": false, "Owner: alice@corp.com": false,
		"root@10.0.0.7": false, "10.0.0.7:22": false, "select a::text, 'b@c'": false,
		"myorg/api:1.4@sha256:01": false, "postgres://app@db:5432/shop": false,
		"https://registry.example.com:5000/org/app@sha256:abc": false, "https://example.com:8443/a@b": false,
		"db.example.com:5432": false,
		// E1 of the second delta: a secret that starts with digits then / ? #; a URL with a scheme keeps its port
		"app:1234/ab@db.example.com": true, "app:2024?x@db.example.com": true, "app:99#x@db.example.com": true,
		"https://app:1234/ab@db.example.com": false,
		// no scheme: HOST:PORT/PATH@x reads as a login and is refused (a retype, never a leak)
		"host.example.com:8080/path@v1": true, "localhost:5432/db?user=a@b": true,
		"git@github.com:org/repo.git": false, "user:@host": false, "user:pw@": false, "https://example.com/a@b:c": false,
		"https://[::1]:8080/a@b": false, "": false,
	} {
		if got := credentialShaped(v); got != want {
			t.Errorf("credentialShaped(%q) = %v, want %v", v, got, want)
		}
	}
	// what is shaped like one never reaches the line: the add form refuses
	// it, whichever login field it was typed in, and the line is not built
	for _, v := range []string{"user:/pw@host", "user:pa ss@host", "root:hunter2@10.0.0.7"} {
		for _, field := range []string{"address", "user"} {
			spec, s := screenFormOf(t, "host", "ssh", "add")
			a := interactive.Answers{"name": "new1", "address": "10.0.0.7", "user": "deploy"}
			a[field] = v
			line := spec.Line(a)
			if line.Problem == "" || s.last != nil || strings.Contains(strings.Join(line.Shown, " "), "pw") || strings.Contains(strings.Join(line.Words, " "), "hunter2") {
				t.Errorf("%s=%q reached the line: %q (%s)", field, v, line.Shown, line.Problem)
			}
		}
	}
}

// N11 (confirm read): a value that starts with a dash is refused only
// where it would stand as a word of its own; notes are always written
// inside --notes=, so there it is the person's text.
func TestScreenAddFormDashOnlyWhereItIsAWord(t *testing.T) {
	fillTest(t)
	spec, _ := screenFormOf(t, "host", "ssh", "add")
	line := spec.Line(interactive.Answers{"name": "new1", "address": "10.0.0.7", "user": "deploy", "notes": "-- moved from the old rack"})
	if line.Problem != "" || !slices.Contains(line.Words, "--notes=-- moved from the old rack") {
		t.Errorf("notes with a dash: %q %s", line.Words, line.Problem)
	}
	for _, a := range []interactive.Answers{
		{"name": "new1", "address": "10.0.0.7", "user": "--group=x"},
		{"name": "-x", "address": "10.0.0.7", "user": "deploy"},
	} {
		if line := spec.Line(a); line.Problem == "" {
			t.Errorf("%v: a dash value became a word: %q", a, line.Words)
		}
	}
}

// The review of a cloud login or logout says what will happen before it
// runs: the browser sign-in and the code to confirm, the login that ends.
func TestScreenTierSaysWhatACloudLoginDoes(t *testing.T) {
	fillTest(t)
	login := screenTier([]string{"login", "aws", "--profile", "prod"})
	for _, want := range []string{"browser", "AWS"} {
		if !strings.Contains(login, want) {
			t.Errorf("login aws says %q, want %q in it", login, want)
		}
	}
	if login == "Only a person at a terminal can run this." {
		t.Errorf("login aws says only the tier: %q", login)
	}
	logout := screenTier([]string{"logout", "aws", "--all"})
	if !strings.Contains(logout, "komando login aws") || !strings.Contains(logout, "Ends the AWS login") {
		t.Errorf("logout aws says %q: it should say the login ends and login aws is needed again", logout)
	}
}

// screenBaseAnswers answers every field of a form so that a line can be
// built: a field's default, else the first row of its list, else its
// example, else a word. Two passes, as a list may depend on an answer.
func screenBaseAnswers(spec interactive.FormSpec) interactive.Answers {
	a := interactive.Answers{}
	for range 2 {
		for _, f := range spec.Fields {
			if a[f.Key] != "" && a[f.Key] != "x1" {
				continue
			}
			v := ""
			if f.Default != nil {
				v = f.Default(a)
			}
			if v == "" && f.Rows != nil {
				for _, r := range f.Rows(a) {
					if r.Value != "" {
						v = r.Value
						break
					}
				}
			}
			if v == "" && f.Rows == nil {
				v = f.Example
			}
			a[f.Key] = cmp.Or(v, "x1")
		}
	}
	return a
}

// secretNoControl are the login fields that cannot build a control line with
// a plain answer, each with its reason. A field that is not here must build
// one: the walk below proves a secret stays off the line only where a line
// is built.
var secretNoControl = map[string]string{}

// D1 and E2 of the delta reads: a typed value with a secret in it (a secret
// may hold / ? # @ and spaces, and may start with digits) never appears in the
// review text or in the words that run, in any login field of any form of the
// menu: not after the clean-up the screen runs when the field is left, and
// not when the value comes in whatever other way. Every login field builds a
// control line with a plain value, so the walk reaches its line (or the field
// is in secretNoControl with its reason).
func TestScreenNoSecretInAnyLoginFieldOfAnyForm(t *testing.T) {
	fillTest(t)
	secrets := []string{
		"app:zQ9/x@db.example.com", "app:zQ9?x@db.example.com", "app:zQ9#x@db.example.com", "app:zQ9 x@db.example.com",
		"deploy:zQ9?x@db.example.com:5432", "alice@corp.example.com:zQ9@host", "ssh://u:zQ9/x@h:22", "user:/zQ9@host",
		"https://u:zQ9/x@example.com/path", "root:zQ9@10.0.0.7",
		"app:1234/zQ9@db.example.com", "app:2024?zQ9@db.example.com", "deploy:99#zQ9@10.0.0.7",
	}
	s := &screenForms{cl: tcl}
	fields := 0
	for _, l := range treeLeaves(tcl) {
		path := strings.Join(l.Key.Path(), " ")
		spec, ok := s.form(l.Key.Path())
		if !ok {
			continue
		}
		for _, f := range spec.Fields {
			if f.Clean == nil { // not a login field: the password check does not read it
				continue
			}
			fields++
			base := screenBaseAnswers(spec)
			base[f.Key] = "app@db.example.com"
			if line := spec.Line(base); line.Problem != "" {
				if _, listed := secretNoControl[path+" "+f.Key]; !listed {
					t.Errorf("%s field %s: no control line with a plain value (%s): fix the base answers or list the field in secretNoControl with a reason", path, f.Key, line.Problem)
				}
				continue
			}
			for _, v := range secrets {
				// as the screen takes it: cleaned when the field is left, then checked
				got := v
				if clean, found := f.Clean(v); found {
					got = clean
				}
				a := interactive.Answers{}
				for k, x := range base {
					a[k] = x
				}
				a[f.Key] = got
				if f.Check != nil && f.Check(a, got) != "" {
					continue // the field refuses it
				}
				line := spec.Line(a)
				if text := strings.Join(line.Shown, "\n") + "\n" + strings.Join(line.Words, "\x00"); strings.Contains(text, "zQ9") {
					t.Errorf("%s field %s: %q reached the line: %q", path, f.Key, v, line.Shown)
				}
				// whatever other way the value came in: the line is refused or has no secret
				a[f.Key] = v
				line = spec.Line(a)
				if text := strings.Join(line.Shown, "\n") + "\n" + strings.Join(line.Words, "\x00"); line.Problem == "" && strings.Contains(text, "zQ9") {
					t.Errorf("%s field %s: %q came in raw and reached the line: %q", path, f.Key, v, line.Shown)
				}
			}
		}
	}
	if fields < 100 {
		t.Fatalf("the walk read %d login fields: it did not reach the forms", fields)
	}
}
