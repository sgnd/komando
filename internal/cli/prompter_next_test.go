package cli

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/dbx"
	"github.com/sgnd/komando/internal/driver"
)

// Every command komando suggests to a person (komando alone, the COMMANDS
// after a show, Next:) is a real command line that parses.
func TestSuggestedCommandsParse(t *testing.T) {
	check := func(source, line string) {
		formParse(t, source, formSplitWords(strings.TrimPrefix(strings.TrimSpace(line), "$ komando ")))
	}
	for _, l := range strings.Split(personHelp(), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "$ komando ") {
			check("komando alone", l)
		}
	}
	for kind, cmds := range itemCommands {
		for _, c := range cmds {
			// a show of a VPN fills in its kind (itemHelp does the same)
			check("show "+kind, strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(c, "{}", "web1"), "{P}", "s3"), "{TP}", "storage s3"), "vpn KIND ", "vpn wireguard "))
		}
	}
	for key, h := range formHints {
		if len(h.next) > 3 {
			t.Errorf("%s: %d Next: lines, at most 3", key, len(h.next))
		}
		for _, n := range h.next {
			check(key+" next", strings.ReplaceAll(strings.ReplaceAll(n, "{}", "web1"), "{P}", "s3"))
		}
	}
	// a hint, a show command and a suggestion name real commands, and a
	// suggestion never brings in an approval
	root := newRoot(tcl)
	for _, keys := range [][]string{slices.Sorted(maps.Keys(formHints)), slices.Sorted(maps.Keys(showKinds))} {
		for _, key := range keys {
			if c, _, err := root.Find(strings.Fields(key)); err != nil || commandKey(c) != key {
				t.Errorf("%q is not a command", key)
			}
		}
	}
	for kind, cmds := range itemCommands {
		for _, c := range cmds {
			for _, f := range []string{"yes", "allow-dangerous", "reveal"} {
				if strings.Contains(c, "--"+f) {
					t.Errorf("show %s: %q adds --%s", kind, c, f)
				}
			}
		}
	}
	for key, h := range formHints {
		for _, n := range h.next {
			for _, f := range []string{"yes", "allow-dangerous", "reveal"} {
				if strings.Contains(n, "--"+f) {
					t.Errorf("%s next: %q adds --%s", key, n, f)
				}
			}
		}
	}
	// every list is shown for some item
	shown := map[string]bool{}
	for _, k := range showKinds {
		shown[k] = true
	}
	for kind := range itemCommands {
		if base, _, _ := strings.Cut(kind, ":"); !shown[kind] && !slices.Contains([]string{"server", "swarm", "entry", "db", "cache", "queue", "storage", "cluster", "registry", "vpn"}, base) {
			t.Errorf("itemCommands[%q] is never shown", kind)
		}
	}
}

// A query komando suggests after an entry's show runs as it is: it reads, so it
// needs no --write.
func TestSuggestedQueriesRead(t *testing.T) {
	n := 0
	for kind, cmds := range itemCommands {
		for _, c := range cmds {
			w := formSplitWords(c)
			if len(w) != 5 || w[0] != "database" || w[2] != "query" {
				continue
			}
			n++
			if w[1] == "mongodb" {
				doc, _, err := dbx.ParseMongoCommand(w[4])
				if err != nil || dbx.ClassifyMongo(doc).Risk != driver.RiskRead {
					t.Errorf("show %s: %q is not a MongoDB read (%v)", kind, c, err)
				}
				continue
			}
			plan, err := driver.ClassifySQL(w[1], w[4])
			if err != nil || plan.NeedsWrite() {
				t.Errorf("show %s: %q needs --write or does not parse (%v)", kind, c, err)
			}
		}
	}
	if n < 9 {
		t.Errorf("%d suggested queries, want at least one per database kind", n)
	}
}

// An area's Next: lines join the questions given for the same command in
// another file, in either order; two next lists for one command are a
// mistake.
func TestFormHintsNextMerge(t *testing.T) {
	saved := formHints
	defer func() { formHints = saved }()
	formHints = map[string]formHint{}
	addFormHints(map[string]formHint{"a": {next: []string{"x"}}})
	addFormHints(map[string]formHint{"a": {hide: []string{"f"}}, "b": {hide: []string{"g"}}})
	addFormHints(map[string]formHint{"b": {next: []string{"y"}}})
	if a, b := formHints["a"], formHints["b"]; len(a.next) != 1 || len(a.hide) != 1 || len(b.next) != 1 || len(b.hide) != 1 {
		t.Fatalf("not merged: %+v %+v", a, b)
	}
	defer func() {
		if recover() == nil {
			t.Error("a second next list for one command was taken")
		}
	}()
	addFormHints(map[string]formHint{"a": {next: []string{"z"}}})
}

// komando alone, for a person: the groups, START first, and with nothing
// added yet the way to add something.
func TestPersonHelp(t *testing.T) {
	invHome(t)
	h := personHelp()
	if !strings.Contains(h, "Nothing added yet: komando host ssh add") || strings.Index(h, "START") > strings.Index(h, "SERVERS") {
		t.Errorf("%s", h)
	}
	mustRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
	if strings.Contains(personHelp(), "Nothing added yet") {
		t.Error("an inventory with a server is called empty")
	}
}

// After a run that ended well, a person sees the line to type next time
// and what usually comes next; nobody else sees anything.
func TestPromptNext(t *testing.T) {
	invHome(t)
	tcl.nextNow = nil
	mustRun(t, "database", "postgres", "add", "app-db", "postgres://app@10.0.0.9/app")
	drawn := promptFake(t)
	tcl.fillSeen = fillInfo{person: true, key: "database postgres add", first: "app-db", prompted: true, line: []string{"database", "postgres", "add", "app-db", "postgres://app@10.0.0.9/app"}}
	defer func() { tcl.fillSeen = fillInfo{} }()
	promptNext(tcl)
	for _, want := range []string{"Next time: komando database postgres add app-db postgres://app@10.0.0.9/app", "Next: komando test app-db · komando database postgres show app-db"} {
		if !strings.Contains(drawn.String(), want) {
			t.Errorf("%q not in:\n%s", want, drawn)
		}
	}
	drawn.Reset()
	tcl.fillSeen = fillInfo{person: true, key: "database postgres show", first: "app-db"}
	promptNext(tcl)
	if !strings.Contains(drawn.String(), "COMMANDS\n  komando database postgres query app-db \"select 1\"") {
		t.Errorf("show: %s", drawn)
	}
	// a sqlite conn gets its own list, a key its own, and both end there
	mustRun(t, "database", "sqlite", "add", "notes", "sqlite:///tmp/notes.db")
	for _, c := range []struct{ key, first, want, not string }{
		{"database sqlite show", "notes", "komando database sqlite backup notes --to backup.db", "pg_stat_activity"},
		{"database sqlite show", "notes", `komando database sqlite query notes "select name from sqlite_master where type = 'table'"`, "pg_roles"},
		{"database postgres show", "app-db", `komando database postgres query app-db "select pid, usename, state, query from pg_stat_activity"`, "sqlite_master"},
		{"database sqlite show", "notes", "komando database sqlite remove notes", "db activity"},
		{"database sqlite show", "notes", "komando database sqlite rename notes NEW", "komando " + "conn"},
		{"database sqlite show", "notes", "komando test notes", "komando " + "conn"},
		{"credential key show", "deploy", "komando credential key install deploy TARGET", "db "},
		{"group remove", "old", "Next: komando group create old TARGET...", "group remove"},
		{"snippet show", "health", "komando snippet exec health TARGET", "conn "},
	} {
		drawn.Reset()
		tcl.fillSeen = fillInfo{person: true, key: c.key, first: c.first}
		promptNext(tcl)
		if !strings.Contains(drawn.String(), c.want) || strings.Contains(drawn.String(), c.not) {
			t.Errorf("%s %s: %s", c.key, c.first, drawn)
		}
	}
	// a Next: line that needs the first argument is left out without one
	drawn.Reset()
	tcl.fillSeen = fillInfo{person: true, key: "vpn wireguard stop"}
	promptNext(tcl)
	if got := drawn.String(); !strings.Contains(got, "Next: komando vpn wireguard status\n") {
		t.Errorf("vpn stop alone: %q", got)
	}
	drawn.Reset()
	tcl.fillSeen = fillInfo{key: "database postgres add", first: "app-db", prompted: true}
	promptNext(tcl)
	if drawn.Len() > 0 {
		t.Errorf("printed for someone who is not a person at a terminal: %s", drawn)
	}
}

// A person told there is nothing yet is given the add command to type,
// never a menu that is gone.
func TestAddHintForAPerson(t *testing.T) {
	noAgent(t)
	setCallerEnv(t, "CI", "") // in CI a terminal is no person: the hint would come from the other branch
	saved := tcl.terminal
	tcl.terminal = true
	defer func() { tcl.terminal = saved }()
	for family, want := range map[string]string{"db": "komando database postgres add", "host": "komando host ssh add", "vpn": "komando vpn KIND add"} {
		if h := addHint(tcl, family, ""); !strings.Contains(h, want) || strings.Contains(h, "pick Add") {
			t.Errorf("%s: %q", family, h)
		}
	}
}

// `komando` alone, `komando --help` and the first screen of the interactive
// mode read one list of groups (menuGroups): `komando` alone has a line for
// every group, in that order, with exactly its commands, each a real
// command under the same heading of --help, and no other name.
func TestHelpGroupsMatchPersonHelp(t *testing.T) {
	root := newRoot(tcl)
	title := map[string]string{}
	for _, g := range root.Groups() {
		title[g.ID] = strings.ToUpper(strings.TrimSuffix(g.Title, ":"))
	}
	lines := map[string][]string{}
	var order []string
	for _, l := range strings.Split(personHelp(), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || strings.ToUpper(f[0]) != f[0] || f[0] == "$" || f[0] == "START" || f[0] == "EXAMPLES" || f[0] == "LEARN" {
			continue
		}
		lines[f[0]] = f[1:]
		order = append(order, f[0])
	}
	var want []string
	for _, g := range menuGroups {
		head := strings.ToUpper(g.title)
		want = append(want, head)
		if !slices.Equal(lines[head], g.words) {
			t.Errorf("%s says %q in komando alone, the group list has %q", head, lines[head], g.words)
		}
		for _, name := range lines[head] {
			c, _, err := root.Find([]string{name})
			if err != nil || c == root {
				t.Errorf("%s: %q is not a command", head, name)
				continue
			}
			if got := title[c.GroupID]; got != head {
				t.Errorf("%s is under %q in --help, %q in komando alone", name, got, head)
			}
		}
	}
	if !slices.Equal(order, want) {
		t.Errorf("komando alone lists the groups as %q, the group list has %q", order, want)
	}
}

// The examples of `komando` alone name commands that exist and stay: none
// of the four that leave in v0.19.0.
func TestPersonHelpExamplesNameNoRemovedCommand(t *testing.T) {
	root := newRoot(tcl)
	n := 0
	for _, l := range strings.Split(personHelp(), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(l), "$ komando ")
		if !ok {
			continue
		}
		n++
		word := strings.Fields(rest)[0]
		if slices.Contains(leavingSoon, word) {
			t.Errorf("an example runs %q, which leaves in v0.19.0: %s", word, l)
		}
		if c, _, err := root.Find(strings.Fields(rest)); err != nil || c == root {
			t.Errorf("an example is no command: %s", l)
		}
	}
	if n < 3 {
		t.Errorf("%d examples found, want at least 3", n)
	}
}

// Nothing next goes to stdout (S-9.3): the commands to run next are
// data.next for agents and one Next: line on stderr for a person, which
// only promptNext prints.
func TestNextOnlyOnStderr(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	more, _ := filepath.Glob("../out/*.go")
	stdoutNext := regexp.MustCompile(`"(\\n)?([Nn]ext|follow it with|try it|undo it|wait for them all): `)
	for _, f := range append(files, more...) {
		if strings.HasSuffix(f, "_test.go") || f == "prompter_next.go" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			if stdoutNext.MatchString(l) {
				t.Errorf("%s:%d: a next line outside promptNext: %s", f, i+1, strings.TrimSpace(l))
			}
		}
	}
}

// S-9.4: every add, edit, rename and rm has a Next: list, from its formHint
// or its verb: add -> test, show; edit -> show, test; rename -> show NEW;
// rm -> list. Each line is a command that parses.
func TestStandardNextPerVerb(t *testing.T) {
	for _, c := range allCommands(newRoot(tcl)) {
		if !c.Runnable() || c.Hidden {
			continue
		}
		key := commandKey(c)
		w := strings.Fields(key)
		entryRemove := w[len(w)-1] == "remove" && slices.Contains(connTypes, w[0])
		if !slices.Contains([]string{"add", "edit", "rename", "rm"}, w[len(w)-1]) && !entryRemove {
			continue
		}
		lines := nextLines(key, "web1", []string{"web1", "web2"})
		if len(lines) == 0 {
			t.Errorf("%s: no Next: line (S-9.4); give it a formHint next or a show/list command", key)
			continue
		}
		for _, l := range lines {
			formParse(t, key+" next", formSplitWords(strings.TrimPrefix(l, "komando ")))
		}
	}
	for key, want := range map[string]string{
		"host ssh add":           "komando test web1",
		"database postgres add":  "komando test web1",
		"database postgres edit": "komando database postgres show web1",
		"cache redis rename":     "komando cache redis show web2",
		"queue kafka remove":     "komando queue kafka list",
		"host ssh rename":        "komando host ssh show web2",
		"credential key rename":  "komando credential key show web2",
		"host ssh remove":        "komando host ssh list",
		"vpn wireguard edit":     "komando vpn wireguard show web1",
	} {
		if got := nextLines(key, "web1", []string{"web1", "web2"}); len(got) == 0 || got[0] != want {
			t.Errorf("%s: Next: %q, want %q first", key, got, want)
		}
	}
}

// Every example line of the cache and cluster commands (the `--help` text,
// the guide's table) parses as written: words for the other program come
// after --, and a group does not swallow the name of a command that is gone.
func TestCacheClusterExamplesParse(t *testing.T) {
	var walk func(c *cobra.Command)
	checked := 0
	walk = func(c *cobra.Command) {
		if path := c.CommandPath(); c.Example != "" && (strings.HasPrefix(path, "komando cache") || strings.HasPrefix(path, "komando cluster")) {
			for _, m := range exampleLine.FindAllStringSubmatch(c.Example, -1) {
				if strings.ContainsAny(m[1], "<>") {
					continue
				}
				formParse(t, "`"+path+"` Example", formSplitWords(strings.TrimSpace(m[1])))
				checked++
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(newRoot(tcl))
	if checked < 10 {
		t.Errorf("checked only %d example lines", checked)
	}
}

// An edit of an entry ends with its show and a test, as a server's does.
func TestEntryEditNextLines(t *testing.T) {
	got := nextLines("database postgres edit", "app-db", []string{"app-db"})
	want := []string{"komando database postgres show app-db", "komando test app-db"}
	if !slices.Equal(got, want) {
		t.Errorf("Next: %q, want %q", got, want)
	}
}

// Every per-type show lists the commands for the entry afterwards, and
// they are the entry's own path, never the conn group.
func TestPerTypeShowListsItsCommands(t *testing.T) {
	root := newRoot(tcl)
	for _, l := range capability.All() {
		if l.State != capability.Built || l.Key.Verb != "show" || l.Key.Area != "" || !slices.Contains(connTypes, l.Key.Type) {
			continue
		}
		key := l.Key.String()
		if cmdByKey(root, key) == nil {
			continue
		}
		if kind, ok := showKinds[key]; !ok || kind != "" {
			t.Errorf("%s: no entry in showKinds", key)
		}
	}
}
