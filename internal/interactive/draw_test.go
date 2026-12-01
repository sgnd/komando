package interactive

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/out"
)

var update = flag.Bool("update", false, "rewrite testdata/draw/*.golden from the code as it is now")

// drawStates are the list states the golden screens show.
func drawStates() map[string]*List {
	start := NewList("Which host?", "", hosts(12), false)

	search := NewList("Which host?", "", hosts(12), false)
	typed(search, "web-1")

	nomatch := NewList("Which host?", "", hosts(12), false)
	typed(nomatch, "zz")

	free := NewList("Which hosts?", "", hosts(12), true)
	typed(free, "@web")

	empty := NewList("Which host?", "", nil, false)

	help := NewList("Which host?", "The host the command runs on. Type part of its name or address to narrow the list; Enter takes the highlighted row.", hosts(3), false)
	typed(help, "?")

	scrolled := NewList("Which host?", "", hosts(50), false)
	scrolled.Fit(14)
	key(scrolled, term.KeyEnd)

	long := NewList("Which database?", "", []Row{
		{Value: "a", Label: "orders-primary-eu-west-1-a-very-long-name", Detail: "postgres 16 on db-01.internal.example.com, the main store"},
		{Value: "b", Label: "x\x1b]0;owned\x07y", Detail: "a name with a control sequence"},
		{Value: "c", Label: "数据库", Detail: "wide characters"},
	}, false)
	key(long, term.KeyDown)

	return map[string]*List{"start": start, "search": search, "nomatch": nomatch, "free": free, "empty": empty, "help": help, "scrolled": scrolled, "long": long}
}

// drawStyles are the windows the golden screens are drawn in: 80 and 120
// columns, with colour and without, and a narrow 60 without.
var drawStyles = map[string]Style{
	"w120-color": {Width: 120, Color: true},
	"w120-plain": {Width: 120},
	"w80-color":  {Width: 80, Color: true},
	"w80-plain":  {Width: 80},
	"w60-plain":  {Width: 60},
}

func golden(t *testing.T, name string, lines []string) {
	t.Helper()
	got := strings.ReplaceAll(strings.Join(lines, "\n"), "\x1b", "^[") + "\n"
	p := filepath.Join("testdata", "draw", name+".golden")
	if *update {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/interactive -update to write it)", err)
	}
	if got != string(want) {
		t.Errorf("%s:\n--- want\n%s--- got\n%s", p, want, got)
	}
}

func unicodeMarks(t *testing.T, ok bool) {
	t.Helper()
	was := out.UnicodeOK
	out.UnicodeOK = func() bool { return ok }
	t.Cleanup(func() { out.UnicodeOK = was })
}

// testGroups are the first screen's groups, as the real menu has them
// (internal/cli menuGroups).
var testGroups = []Group{
	{Name: "Servers", Text: "Servers and clusters: add them, run commands, copy files", Words: []string{"host", "cluster", "registry", "copy", "snippet"}},
	{Name: "Data", Text: "Databases, caches, queues and buckets", Words: []string{"database", "cache", "queue", "storage"}},
	{Name: "Access", Text: "Passwords, keys, tokens, VPNs and cloud logins", Words: []string{"credential", "vpn", "login", "logout"}},
	{Name: "Check", Text: "Test connections, see what is running, read the audit log", Words: []string{"test", "status", "doctor", "audit"}},
	{Name: "Inventory", Text: "List, group, import and export what komando knows", Words: []string{"list", "group", "import", "export"}},
	{Name: "Setup", Text: "Settings, safety rules, AI agents and updates", Words: []string{"config", "policy", "agent", "update"}},
}

// testOutside are the commands in no group, found by search.
var testOutside = []string{"completion", "guide", "schema", "ssh-gate", "version"}

// groupMenu is a menu of the real shape: every command of testGroups, four
// that are in no group, a window of the given size.
func groupMenu(width, height int) *Menu {
	var leaves []capability.Leaf
	for _, g := range testGroups {
		for _, w := range g.Words {
			leaves = append(leaves, leaf(capability.Built, "", w, "list"))
		}
	}
	for _, w := range []string{"docker", "fs", "logs", "pkg"} {
		leaves = append(leaves, leaf(capability.Built, "", w, "list"))
	}
	leaves = append(leaves, leaf(capability.Built, "", "cache", "redis", "add"), leaf(capability.Built, "", "cache", "redis", "raw"), leaf(capability.Built, "", "cache", "memcached", "list"))
	m := NewMenu(leaves)
	m.SetText(menuText)
	m.SetBanner("komando")
	m.SetGroups(testGroups, testOutside)
	m.Resize(width, height)
	return m
}

func runeKeys(s string) []term.Key {
	var ks []term.Key
	for _, r := range s {
		ks = append(ks, term.Key{Kind: term.KeyRune, Rune: r})
	}
	return ks
}

// menuStates are the screens of the real menu shape the golden screens
// show: the first screen with its mark and name, a search, no match, help, the
// levels below it with their heading, a short window, and
// a list that scrolls.
func menuStates() map[string]*List {
	enter, down := term.Key{Kind: term.KeyEnter}, term.Key{Kind: term.KeyDown}
	build := func(height int, keys ...term.Key) *List {
		m := groupMenu(0, height)
		for _, k := range keys {
			m.Key(k)
		}
		return m.List()
	}
	firstRun := func(height int) *List { return noteMenu(0, height).List() }
	return map[string]*List{
		"menu-first-run":       firstRun(24),
		"menu-first-run-short": firstRun(16),
		"menu-top":             build(24),
		"menu-short":           build(16),
		"menu-digit":           build(24, runeKeys("5")...),
		"menu-slash":           build(24, runeKeys("/")...),
		"menu-search":          build(24, runeKeys("/dat")...),
		"menu-type":            build(24, runeKeys("ca")...),
		"menu-nomatch":         build(24, runeKeys("zzz")...),
		"menu-help":            build(24, runeKeys("?")...),
		"menu-outside":         build(24, runeKeys("/sch")...),
		"menu-group":           build(24, append(runeKeys("1"), enter)...),
		"menu-sub":             build(24, append(runeKeys("2"), enter, down, enter)...),
		"menu-sub-redis":       build(24, append(runeKeys("2"), enter, down, enter, down, enter)...),
		"menu-scrolled":        build(14, term.Key{Kind: term.KeyEnd}),
	}
}

// menuText is the text the golden menus show beside a word: a short
// sentence of what it does, as the commands' own short help reads.
func menuText(path []string) string {
	return map[string]string{
		"host": "Servers in komando's list: SSH and Windows over WinRM", "copy": "Copy files between this computer, servers and file storage",
		"snippet": "Ready-made and saved commands: run them, save your own", "database": "Databases: save them, query them, back them up and restore them",
		"cache": "Caches (Redis, Valkey, memcached): save them, run commands", "queue": "Queues (Kafka, RabbitMQ, NATS, SQS, Pub/Sub): read, send, manage",
		"storage": "Buckets (S3, GCS, Azure) and file servers: browse, copy, remove", "cluster": "Kubernetes and Docker Swarm: save clusters, run commands",
		"registry": "Container registries: see images, copy them, clean up", "credential": "Saved passwords, tokens, SSH keys and server CAs",
		"vpn": "VPNs for paths that need one: add, connect, check", "login": "Log in to a cloud account (person only)", "logout": "End a cloud login",
		"list": "List servers, conns and VPNs", "group": "Groups of servers, conns and VPNs: see and change who is in them",
		"import": "Bring in what you have: ssh config, .pgpass, my.cnf, .env", "export": "Save servers, conns, VPNs, recipes and settings to a file",
		"test": "Check that servers, conns and VPNs answer and let you in", "status": "What komando left running: VPNs, logins, tunnels, exec sessions",
		"doctor": "Check komando's setup, your list and its security", "audit": "The audit log: see what was done, check it was not changed",
		"config": "Settings: read and change timeouts, host keys, the audit", "policy": "Rules that block destructive commands: see, test, add, remove",
		"agent": "AI agents: the komando skill and the guard that protects secrets", "update": "Update komando to the newest release",
		"docker": "Docker on servers: check, read logs, run compose, clean up", "fs": "Files on servers: read, edit, undo an edit, move, remove",
		"logs": "Read logs from journald, a file or a container", "pkg": "Packages on servers: install, update, remove, check for updates",
		"completion": "Print a tab-completion script for your shell", "guide": "The rules for AI agents, and how komando works (read first)",
		"schema": "Every command, flag and exit code, machine-readable", "ssh-gate": "Let an SSH key run komando here and nothing else (person only)",
		"version":     "Print the komando version and its home folder",
		"cache redis": "Redis caches: save them, and send them a command", "cache memcached": "Memcached caches: save them, and send them a command",
		"cache redis add": "Save a Redis cache", "cache redis raw": "Send one Redis command and show the reply", "cache memcached list": "List the saved memcached caches",
	}[strings.Join(path, " ")]
}

// Each state at 80 and 120 columns with and without colour, and at 60
// without.
func TestDrawGolden(t *testing.T) {
	unicodeMarks(t, true)
	for sn, l := range drawStates() {
		for yn, s := range drawStyles {
			golden(t, sn+"-"+yn, Draw(l, s))
		}
	}
	for sn, l := range menuStates() {
		for yn, s := range drawStyles {
			golden(t, sn+"-"+yn, Draw(l, s))
		}
	}
}

// A terminal that cannot show the marks gets them in ASCII: the pointer,
// the arrows of the key line.
func TestDrawGoldenASCII(t *testing.T) {
	unicodeMarks(t, false)
	golden(t, "start-ascii", Draw(drawStates()["start"], Style{Width: 80}))
	golden(t, "menu-top-ascii", Draw(menuStates()["menu-top"], Style{Width: 80}))
}

var escapes = regexp.MustCompile("\x1b\\[[0-9;]*m")

// No line is wider than the window or 80 columns, whichever is less, and
// without colour no line holds an escape sequence.
func TestDrawFitsWidth(t *testing.T) {
	unicodeMarks(t, true)
	for sn, l := range drawStates() {
		for w := 10; w <= 120; w++ {
			for _, color := range []bool{true, false} {
				for i, line := range Draw(l, Style{Width: w, Color: color}) {
					if !color && strings.Contains(line, "\x1b") {
						t.Fatalf("%s width %d line %d has an escape without colour: %q", sn, w, i, line)
					}
					if got := term.DisplayWidth(escapes.ReplaceAllString(line, "")); got > min(w, maxWidth) {
						t.Fatalf("%s width %d line %d is %d wide: %q", sn, w, i, got, line)
					}
				}
			}
		}
	}
}

// The menu fits every window too, with colour and without, and no menu
// line is wider than the limit however wide the window is.
func TestDrawMenuFitsWidth(t *testing.T) {
	unicodeMarks(t, true)
	for sn, l := range menuStates() {
		for w := 10; w <= 200; w++ {
			for _, color := range []bool{true, false} {
				for i, line := range Draw(l, Style{Width: w, Color: color}) {
					if got := term.DisplayWidth(escapes.ReplaceAllString(line, "")); got > min(w, maxWidth) {
						t.Fatalf("%s width %d line %d is %d wide: %q", sn, w, i, got, line)
					}
				}
			}
		}
	}
}

// The screen is drawn up to 100 columns and no further, whatever the
// window: at 120 it is the same as at 100.
func TestDrawWidthLimit(t *testing.T) {
	unicodeMarks(t, true)
	if maxWidth != 100 {
		t.Fatalf("maxWidth is %d, want 100", maxWidth)
	}
	l := NewList("", "", []Row{{Value: "a", Label: "database", Detail: strings.Repeat("a long sentence that goes on ", 5)}}, false)
	l.Numbered = true
	if a, b := strings.Join(Draw(l, Style{Width: 100}), "\n"), strings.Join(Draw(l, Style{Width: 120}), "\n"); a != b {
		t.Errorf("120 columns draws differently from 100:\n%s\n---\n%s", a, b)
	}
	if a, b := strings.Join(Draw(l, Style{Width: 80}), "\n"), strings.Join(Draw(l, Style{Width: 100}), "\n"); a == b {
		t.Error("100 columns draws the same as 80: the width does not follow the window")
	}
}

// formStates are the form states the golden screens show.
func formStates() map[string]*Form {
	title := "komando database postgres query"
	start := NewForm(title, testFields())

	typedSQL := NewForm(title, testFields())
	fkey(typedSQL, term.KeyEnter)
	ftyped(typedSQL, "select * from orders")

	needed := NewForm(title, testFields())
	fkey(needed, term.KeyEnter)
	fkey(needed, term.KeyEnter)

	help := NewForm(title, testFields())
	fkey(help, term.KeyEnter)
	ftyped(help, "?")

	more := NewForm(title, testFields())
	fkey(more, term.KeyEnter)
	ftyped(more, "select 1")
	fkey(more, term.KeyEnter)

	def := NewForm(title, testFields())
	fkey(def, term.KeyEnter)
	ftyped(def, "select 1")
	fkey(def, term.KeyEnter)
	fkey(def, term.KeyDown)
	fkey(def, term.KeyEnter)

	// host ssh add after Name, Address and User: the answers stay above
	answered := NewForm("komando host ssh add", hostAddFields())
	for _, a := range []string{"abc", "203.0.113.20", "root"} {
		ftyped(answered, a)
		fkey(answered, term.KeyEnter)
	}

	// a long form in a window of 80x12: the oldest answers scroll off the top
	var long []Field
	for i := range 8 {
		long = append(long, Field{Key: fmt.Sprint("f", i), Ask: fmt.Sprint("Field ", i+1), Example: "x"})
	}
	scrolled := NewForm("komando host ssh add", append(long, hostAddFields()[3]))
	scrolled.Resize(80, 12)
	for i := range 8 {
		ftyped(scrolled, fmt.Sprint("answer ", i+1))
		fkey(scrolled, term.KeyEnter)
	}

	return map[string]*Form{"form-start": start, "form-typed": typedSQL, "form-needed": needed, "form-help": help, "form-more": more, "form-default": def,
		"form-answered": answered, "form-scrolled-80x12": scrolled}
}

// Each form state at width 80 with colour and at width 60 without.
func TestDrawFormGolden(t *testing.T) {
	unicodeMarks(t, true)
	for sn, f := range formStates() {
		for yn, s := range drawStyles {
			golden(t, sn+"-"+yn, DrawForm(f, s))
		}
	}
}

// A form's lines fit the window too, and start with the command's words.
func TestDrawFormFitsWidth(t *testing.T) {
	unicodeMarks(t, true)
	for sn, f := range formStates() {
		for w := 10; w <= 120; w++ {
			lines := DrawForm(f, Style{Width: w, Color: true})
			if !strings.HasPrefix(lines[0], "komando ") && w >= 20 {
				t.Fatalf("%s width %d: line 1 is %q, want the command's words", sn, w, lines[0])
			}
			for i, line := range lines {
				if got := term.DisplayWidth(escapes.ReplaceAllString(line, "")); got > min(w, maxWidth) {
					t.Fatalf("%s width %d line %d is %d wide: %q", sn, w, i, got, line)
				}
			}
		}
	}
}

// A narrow window drops whole key hints, the least needed first; the key
// that stops is always there and no hint is cut in half.
func TestDrawKeyLineNarrow(t *testing.T) {
	unicodeMarks(t, true)
	l := drawStates()["start"]
	want := map[int]string{
		80: "Enter take | Esc back | type to search | ? help | Ctrl-C quit",
		60: "Enter take | Esc back | ? help | Ctrl-C quit",
		40: "Enter take | Esc back | Ctrl-C quit",
		30: "Enter take | Ctrl-C quit",
	}
	for w, k := range want {
		lines := Draw(l, Style{Width: w})
		if got := lines[len(lines)-1]; got != k {
			t.Errorf("width %d: key line %q, want %q", w, got, k)
		}
	}
}

// The order of a screen never changes, for a screen reader: the question
// first, then the help, then the rows, the key line last; the highlighted
// row is marked with > and not by colour alone.
func TestDrawOrder(t *testing.T) {
	unicodeMarks(t, true)
	l := drawStates()["help"]
	lines := Draw(l, Style{Width: 80})
	if !strings.HasPrefix(lines[0], "Which host?") {
		t.Errorf("line 1 is %q, want the question", lines[0])
	}
	if !strings.HasPrefix(lines[1], "  The host") {
		t.Errorf("line 2 is %q, want the help", lines[1])
	}
	if !strings.HasPrefix(lines[len(lines)-1], "Enter take") {
		t.Errorf("the last line is %q, want the key line", lines[len(lines)-1])
	}
	marked := 0
	for _, line := range lines {
		if strings.HasPrefix(line, "\u27a4 ") {
			marked++
		}
	}
	if marked != 1 {
		t.Errorf("%d rows start with the arrow, want 1: %q", marked, lines)
	}
}
