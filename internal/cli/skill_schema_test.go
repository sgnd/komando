package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Contract test, kind 4 (row C698): every command and flag the skill, the
// guide and the docs name is in the command tree that `komando schema` prints.
// The tree it reads is testdata/schema_golden.json, so it checks the text
// against what the pinned schema says and does not need the binary built.
//
// TestDocExamplesExist looks at `komando ...` lines through cobra. This one
// also reads names it skips: a top-level command the tree lacks (`komando frobnicate`),
// a command written without `komando` in front (`svc status`, `db user`) and
// a flag in a code span of its own (`--attach ID --stop`).
//
// Reuse (the apps repo, a release candidate): run it from a checkout of the
// CLI at the candidate tag.
//
//	komando -o json schema > /tmp/rc-schema.json
//	KOMANDO_SCHEMA_FILE=/tmp/rc-schema.json KOMANDO_CHECK_FILES=/tmp/apps-calls.md \
//	  KOMANDO_SKILL_SCHEMA_STRICT=1 go test ./internal/cli -run TestTextNamesAreInSchema
//
// KOMANDO_SCHEMA_FILE is the schema to read instead of the golden (the
// output of the candidate's `komando -o json schema`). KOMANDO_CHECK_FILES is
// a list of more files to read, separated by commas: the text of the apps'
// calls, one `komando ...` line in backticks or a fenced block each.
// KOMANDO_SKILL_SCHEMA_STRICT=1 ignores testdata/skill_schema_open.txt, so
// every name not in the schema fails and is listed.
//
// The open list works per file and name, not per occurrence: a finding is one
// line `file TAB kind TAB name` however often the file names it (checkText
// keeps the first line). So a stale name added again to a file that already
// lists it stays green; the guard is that the list only shrinks, and a review
// of its diff allows deletions only.

// textFinding is a name a text uses that the schema does not have.
type textFinding struct {
	File string
	Line int
	Kind string // "command" or "flag"
	Name string
}

func (f textFinding) key() string { return fmt.Sprintf("%s\t%s\t%s", f.File, f.Kind, f.Name) }

// schemaNode is one command of the tree read from the schema JSON.
type schemaNode struct {
	name     string
	aliases  []string
	usage    string
	parent   *schemaNode
	children []*schemaNode
	flags    map[string]string // name -> type
	shorts   map[string]string // shorthand -> type
}

func (n *schemaNode) child(word string) *schemaNode {
	for _, c := range n.children {
		if c.name == word || slices.Contains(c.aliases, word) {
			return c
		}
	}
	return nil
}

// takesWords: a command with subcommands that also takes words of its own
// (komando login HOST): its usage line has a placeholder after the path.
func (n *schemaNode) takesWords() bool {
	_, after, ok := strings.Cut(n.usage, " ")
	if !ok {
		return false
	}
	for _, w := range strings.Fields(after) {
		if w != "[flags]" && w != "[command]" && (isPlaceholder(w) || strings.HasPrefix(w, "[")) {
			return true
		}
	}
	return false
}

// flag finds a flag on the node or any parent (a persistent flag).
func (n *schemaNode) flag(name string, short bool) (typ string, ok bool) {
	for p := n; p != nil; p = p.parent {
		m := p.flags
		if short {
			m = p.shorts
		}
		if t, ok := m[name]; ok {
			return t, true
		}
	}
	return "", false
}

type schemaTree struct {
	root *schemaNode
	all  map[string]bool // every flag name anywhere
}

type schemaFlag struct {
	Name      string `json:"name"`
	Shorthand string `json:"shorthand"`
	Type      string `json:"type"`
}

// loadSchemaTree reads the output of `komando -o json schema` (the golden
// file has the same shape).
func loadSchemaTree(b []byte) (*schemaTree, error) {
	var env struct {
		Data struct {
			Commands []struct {
				Path    string       `json:"path"`
				Usage   string       `json:"usage"`
				Aliases []string     `json:"aliases"`
				Flags   []schemaFlag `json:"flags"`
			} `json:"commands"`
			GlobalFlags []schemaFlag `json:"global_flags"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, err
	}
	t := &schemaTree{root: &schemaNode{name: "komando", flags: map[string]string{}, shorts: map[string]string{}}, all: map[string]bool{}}
	add := func(n *schemaNode, fl []schemaFlag) {
		for _, f := range fl {
			n.flags[f.Name] = f.Type
			t.all[f.Name] = true
			if f.Shorthand != "" {
				n.shorts[f.Shorthand] = f.Type
			}
		}
	}
	add(t.root, env.Data.GlobalFlags)
	for _, c := range env.Data.Commands {
		words := strings.Fields(c.Path)
		if len(words) < 2 || words[0] != "komando" {
			continue
		}
		n := t.root
		for _, w := range words[1:] {
			next := n.child(w)
			if next == nil {
				next = &schemaNode{name: w, parent: n, flags: map[string]string{}, shorts: map[string]string{}}
				n.children = append(n.children, next)
			}
			n = next
		}
		n.usage, n.aliases = c.Usage, c.Aliases
		add(n, c.Flags)
	}
	if len(t.root.children) == 0 {
		return nil, fmt.Errorf("no commands in the schema")
	}
	return t, nil
}

var (
	placeholderWord = regexp.MustCompile(`^[A-Z][A-Z0-9_.…-]*$`)
	quotedText      = regexp.MustCompile(`'[^']*'|"[^"]*"`)
	flagWord        = regexp.MustCompile(`^--([a-z][a-z0-9-]*)(=.*)?$`)
	shortWord       = regexp.MustCompile(`^-([A-Za-z])$`)
	lowerWord       = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

func isPlaceholder(w string) bool {
	return placeholderWord.MatchString(w) || strings.ContainsAny(w, "<[{$/.:=@…'\"0123456789")
}

// removedFirst are the first words of commands the cut took out and an older
// text may still name. They are not in the schema, so only this list tells
// `svc status` in a code span from an ordinary word. oneWordRemoved are the
// ones a span of that one word names (`facts`); the others (user, job,
// recipe) are plain English alone and count only with a word after them.
var removedFirst = map[string]bool{"cert": true, "cron": true, "facts": true, "net": true, "reboot": true, "svc": true, "user": true, "job": true, "recipe": true}

var oneWordRemoved = map[string]bool{"cert": true, "cron": true, "facts": true, "net": true, "reboot": true, "svc": true}

// startsCommand: an inline code span without `komando` in front names a
// command when its first word is a command of the tree or a removed one.
func (t *schemaTree) startsCommand(w string) bool {
	return t.root.child(w) != nil || removedFirst[w]
}

// codeSpan is one piece of code in a text: an inline span or a line of a
// fenced block.
type codeSpan struct {
	Line   int
	Text   string
	Fenced bool
}

// codeSpans finds the inline `code` spans and the lines of the fenced blocks.
func codeSpans(text string) []codeSpan {
	var spans []codeSpan
	var prose strings.Builder
	proseLine := map[int]int{} // offset in prose -> line
	fenced := false
	for i, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		if fenced {
			spans = append(spans, codeSpan{Line: i + 1, Text: strings.TrimPrefix(strings.TrimSpace(line), "$ "), Fenced: true})
			continue
		}
		proseLine[prose.Len()] = i + 1
		prose.WriteString(line)
		prose.WriteByte('\n')
	}
	p := prose.String()
	lineAt := func(off int) int {
		best, bestOff := 1, -1
		for o, l := range proseLine {
			if o <= off && o > bestOff {
				best, bestOff = l, o
			}
		}
		return best
	}
	for off := 0; ; {
		open := strings.IndexByte(p[off:], '`')
		if open < 0 {
			break
		}
		open += off
		end := strings.IndexByte(p[open+1:], '`')
		if end < 0 {
			break
		}
		end += open + 1
		if s := p[open+1 : end]; len(s) <= 400 {
			spans = append(spans, codeSpan{Line: lineAt(open), Text: strings.Join(strings.Fields(s), " ")})
		}
		off = end + 1
	}
	return spans
}

// spanTokens cuts a span at what is not komando's: a comment, a pipe, what
// follows -- (the remote command), a quoted text (turned into ”).
func spanTokens(s string) []string {
	s = quotedText.ReplaceAllString(s, "''")
	var out []string
	for _, w := range strings.Fields(s) {
		if w == "--" || w == "#" || w == "|" || w == "&&" || w == ";" || w == "·" || w == "→" || w == "=" {
			break
		}
		if strings.HasPrefix(w, "#") {
			break
		}
		if i := strings.IndexAny(w, "|;"); i >= 0 {
			if i > 0 {
				out = append(out, w[:i])
			}
			break
		}
		out = append(out, strings.TrimRight(w, ",.)"))
	}
	return out
}

// checkSpan returns the names a span uses that the tree does not have.
func (t *schemaTree) checkSpan(file string, sp codeSpan) []textFinding {
	toks := spanTokens(sp.Text)
	if len(toks) == 0 {
		return nil
	}
	start := -1
	if i := slices.Index(toks, "komando"); i >= 0 {
		start = i + 1
	} else if !sp.Fenced && (t.startsCommand(toks[0]) && (len(toks) > 1 || oneWordRemoved[toks[0]])) {
		start = 0
	}
	if start < 0 {
		if strings.HasPrefix(toks[0], "-") && !sp.Fenced {
			return t.checkLooseFlags(file, sp, toks)
		}
		return nil
	}
	return t.walk(file, sp, toks[start:])
}

// checkLooseFlags: a span of flags alone (`--attach ID --stop`): each is a
// flag of some command or a global flag.
func (t *schemaTree) checkLooseFlags(file string, sp codeSpan, toks []string) []textFinding {
	var out []textFinding
	for _, w := range toks {
		if m := flagWord.FindStringSubmatch(w); m != nil && m[1] != "help" && !t.all[m[1]] {
			out = append(out, textFinding{file, sp.Line, "flag", "--" + m[1]})
		}
	}
	return out
}

// walk follows the words of a komando command through the tree. A word that
// is a placeholder, a value or an argument ends the command words; the flags
// after it still have to be the command's.
func (t *schemaTree) walk(file string, sp codeSpan, toks []string) []textFinding {
	cur := []*schemaNode{t.root}
	var path []string
	words := true // still reading command words
	var flags []string
	for i := 0; i < len(toks); i++ {
		w := toks[i]
		switch {
		case flagWord.MatchString(w) || shortWord.MatchString(w):
			flags = append(flags, w)
			if m := flagWord.FindStringSubmatch(w); m != nil && m[2] == "" {
				if typ, ok := flagType(cur, m[1], false); ok && typ != "bool" && i+1 < len(toks) {
					i++
				}
			} else if m := shortWord.FindStringSubmatch(w); m != nil {
				if typ, ok := flagType(cur, m[1], true); ok && typ != "bool" && i+1 < len(toks) {
					i++
				}
			}
			words = false
		case !words || strings.HasPrefix(w, "-"):
		case w == "KIND" || w == "PROVIDER" || w == "…":
			var next []*schemaNode
			for _, n := range cur {
				next = append(next, n.children...)
			}
			if len(next) == 0 {
				words = false
				continue
			}
			cur = next
			path = append(path, w)
		case !lowerWord.MatchString(w):
			words = false
		default:
			var next []*schemaNode
			for _, n := range cur {
				if c := n.child(w); c != nil {
					next = append(next, c)
				}
			}
			if len(next) > 0 {
				cur = next
				path = append(path, w)
				continue
			}
			if cur[0] == t.root || (len(cur[0].children) > 0 && !anyTakesWords(cur)) {
				// the word is a command or subcommand the tree does not have
				return []textFinding{{file, sp.Line, "command", strings.Join(append(append([]string{"komando"}, path...), w), " ")}}
			}
			words = false // an argument of a command that takes words
		}
	}
	var out []textFinding
	where := strings.Join(append([]string{"komando"}, path...), " ")
	for _, w := range flags {
		if m := flagWord.FindStringSubmatch(w); m != nil {
			if m[1] != "help" && !anyHasFlag(cur, m[1], false) {
				out = append(out, textFinding{file, sp.Line, "flag", where + " --" + m[1]})
			}
		} else if m := shortWord.FindStringSubmatch(w); m != nil && m[1] != "h" && !anyHasFlag(cur, m[1], true) {
			out = append(out, textFinding{file, sp.Line, "flag", where + " -" + m[1]})
		}
	}
	return out
}

func anyTakesWords(nodes []*schemaNode) bool {
	return slices.ContainsFunc(nodes, (*schemaNode).takesWords)
}

func anyHasFlag(nodes []*schemaNode, name string, short bool) bool {
	return slices.ContainsFunc(nodes, func(n *schemaNode) bool { _, ok := n.flag(name, short); return ok })
}

func flagType(nodes []*schemaNode, name string, short bool) (string, bool) {
	for _, n := range nodes {
		if t, ok := n.flag(name, short); ok {
			return t, true
		}
	}
	return "", false
}

// checkText returns every name in text that the tree does not have, once per
// file, kind and name (the first line it was seen on).
func (t *schemaTree) checkText(file, text string) []textFinding {
	var out []textFinding
	seen := map[string]bool{}
	for _, sp := range codeSpans(text) {
		for _, f := range t.checkSpan(file, sp) {
			if !seen[f.key()] {
				seen[f.key()] = true
				out = append(out, f)
			}
		}
	}
	return out
}

// TestSchemaCheckFindsWrongNames is the check's own test: a name the tree
// does not have must be found, a name it has must not.
func TestSchemaCheckFindsWrongNames(t *testing.T) {
	// The fixtures below must not depend on the live golden: a rename in the
	// golden (the cut, row C629) would break the test of the test. Pointing
	// the golden at a missing file makes a switch back fail at once.
	t.Setenv("KOMANDO_SCHEMA_FILE", filepath.Join(t.TempDir(), "absent.json"))
	tree := embeddedSchemaTree(t)
	bad := []struct{ text, kind, name string }{
		{"Run `komando frobnicate TARGET` now.", "command", "komando frobnicate"},
		{"Run `komando host ssh exce web1`.", "command", "komando host ssh exce"},
		{"Use `komando host ssh exec web1 --frobnicate -- ls`.", "flag", "komando host ssh exec --frobnicate"},
		{"```\nkomando fs cat web1 /etc/hosts --nope\n```", "flag", "komando fs cat --nope"},
		{"Run `komando widget status web1 nginx`.", "command", "komando widget"},
		// the next two name a removed first word (removedFirst) without `komando`; the
		// name is joined here so the text scan for removed commands does not read it
		{"Then `svc daemon-reload`.", "command", "komando " + "svc"},
		{"Look at the `facts` warnings.", "command", "komando " + "facts"},
		{"With `--attach ID --frobnicate` read it.", "flag", "--frobnicate"},
		{"Run `komando database KIND frobnicate NAME`.", "command", "komando database KIND frobnicate"},
		{"Run `komando host ssh exec web1 -Z -- ls`.", "flag", "komando host ssh exec -Z"},
	}
	for _, b := range bad {
		got := tree.checkText("fake.md", b.text)
		if len(got) != 1 || got[0].Kind != b.kind || got[0].Name != b.name {
			t.Errorf("%q: found %v, want one %s %q", b.text, got, b.kind, b.name)
		}
	}
	good := []string{
		"Run `komando host ssh exec web1 --read-only -o text -- cat FILE`.",
		"`komando database KIND query NAME --write` and `komando database KIND backup NAME --to FILE`",
		"```\nkomando list kind:host   # a comment --nope\nkomando test web1 --wait 5m\n```",
		"`komando schema COMMAND` and `--dry-run`, `--attach ID --stop` and `curl --proto '=https' --nope`",
		"`komando update` then `sudo komando update` and the words komando frobnicate in prose",
		"`komando fs replace TARGET PATH --old '--nope' --new 'x' --backup`",
	}
	for _, g := range good {
		if got := tree.checkText("fine.md", g); len(got) > 0 {
			t.Errorf("%q: found %v, want none", g, got)
		}
	}
}

// embeddedSchema is the small tree the self-test reads: only the commands and
// flags its fixtures name, in the shape of `komando -o json schema`.
const embeddedSchema = `{"data":{
"global_flags":[{"name":"output","shorthand":"o","type":"string"},{"name":"dry-run","type":"bool"}],
"commands":[
{"path":"komando host ssh exec","usage":"komando host ssh exec TARGET [flags] -- COMMAND","flags":[{"name":"read-only","type":"bool"},{"name":"attach","type":"string"},{"name":"stop","type":"bool"}]},
{"path":"komando fs cat","usage":"komando fs cat TARGET PATH"},
{"path":"komando fs replace","usage":"komando fs replace TARGET PATH [flags]","flags":[{"name":"old","type":"string"},{"name":"new","type":"string"},{"name":"backup","type":"bool"}]},
{"path":"komando database postgres query","usage":"komando database postgres query NAME [flags]","flags":[{"name":"write","type":"bool"}]},
{"path":"komando database postgres backup","usage":"komando database postgres backup NAME [flags]","flags":[{"name":"to","type":"string"}]},
{"path":"komando list","usage":"komando list [FILTER]"},
{"path":"komando test","usage":"komando test TARGET [flags]","flags":[{"name":"wait","type":"string"}]},
{"path":"komando schema","usage":"komando schema [COMMAND]"},
{"path":"komando update","usage":"komando update"}
]}}`

func embeddedSchemaTree(t *testing.T) *schemaTree {
	t.Helper()
	tree, err := loadSchemaTree([]byte(embeddedSchema))
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func goldenSchemaTree(t *testing.T) *schemaTree {
	t.Helper()
	file := "testdata/schema_golden.json"
	if f := os.Getenv("KOMANDO_SCHEMA_FILE"); f != "" {
		file = f
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := loadSchemaTree(b)
	if err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	return tree
}

// skillSchemaOpenFile lists the names the skill, the guide and the docs
// still use that the tree does not have, one `file TAB kind TAB name` per
// line: the text of the v0.18.0 cut moves with its steps (rows C629, C639).
// An entry the text no longer has fails too, so the list only shrinks.
const skillSchemaOpenFile = "testdata/skill_schema_open.txt"

// skillSchemaFiles are the texts the contract covers: what an agent reads
// (the skill, the guide, AGENTS.md) and what a person reads (README, docs).
func skillSchemaFiles(t *testing.T) []string {
	t.Helper()
	files := []string{"skill.md", "guide.md", "../../AGENTS.md", "../../README.md"}
	docs, _ := filepath.Glob("../../docs/features/*.md")
	files = append(files, docs...)
	for _, f := range strings.Split(os.Getenv("KOMANDO_CHECK_FILES"), ",") {
		if f = strings.TrimSpace(f); f != "" {
			files = append(files, f)
		}
	}
	return files
}

// skillSchemaKey is the name of a text file in testdata/skill_schema_open.txt
// and in a failure message: a slash path from the repo root. It replaces the
// backslash itself (filepath.ToSlash does nothing off Windows), so a Windows
// path is read the same on every OS.
func skillSchemaKey(f string) string {
	return strings.TrimPrefix(strings.ReplaceAll(f, `\`, "/"), "../../")
}

// namedToSayItIsMissing are the names a file uses without meaning a command:
// commands it names to say they do not exist ("There is no `database oracle
// backup`") and a line komando prints ("komando: waiting for another komando
// process ..."). Keyed by the file (as skillSchemaKey spells it), so the same
// name in another file is still a finding.
var namedToSayItIsMissing = map[string][]string{
	"docs/features/settings.md":    {"komando process"},
	"docs/features/error-codes.md": {"komando process"},
	"docs/features/databases.md": {
		"komando database sqlserver", "komando database oracle", "komando database clickhouse",
		"komando database snowflake", "komando database bigquery", "komando database mongodb shell",
	},
	"guide.md": {
		"komando database sqlserver", "komando database oracle", "komando database clickhouse",
		"komando database snowflake", "komando database bigquery",
	},
}

// saysItIsMissing: the text names this command only to say it does not exist.
func saysItIsMissing(f textFinding) bool {
	return f.Kind == "command" && slices.Contains(namedToSayItIsMissing[f.File], f.Name)
}

// checkOpen compares what the texts name (found) with the open list (open,
// keyed by textFinding.key) and returns one failure message per problem.
func checkOpen(found []textFinding, open map[string]bool, strict bool) []string {
	var msgs []string
	if strict {
		for _, f := range found {
			msgs = append(msgs, fmt.Sprintf("%s:%d names the %s %q, which is not in the schema", f.File, f.Line, f.Kind, f.Name))
		}
		return msgs
	}
	hit := map[string]bool{}
	for _, f := range found {
		if open[f.key()] {
			hit[f.key()] = true
			continue
		}
		msgs = append(msgs, fmt.Sprintf("%s:%d names the %s %q, which is not in the schema (testdata/schema_golden.json): rename it, or the command is missing", f.File, f.Line, f.Kind, f.Name))
	}
	var stale []string
	for k := range open {
		if !hit[k] {
			stale = append(stale, k)
		}
	}
	slices.Sort(stale)
	for _, k := range stale {
		msgs = append(msgs, fmt.Sprintf("%s lists %q but the text no longer names it: delete the line", skillSchemaOpenFile, strings.ReplaceAll(k, "\t", " ")))
	}
	return msgs
}

// findTextNames reads each file with read and returns the names the tree does
// not have, keyed by the file's slash path (skillSchemaKey).
func findTextNames(tree *schemaTree, files []string, read func(string) ([]byte, error)) ([]textFinding, error) {
	var found []textFinding
	for _, f := range files {
		b, err := read(f)
		if err != nil {
			return nil, err
		}
		for _, x := range tree.checkText(skillSchemaKey(f), string(b)) {
			if saysItIsMissing(x) {
				continue
			}
			found = append(found, x)
		}
	}
	return found, nil
}

// TestFindTextNamesKeysFilesBySlash goes through the path the real test takes:
// a Windows spelling of a docs file must come out keyed docs/features/x.md.
func TestFindTextNamesKeysFilesBySlash(t *testing.T) {
	tree := embeddedSchemaTree(t)
	read := func(f string) ([]byte, error) { return []byte("Run `komando frobnicate` now."), nil }
	for _, f := range []string{`..\..\docs\features\x.md`, "../../docs/features/x.md"} {
		found, err := findTextNames(tree, []string{f}, read)
		if err != nil {
			t.Fatal(err)
		}
		if len(found) != 1 || found[0].File != "docs/features/x.md" {
			t.Errorf("%q: found %v, want one finding keyed docs/features/x.md", f, found)
		}
	}
}

func TestTextNamesAreInSchema(t *testing.T) {
	tree := goldenSchemaTree(t)
	found, err := findTextNames(tree, skillSchemaFiles(t), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	strict := os.Getenv("KOMANDO_SKILL_SCHEMA_STRICT") == "1"
	open := map[string]bool{}
	if b, err := os.ReadFile(skillSchemaOpenFile); err == nil && !strict {
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				open[l] = true
			}
		}
	}
	for _, m := range checkOpen(found, open, strict) {
		t.Error(m)
	}
}

// TestSaysItIsMissingIsPerFile: a command a file names to say it does not
// exist is forgiven in that file only.
func TestSaysItIsMissingIsPerFile(t *testing.T) {
	for _, c := range []struct {
		f    textFinding
		want bool
	}{
		{textFinding{"docs/features/databases.md", 1, "command", "komando database oracle"}, true},
		{textFinding{"docs/features/databases.md", 1, "command", "komando database mongodb shell"}, true},
		{textFinding{"guide.md", 1, "command", "komando database oracle"}, true},
		{textFinding{"docs/features/settings.md", 1, "command", "komando process"}, true},
		{textFinding{"README.md", 1, "command", "komando database oracle"}, false},
		{textFinding{"skill.md", 1, "command", "komando process"}, false},
		{textFinding{"docs/features/databases.md", 1, "command", "komando process"}, false},
		{textFinding{"docs/features/databases.md", 1, "flag", "komando database oracle"}, false},
		{textFinding{"docs/features/databases.md", 1, "command", "komando database frobnicate"}, false},
	} {
		if got := saysItIsMissing(c.f); got != c.want {
			t.Errorf("saysItIsMissing(%s %s %q) = %v, want %v", c.f.File, c.f.Kind, c.f.Name, got, c.want)
		}
	}
}

// TestCheckOpen is the open list's own test, on fixtures: a listed name
// passes, a new name fails, a listed name the text no longer has fails (the
// list only shrinks), and STRICT ignores the list.
func TestCheckOpen(t *testing.T) {
	a := textFinding{"docs/features/x.md", 3, "command", "komando frobnicate"}
	b := textFinding{"README.md", 9, "flag", "komando list --nope"}
	listA := map[string]bool{a.key(): true}
	for _, c := range []struct {
		name   string
		found  []textFinding
		open   map[string]bool
		strict bool
		want   []string // a substring of each message, in order
	}{
		{"listed name passes", []textFinding{a}, listA, false, nil},
		{"new name fails", []textFinding{a, b}, listA, false, []string{`README.md:9 names the flag "komando list --nope"`}},
		{"stale entry fails", nil, listA, false, []string{`lists "docs/features/x.md command komando frobnicate" but the text no longer names it: delete the line`}},
		{"new name and stale entry both fail", []textFinding{b}, listA, false, []string{`README.md:9 names the flag`, "delete the line"}},
		{"strict fails a listed name", []textFinding{a}, listA, true, []string{`docs/features/x.md:3 names the command "komando frobnicate"`}},
		{"strict ignores a stale entry", nil, listA, true, nil},
		{"nothing found, nothing listed", nil, map[string]bool{}, false, nil},
	} {
		got := checkOpen(c.found, c.open, c.strict)
		if len(got) != len(c.want) {
			t.Errorf("%s: %d messages %q, want %d", c.name, len(got), got, len(c.want))
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%s: message %d is %q, want it to contain %q", c.name, i, got[i], w)
			}
		}
	}
}
