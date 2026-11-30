package cli

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
)

// TestDocExamplesExist reads every `komando ...` line in the docs, the guide
// and the skill, and checks that the command exists and takes every --flag
// the line uses. A renamed flag or command then fails here, not for a reader.
func TestDocExamplesExist(t *testing.T) {
	files, _ := filepath.Glob("../../docs/features/*.md")
	files = append(files, "../../README.md", "../../AGENTS.md", "../../CONTRIBUTING.md", "../../SECURITY.md", "guide.md", "skill.md")
	root := newRoot(tcl)
	checked := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		checked += checkExampleLines(t, root, f, string(b))
	}
	if checked < 100 {
		t.Errorf("only %d examples found; the scan is broken", checked)
	}
}

// removedTypedForms is the regexp per removed command (removedIDs) that finds
// it typed after `komando` or `$K` (root_removed_test.go builds it).
var removedTypedForms = sync.OnceValue(func() map[string]*regexp.Regexp {
	m := make(map[string]*regexp.Regexp, len(removedIDs))
	for _, id := range removedIDs {
		m[id] = removedForms(id)[0]
	}
	return m
})

// checkRemovedCommands fails on every line of text that tells a reader to run
// a command that is out of the tree: in a code span, an example, a fenced
// block, a table cell or a plain sentence. checkExampleLines cannot see
// these: a removed name is no top-level command, so it reads the line as
// prose. An agent that follows the guide runs what the guide says.
func checkRemovedCommands(t *testing.T, source, text string) {
	t.Helper()
	forms := removedTypedForms()
	for n, line := range strings.Split(text, "\n") {
		line = removedProse.ReplaceAllString(line, "")
		for _, id := range removedIDs {
			if forms[id].MatchString(line) {
				t.Errorf("%s:%d names the removed command %q: %s", source, n+1, id, strings.TrimSpace(line))
				break
			}
		}
	}
}

// goneInDocs are old spellings that removedIDs does not cover, because the
// word still exists elsewhere in the tree: `komando guide install` and
// `komando guide uninstall` (now `komando agent skill install` and
// `komando agent skill uninstall`; `guide` itself still prints the playbook),
// and `dump` as a command (now `komando database KIND backup`). The first form
// reads across a line break, as a wrapped sentence has it.
var goneInDocs = []struct {
	re  *regexp.Regexp
	use string
}{
	{regexp.MustCompile(`(?:komando|\$K)\s+guide\s+(?:un)?install\b`), "komando agent skill install or uninstall"},
	{regexp.MustCompile("`dump`|" + `(?:komando|\$K)\s+(?:db|database\s+\S+)\s+dump\b`), "komando database KIND backup"},
}

// checkGoneInDocs fails on every spelling of goneInDocs in text.
func checkGoneInDocs(t *testing.T, source, text string) {
	t.Helper()
	for _, g := range goneInDocs {
		for _, loc := range g.re.FindAllStringIndex(text, -1) {
			line := strings.Count(text[:loc[0]], "\n") + 1
			t.Errorf("%s:%d names a command that is gone (%q); the command is %s", source, line, strings.Join(strings.Fields(text[loc[0]:loc[1]]), " "), g.use)
		}
	}
}

// TestGoneInDocsPatternsCatch keeps checkGoneInDocs from passing empty: each
// old spelling is caught, also wrapped over a line, and the new spelling is not.
func TestGoneInDocsPatternsCatch(t *testing.T) {
	for _, bad := range []string{
		"run `komando guide install` once", "run `komando guide uninstall`", "komando guide\n  install sets it up",
		"`dump` copies the file", strings.Join([]string{"komando", "db", "dump", "prod"}, " "), "komando database postgres dump prod",
	} {
		hit := false
		for _, g := range goneInDocs {
			hit = hit || g.re.MatchString(bad)
		}
		if !hit {
			t.Errorf("no pattern catches %q", bad)
		}
	}
	for _, good := range []string{
		"komando agent skill install", "komando guide prints the playbook", "komando database sqlite backup --to a.db",
		"the dump tool gets the password", "pg_dump runs on the server",
	} {
		for _, g := range goneInDocs {
			if g.re.MatchString(good) {
				t.Errorf("%q is read as a gone command", good)
			}
		}
	}
}

// TestDocsNameNoRemovedCommand: no text an agent or a reader follows names a
// removed command: the embedded guide and skill (and the skill in the
// repository), AGENTS.md, README.md, CONTRIBUTING.md, SECURITY.md and every
// page under docs/.
func TestDocsNameNoRemovedCommand(t *testing.T) {
	files := []string{"../../README.md", "../../AGENTS.md", "../../CONTRIBUTING.md", "../../SECURITY.md", "../../skills/komando/SKILL.md", "guide.md", "skill.md"}
	err := filepath.WalkDir("../../docs", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".md") {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 30 {
		t.Errorf("only %d files found; the scan is broken", len(files))
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		checkRemovedCommands(t, strings.TrimPrefix(filepath.ToSlash(f), "../../"), string(b))
		checkGoneInDocs(t, strings.TrimPrefix(filepath.ToSlash(f), "../../"), string(b))
	}
}

// TestHelpExamplesExist does the same for the Example text of every command,
// which `komando CMD --help` shows. A wrong flag there misleads people and
// agents just as much as one in the docs.
func TestHelpExamplesExist(t *testing.T) {
	root := newRoot(tcl)
	checked := 0
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Example != "" {
			checkRemovedCommands(t, "`"+c.CommandPath()+"` Example", c.Example)
			checked += checkExampleLines(t, root, "`"+c.CommandPath()+"` Example", c.Example)
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
	if checked < 50 {
		t.Errorf("only %d help examples found; the scan is broken", checked)
	}
}

var (
	exampleLine   = regexp.MustCompile(`(?:^|[\s(` + "`" + `$])komando ([a-z][^` + "`" + `\n#|;&)]*)`)
	exampleFlag   = regexp.MustCompile(`(?:^|\s)--([a-z][a-z0-9-]*)`)
	exampleQuoted = regexp.MustCompile(`'[^']*'|"[^"]*"`)
)

// checkExampleLines checks every `komando ...` line in text: the command
// exists, a group command is followed by one of its subcommands, and every
// --flag is one the command takes. It returns how many lines it checked.
func checkExampleLines(t *testing.T, root *cobra.Command, source, text string) int {
	t.Helper()
	checked := 0
	for _, m := range exampleLine.FindAllStringSubmatch(text, -1) {
		line := m[1]
		if i := strings.Index(line, " -- "); i >= 0 {
			line = line[:i] // what follows -- belongs to the remote command
		}
		words := withProvider(root, strings.Fields(line))
		cmd, rest, err := root.Find(words)
		if err != nil || cmd == root {
			// prose like "komando keeps ..." is not a command line; a command
			// that is gone is no prose (TestDocsNameNoRemovedCommand)
			if len(words) > 0 && looksLikeCommand(root, words[0]) {
				t.Errorf("%s: `komando %s`: no such command", source, line)
			}
			continue
		}
		// a group command (host, db, ...) takes no words of its own: the first
		// word after it must be one of its subcommands (login takes a HOST too)
		ownWords := cmd.Runnable() && cmd.Args != nil
		if len(rest) > 0 && cmd.HasSubCommands() && !ownWords && !strings.HasPrefix(rest[0], "-") && !strings.HasPrefix(rest[0], "<") {
			t.Errorf("%s: `komando %s`: %s has no subcommand %q", source, strings.TrimSpace(line), cmd.CommandPath(), rest[0])
		}
		checked++
		// flags inside quotes belong to another program (--proxy-command '... --zone x')
		unquoted := exampleQuoted.ReplaceAllString(line, "''")
		for _, fm := range exampleFlag.FindAllStringSubmatch(" "+unquoted, -1) {
			if !cmdHasFlag(cmd, fm[1]) {
				t.Errorf("%s: `komando %s`: %s has no --%s", source, strings.TrimSpace(line), cmd.CommandPath(), fm[1])
			}
		}
	}
	return checked
}

// withProvider puts a provider in place of KIND or PROVIDER (or the catalog's
// "…") after a type (komando database KIND restore NAME): the first provider
// that has the verb, so the line's flags are checked on that verb.
func withProvider(root *cobra.Command, words []string) []string {
	i := slices.IndexFunc(words, func(w string) bool { return w == "KIND" || w == "PROVIDER" || w == "…" })
	if i < 1 || i+1 >= len(words) {
		return words
	}
	group, rest, err := root.Find(words[:i])
	if err != nil || len(rest) > 0 || group == root {
		return words
	}
	for _, p := range group.Commands() {
		try := slices.Concat(words[:i], []string{p.Name()}, words[i+1:])
		if c, _, err := root.Find(try); err == nil && c.Parent() == p {
			return try
		}
	}
	return words
}

// looksLikeCommand: the first word is a top-level command name or alias.
func looksLikeCommand(root *cobra.Command, w string) bool {
	for _, c := range root.Commands() {
		if c.Name() == w || c.HasAlias(w) {
			return true
		}
	}
	return false
}

func cmdHasFlag(c *cobra.Command, name string) bool {
	if name == "help" {
		return true
	}
	for p := c; p != nil; p = p.Parent() {
		if p.Flags().Lookup(name) != nil || p.PersistentFlags().Lookup(name) != nil {
			return true
		}
	}
	return false
}

// TestErrorCodesDoc keeps docs/features/error-codes.md, the table of every
// error code, the same as the catalog in errcodes.go. Rewrite it with
// KOMANDO_UPDATE_ERRCODES=1 go test ./internal/cli/ -run TestErrorCodesDoc
func TestErrorCodesDoc(t *testing.T) {
	cell := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(s, "|", `\|`), "\n", " ")
	}
	var b strings.Builder
	b.WriteString("# Error codes\n\n")
	b.WriteString("Every error code komando gives, with its exit code, an example message and\n")
	b.WriteString("the usual next step. The error's own `hint` says what to do in your case.\n")
	b.WriteString("This page is made from the code (`komando schema` lists the same under\n")
	b.WriteString("`error_codes`). [Results and errors](output.md) explains the common ones.\n")
	b.WriteString("[All docs](README.md)\n\n")
	b.WriteString("| Code | Exit | Example message | Usual next step |\n")
	b.WriteString("|------|------|-----------------|-----------------|\n")
	for _, c := range errorCodes {
		fmt.Fprintf(&b, "| `%s` | %d | %s | %s |\n", c.Code, c.Exit, cell(c.Example), cell(c.Hint))
	}
	const path = "../../docs/features/error-codes.md"
	if os.Getenv("KOMANDO_UPDATE_ERRCODES") != "" {
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != b.String() {
		t.Error("docs/features/error-codes.md is out of date: run KOMANDO_UPDATE_ERRCODES=1 go test ./internal/cli/ -run TestErrorCodesDoc")
	}
}

// TestDocsExit6Codes: the agent rules (AGENTS.md, the skill, the guide) list
// every exit-6 code, and only those, so an agent knows each safety stop.
func TestDocsExit6Codes(t *testing.T) {
	var want []string
	for _, c := range errorCodes {
		if c.Exit == 6 {
			want = append(want, c.Code)
		}
	}
	slices.Sort(want)
	codeWord := regexp.MustCompile(`[A-Z][A-Z0-9_]*[A-Z0-9]`)
	for file, marks := range map[string][2]string{
		"../../AGENTS.md": {"(exit 6: ", ")"},
		"skill.md":        {"(exit 6: ", ")"},
		"guide.md":        {"| 6    | ", " |"},
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		i := strings.Index(s, marks[0])
		if i < 0 {
			t.Errorf("%s: no %q list", file, marks[0])
			continue
		}
		s = s[i+len(marks[0]):]
		s = s[:strings.Index(s, marks[1])]
		got := codeWord.FindAllString(s, -1)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s lists the exit-6 codes %v; the catalog has %v", file, got, want)
		}
	}
}

// agentDocs are what an AI agent reads: AGENTS.md, the guide and the skill
// (skills/komando/SKILL.md is the same file).
var agentDocs = []string{"../../AGENTS.md", "guide.md", "skill.md"}

// C-D04: the agent docs name every command by its primary name (`secret
// show`, `host rename`, `fs list`, `pkg upgrade --security`, `db dump
// --run-on`), never a synonym, a hidden command or a hidden flag, and give
// a command that hands words to another program its `--`. A synonym keeps
// working, but an agent copies what it reads.
func TestAgentDocsUsePrimaryNames(t *testing.T) {
	root := newRoot(tcl)
	for _, f := range agentDocs {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range exampleLine.FindAllStringSubmatch(string(b), -1) {
			line := strings.TrimSpace(m[1])
			head := line
			if i := strings.Index(head, " -- "); i >= 0 {
				head = head[:i]
			}
			words := strings.Fields(head)
			cmd, _, err := root.Find(words)
			if err != nil || cmd == root {
				continue
			}
			key := strings.Fields(commandKey(cmd))
			if len(words) < len(key) || !slices.Equal(words[:len(key)], key) {
				t.Errorf("%s: `komando %s`: write `komando %s`, the primary name", f, line, strings.Join(key, " "))
			}
			if cmd.Hidden {
				t.Errorf("%s: `komando %s`: a hidden command", f, line)
			}
			unquoted := exampleQuoted.ReplaceAllString(head, "''")
			for _, fm := range exampleFlag.FindAllStringSubmatch(" "+unquoted, -1) {
				for p := cmd; p != nil; p = p.Parent() {
					if fl := p.Flags().Lookup(fm[1]); fl != nil {
						if fl.Hidden && fm[1] != "help" {
							t.Errorf("%s: `komando %s`: --%s is a hidden flag", f, line, fm[1])
						}
						break
					}
				}
			}
			// a passthrough command given words after its fixed arguments
			// writes them after -- (S-4.4)
			if n := passthroughFixed(cmd.Use); n >= 0 && !strings.Contains(line, " -- ") && !strings.Contains(line, "--script") &&
				!strings.Contains(line, " -c ") && !strings.Contains(line, "--cmd") && !strings.Contains(line, "--attach") {
				rest := words[len(key):]
				pos := 0
				for _, w := range rest {
					if !strings.HasPrefix(w, "-") {
						pos++
					}
				}
				if pos > n && !strings.HasSuffix(line, "...") {
					t.Errorf("%s: `komando %s`: put -- before the command for the server", f, line)
				}
			}
		}
	}
	// the skill in the repository is the one komando installs
	repo, _ := os.ReadFile("../../skills/komando/SKILL.md")
	if string(repo) != skillText {
		t.Error("skills/komando/SKILL.md differs from internal/cli/skill.md: copy skill.md over it")
	}
}

// TestChangelogHeadingsOnce: each version section of CHANGELOG.md has each
// heading (### Added, ### Fixed ...) once. With merge=union in
// .gitattributes, two branches that both add a heading leave it twice
// without a conflict; this test catches that split.
func TestChangelogHeadingsOnce(t *testing.T) {
	b, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	version, seen, sections := "", map[string]int{}, 0
	for i, line := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(line, "## "):
			version, seen = strings.TrimPrefix(line, "## "), map[string]int{}
			sections++
		case strings.HasPrefix(line, "### ") && version != "":
			h := strings.TrimSpace(strings.TrimPrefix(line, "### "))
			if first, ok := seen[h]; ok {
				t.Errorf("CHANGELOG.md:%d: %q has %q twice (first at line %d); fold the second into the first", i+1, version, "### "+h, first)
				continue
			}
			seen[h] = i + 1
		}
	}
	if sections < 5 {
		t.Errorf("only %d version sections found; the scan is broken", sections)
	}
}
