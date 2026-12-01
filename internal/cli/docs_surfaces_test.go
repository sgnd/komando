package cli

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/capability"
)

// The lists below are written by hand in more than one place: the commands of
// the feature table, the verbs of the command standard, the words of help and
// docs. Each test keeps one copy equal to its source, so a rename fails here
// and not in front of a reader (audit 2026-12-02, root causes 5, 6 and 7).

// markdownSection is the text of the section of md that starts at the line
// start and ends at the next line that begins with stop.
func markdownSection(t *testing.T, md, start, stop string) string {
	t.Helper()
	i := strings.Index(md, "\n"+start)
	if i < 0 {
		t.Fatalf("no section %q", start)
	}
	rest := md[i+1:]
	if j := strings.Index(rest[len(start):], "\n"+stop); j >= 0 {
		rest = rest[:len(start)+j]
	}
	return rest
}

// tableCells are the cells of one Markdown table row.
func tableCells(line string) []string {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "|") {
		return nil
	}
	cells := strings.Split(strings.Trim(line, "|"), "|")
	for i := range cells {
		cells[i] = strings.TrimSpace(cells[i])
	}
	return cells
}

var backtickSpan = regexp.MustCompile("`([^`]+)`")

// TestFeatureTableCommandsExist: every command in the Commands column of the
// "Every feature" table of docs/features/README.md is in the v0.19.0 tree. The
// site builds its /docs cards from this table, so a removed word (`key`,
// `secret`, `db`) there is a card that sends a reader to nothing. A span of
// words is a command path (it ends at the first flag); a span that starts with a
// flag (`--via`) names a flag and is not checked.
func TestFeatureTableCommandsExist(t *testing.T) {
	b, err := os.ReadFile("../../docs/features/README.md")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := os.ReadFile("testdata/command_ids.txt")
	if err != nil {
		t.Fatal(err)
	}
	known := strings.Fields(string(ids))
	table := markdownSection(t, string(b), "## Every feature", "## ")
	checked := 0
	for _, line := range strings.Split(table, "\n") {
		cells := tableCells(line)
		if len(cells) != 3 || cells[2] == "Commands" || strings.HasPrefix(cells[2], "-") {
			continue
		}
		for _, m := range backtickSpan.FindAllStringSubmatch(cells[2], -1) {
			var words []string
			for _, w := range strings.Fields(m[1]) {
				if strings.HasPrefix(w, "-") {
					break // the flags and their values come after the command
				}
				words = append(words, w)
			}
			if len(words) == 0 {
				continue // a flag such as --via
			}
			checked++
			if id := strings.Join(words, "."); !slices.Contains(known, id) {
				t.Errorf("docs/features/README.md: %s lists `%s`, which is not a command (testdata/command_ids.txt)", cells[0], m[1])
			}
		}
	}
	if checked < 25 {
		t.Errorf("only %d commands found in the table; the scan is broken", checked)
	}
}

// TestStandardVerbTableIsVerbsGo: the table of S-3.1 in the command standard
// lists the verbs of internal/capability/verbs.go, with the same class and
// meaning, and no other.
func TestStandardVerbTableIsVerbsGo(t *testing.T) {
	b, err := os.ReadFile("../../docs/design/command-standard.md")
	if err != nil {
		t.Fatal(err)
	}
	section := markdownSection(t, string(b), "## 3. Verbs", "## 4.")
	type row struct{ class, meaning string }
	doc := map[string]row{}
	for _, line := range strings.Split(section, "\n") {
		cells := tableCells(line)
		if len(cells) != 3 || !strings.HasPrefix(cells[0], "`") {
			continue
		}
		verb := strings.Trim(cells[0], "`")
		if _, dup := doc[verb]; dup {
			t.Errorf("command-standard.md section 3 lists the verb %q twice", verb)
		}
		doc[verb] = row{cells[1], cells[2]}
	}
	code := map[string]row{}
	for _, v := range capability.Verbs() {
		code[v.Name] = row{v.Class, v.Meaning}
	}
	for verb, want := range code {
		got, ok := doc[verb]
		switch {
		case !ok:
			t.Errorf("verbs.go has the verb %q; command-standard.md section 3 has no row for it", verb)
		case got != want:
			t.Errorf("verb %q: command-standard.md says %q, verbs.go says %q", verb, got, want)
		}
	}
	for verb := range doc {
		if _, ok := code[verb]; !ok {
			t.Errorf("command-standard.md section 3 lists the verb %q; verbs.go does not", verb)
		}
	}
}

// bannedWords are spellings the glossary retired for one thing. The glossary
// ([glossary.md]) holds the word that stays; a retired word in help, in the
// docs or in the agent texts is a second word for one thing.
var bannedWords = []struct {
	re  *regexp.Regexp
	use string
}{
	{regexp.MustCompile(`(?i)\brecipes?\b`), `"snippet" (the command is snippet)`},
	{regexp.MustCompile("kind:db\\b"), "kind:database"},
	{regexp.MustCompile("`db`"), "`database` (the db command is gone)"},
}

// TestOneWordPerThing: help text (every Short, Long, example and flag
// usage), the docs, the README and the two agent texts use the glossary's
// word for a snippet and for a database, not the retired one.
func TestOneWordPerThing(t *testing.T) {
	check := func(where, text string) {
		for n, line := range strings.Split(text, "\n") {
			for _, w := range bannedWords {
				if w.re.MatchString(line) {
					t.Errorf("%s:%d says %q; the word is %s: %s", where, n+1, w.re.FindString(line), w.use, strings.TrimSpace(line))
				}
			}
		}
	}
	files := []string{"../../README.md", "../../CONTRIBUTING.md", "../../SECURITY.md", "guide.md", "skill.md"}
	more, err := os.ReadDir("../../docs/features")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range more {
		files = append(files, "../../docs/features/"+f.Name())
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		check(strings.TrimPrefix(f, "../../"), string(b))
	}
	for _, c := range allCommands(newRoot(tcl)) {
		text := c.Short + "\n" + c.Long + "\n" + c.Example
		c.Flags().VisitAll(func(f *pflag.Flag) { text += "\n" + f.Usage })
		check("komando "+cmdPathOf(c)+" --help", text)
	}
}
