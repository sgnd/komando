package cli

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// removedTyped is how a person types a removed ID when it is not its dotted
// path: the help topics were typed after `help`.
var removedTyped = map[string]string{
	"help": "help", "environment": "help environment", "exit-codes": "help exit-codes",
	"output": "help output", "safety": "help safety",
}

// removedCodes are the error codes only a removed command gave: no doc,
// test or program text keeps one.
var removedCodes = []string{"CERT_PROBLEMS", "NO_CERTIFICATE", "TLS_HANDSHAKE_FAILED", "NOTHING_TO_RENAME", "SECRET_MISMATCH", "SSH_AGENT_NEEDED", "SSH_AGENT_REFUSED", "VPN_NOT_FOR_OPENSSH", "DB_USER_IN_USE", "KILL_FAILED", "PACKAGE_NOT_FOUND", "UNEXPECTED_CHANGE",
	"AMBIGUOUS_MATCH", "NO_MATCH", "BINARY_FILE", "VALIDATION_FAILED", "BACKUP_FAILED", "BACKUP_NOT_FOUND"}

// removedGoneAllowed are the files that may still name a removed command: the
// release history and the frozen v0.17 tables (they say what was there).
var removedGoneAllowed = map[string]bool{
	"CHANGELOG.md":                                true,
	"internal/capability/today.go":                true,
	"internal/capability/today_rows.go":           true,
	"internal/capability/replaced.go":             true,
	"internal/capability/fate.go":                 true,
	"internal/capability/cache.go":                true, // Carries: the IDs `cache redis raw` took over (TestMovedLeavesCarryTheirTables)
	"internal/capability/cluster.go":              true, // rawCarries: the same for `cluster kubernetes raw`
	"internal/capability/database.go":             true, // queryCarries: the same for `database KIND query`
	"internal/capability/testdata/v0_17_ids.txt":  true,
	"internal/store/migrate3_fix.go":              true, // its steps run in the last format 2 release, where `komando secret set` exists
	"internal/store/migrate3_refs_test.go":        true, // pins those steps and the format 2 reference spellings
	"internal/cli/root_removed.go":                true,
	"internal/cli/root_removed_test.go":           true,
	"internal/cli/testdata/skill_schema_open.txt": true, // the names the text still owes (C698), as data
	"internal/cli/testdata/contract_baseline.txt": true, // the keys of the last release, removed ones too (TestContractNumber)
}

// removedGoneRoots are the places that tell people or programs how to run
// komando: program, tests, e2e scripts, docs, skills and goldens.
var removedGoneRoots = []string{"cmd", "internal", "test", "docs", "skills", "README.md", "AGENTS.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md"}

// removedProse is plain English that spells a removed command: "komando
// logs in to a server" and "the stand-in komando logs its arguments" are
// not the command logs. Those words are cut from a line before it is read.
var removedProse = regexp.MustCompile(`komando logs (in|its)\b`)

// removedForms are the two spellings of a removed command in text:
// `komando net dns` or `$K net dns` (typed), and "net", "dns" (an argument
// list). A one-word ID has no argument-list form: "user" alone is a word.
func removedForms(id string) []*regexp.Regexp {
	typed := removedTyped[id]
	if typed == "" {
		typed = strings.ReplaceAll(id, ".", " ")
	}
	end := `($|[^A-Za-z0-9_-])`
	forms := []*regexp.Regexp{regexp.MustCompile(`(komando|\$K) +` + regexp.QuoteMeta(typed) + end)}
	if parts := strings.Split(typed, " "); len(parts) > 1 {
		q := make([]string, len(parts))
		for i, p := range parts {
			q[i] = `"` + regexp.QuoteMeta(p) + `"`
		}
		forms = append(forms, regexp.MustCompile(strings.Join(q, `, *`)))
	}
	return forms
}

// removedFormLits are the words each form of removedForms needs on a line,
// in the same order: a line without them cannot match the form, so the
// regular expression is tried only on a line that holds them. Without this
// every line of the tree was matched against every removed command.
func removedFormLits(id string) []string {
	typed := removedTyped[id]
	if typed == "" {
		typed = strings.ReplaceAll(id, ".", " ")
	}
	lits := []string{typed}
	if parts := strings.Split(typed, " "); len(parts) > 1 {
		lits = append(lits, `"`+parts[0]+`"`)
	}
	return lits
}

// A removed command is out of the tree, and no program text, test, script,
// doc, skill or golden still names it (a hint that sends a person to a
// command that is gone). TestCommandIDsStable only sees the tree; this sees
// the text. Every step of the cut adds its IDs to removedIDs.
func TestRemovedGone(t *testing.T) {
	ids := treeIDs(t)
	for _, id := range removedIDs {
		if _, ok := ids[id]; ok {
			t.Errorf("removed command %q is in the tree", id)
		}
	}
	forms := map[string][]*regexp.Regexp{}
	lits := map[string][]string{}
	for _, id := range removedIDs {
		forms[id], lits[id] = removedForms(id), removedFormLits(id)
		if len(forms[id]) != len(lits[id]) {
			t.Fatalf("%q: %d forms, %d words to find", id, len(forms[id]), len(lits[id]))
		}
	}
	for _, code := range removedCodes {
		forms[code] = []*regexp.Regexp{regexp.MustCompile(`\b` + code + `\b`)}
		lits[code] = []string{code}
	}
	for _, root := range removedGoneRoots {
		err := filepath.WalkDir(filepath.Join("..", "..", root), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel := removedRel(p)
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "fuzz" {
					return filepath.SkipDir
				}
				return nil
			}
			if removedGoneAllowed[rel] {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for n, line := range strings.Split(string(b), "\n") {
				line = removedProse.ReplaceAllString(line, "")
				for id, res := range forms {
					for i, re := range res {
						if strings.Contains(line, lits[id][i]) && matchesAtStart(re, line) {
							t.Errorf("%s:%d names the removed command or code %q: %s", rel, n+1, id, strings.TrimSpace(line))
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// No command komando suggests to a person (the COMMANDS after a show, a
// Next: line) starts with a removed command. These are Go strings without
// `komando ` in front, which TestRemovedGone's text forms do not see.
func TestRemovedNotSuggested(t *testing.T) {
	var lines []string
	for _, kind := range slices.Sorted(maps.Keys(itemCommands)) {
		lines = append(lines, itemCommands[kind]...)
	}
	for _, key := range slices.Sorted(maps.Keys(formHints)) {
		lines = append(lines, formHints[key].next...)
	}
	for _, l := range lines {
		for _, id := range removedIDs {
			typed := removedTyped[id]
			if typed == "" {
				typed = strings.ReplaceAll(id, ".", " ")
			}
			if l == typed || strings.HasPrefix(l, typed+" ") {
				t.Errorf("the suggestion %q starts with the removed command %q", l, id)
			}
		}
	}
}

// removedRel is the repo-relative, slash-joined name of a walked path, the key
// of removedGoneAllowed. Windows walks `..\..\dir\file`: the separators are
// turned into slashes before the prefix is cut.
func removedRel(p string) string {
	return strings.TrimPrefix(strings.ReplaceAll(p, `\`, "/"), "../../")
}

// The skip list is keyed by slash paths; a Windows path must find the same key.
func TestRemovedRelFindsAllowedFilesOnEveryOS(t *testing.T) {
	for p, want := range map[string]string{
		`..\..\internal\cli\root_removed_test.go`: "internal/cli/root_removed_test.go",
		`..\..\CHANGELOG.md`:                      "CHANGELOG.md",
		"../../internal/cli/root_removed.go":      "internal/cli/root_removed.go",
	} {
		got := removedRel(p)
		if got != want || !removedGoneAllowed[got] {
			t.Errorf("removedRel(%q) = %q (allowed %v), want %q allowed", p, got, removedGoneAllowed[got], want)
		}
	}
	if removedRel(`..\..\docs\guide.md`) != "docs/guide.md" || removedGoneAllowed["docs/guide.md"] {
		t.Errorf("a doc file must keep its key and stay out of the skip list")
	}
}

// longerPath is the end of a line that already holds a lowercase argument
// word before the match: `"database", "user", "add"` is another command's
// path, not `"user", "add"`. A variable between the words (`"database", p,
// "user", "add"`) leaves it a longer path. An uppercase word (an error code)
// or a variable alone (`t, "user", "add"`) is no path.
var longerPath = regexp.MustCompile(`"[a-z][a-z0-9-]*", *([A-Za-z_][A-Za-z0-9_]*, *)*$`)

// matchesAtStart says whether re matches line at the start of a command path.
func matchesAtStart(re *regexp.Regexp, line string) bool {
	for _, m := range re.FindAllStringIndex(line, -1) {
		if !longerPath.MatchString(line[:m[0]]) {
			return true
		}
	}
	return false
}

// There is no help command and there are no help topics: `komando help` and
// `komando help safety` are unknown commands, and `--help` is the help.
func TestHelpIsOnlyTheFlag(t *testing.T) {
	invHome(t)
	for _, args := range [][]string{{"help"}, {"help", "host", "list"}, {"help", "safety"}} {
		e := wantCode(t, "USAGE", args...)
		if !strings.Contains(e.Message, "unknown command") || !strings.Contains(e.Hint, "komando --help") {
			t.Errorf("%v: %+v, want an unknown command that points at komando --help", args, e)
		}
	}
	root := newRoot(tcl)
	for _, c := range root.Commands() {
		if c.Name() == "help" {
			t.Errorf("the tree has a help command")
		}
	}
}

// A command path can hold a variable (the provider of a loop) after its first
// word; that is still a longer path, so it does not name the removed command
// its tail spells. A variable with no word before it does not make a path.
func TestRemovedLongerPathAllowsVariables(t *testing.T) {
	re := regexp.MustCompile(`"user", *"add"`)
	for line, want := range map[string]bool{
		`"user", "add"`:                                   true,
		`root.Find([]string{"user", "add"})`:              true,
		`wantCode(t, "user", "add")`:                      true,
		`wantCode(t, "USAGE", "user", "add")`:             true,
		`[]string{"database", "postgres", "user", "add"}`: false,
		`[]string{"database", p, "user", "add"}`:          false,
		`[]string{"database", p, q, "user", "add"}`:       false,
	} {
		if got := matchesAtStart(re, line); got != want {
			t.Errorf("matchesAtStart(%q) = %v, want %v", line, got, want)
		}
	}
}
