package cli

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/capability"
)

// Cut step D (row C488): the conn verbs left the tree, and nothing names
// them any more. The patterns are built from pieces, so this file does
// not match itself.
var (
	oldNoun     = "conn" + "s?"
	oldVerbList = "(?:add|edit|list|ls|rename|mv|rm|remove|show|test|kinds)"
	oldCommand  = regexp.MustCompile(`komando ` + oldNoun + `\b`)
	// a command written without komando, quoted or in a code span ("conn edit {}")
	oldWritten = regexp.MustCompile("[\"'`]" + oldNoun + ` ` + oldVerbList + `\b`)
	oldCallers = []*regexp.Regexp{
		oldCommand,
		oldWritten,
		regexp.MustCompile(`\$K ` + oldNoun + `\b`),
		regexp.MustCompile(`"` + oldNoun + `",\s*"` + oldVerbList + `"`),
		regexp.MustCompile(`kind:` + "conn" + `\b`),
	}
	// the folders and files the text check reads, from the repository root
	oldCallerRoots = []string{"internal", "cmd", "test", "docs", "skills", "README.md"}
	// oldCallerAllowed may keep the old words, each for the reason given
	oldCallerAllowed = map[string]string{
		"CHANGELOG.md":                     "the history of released versions", // not in oldCallerRoots: listed for the reader
		"internal/cli/conn_step_d_test.go": "this check",
	}
)

func TestNoConnVerbLeft(t *testing.T) {
	t.Run("tree", func(t *testing.T) {
		walk(newRoot(tcl), func(c *cobra.Command) {
			id := cmdID(c)
			if id == "conn" || id == "conns" || strings.HasPrefix(id, "conn.") || strings.HasPrefix(id, "conns.") {
				t.Errorf("the tree has %s (%s)", id, c.CommandPath())
			}
		})
	})
	t.Run("symbol", func(t *testing.T) {
		symbol := "connVerbs" + "UntilStepD"
		forOldCallerFiles(t, []string{"internal"}, func(path string, lines []string) {
			for i, l := range lines {
				if strings.HasSuffix(path, ".go") && strings.Contains(l, symbol) {
					t.Errorf("%s:%d: %s is back", path, i+1, symbol)
				}
			}
		})
	})
	t.Run("text", func(t *testing.T) {
		var found []string
		forOldCallerFiles(t, oldCallerRoots, func(path string, lines []string) {
			for i, l := range lines {
				if slices.ContainsFunc(oldCallers, func(re *regexp.Regexp) bool { return re.MatchString(l) }) {
					found = append(found, fmt.Sprintf("%s:%d: %s", path, i+1, strings.TrimSpace(l)))
				}
			}
		})
		reportOldCallers(t, found)
	})
	t.Run("output", func(t *testing.T) {
		var found []string
		say := func(where, text string) {
			if oldCommand.MatchString(text) || oldWritten.MatchString(text) {
				found = append(found, where+": "+text)
			}
		}
		// the next steps a show prints, as the person reads them
		for kind, cmds := range itemCommands {
			for _, c := range cmds {
				say("next step of "+kind, "komando "+c)
			}
		}
		for show := range showKinds {
			say("show with next steps", "komando "+show)
		}
		for _, e := range errorCodes {
			say("error code "+e.Code, e.Hint)
		}
		for _, l := range capability.All() {
			say("leaf "+strings.Join(l.Key.Path(), "."), l.Short+"\n"+l.Example)
		}
		walk(newRoot(tcl), func(c *cobra.Command) {
			say("command "+c.CommandPath(), c.Short+"\n"+c.Long+"\n"+c.Example)
		})
		slices.Sort(found) // the maps above have no order
		reportOldCallers(t, found)
	})
}

// forOldCallerFiles reads every file under roots (relative to the
// repository root) that oldCallerAllowed does not keep.
func forOldCallerFiles(t *testing.T, roots []string, f func(path string, lines []string)) {
	t.Helper()
	repo := filepath.Join("..", "..")
	for _, root := range roots {
		err := filepath.WalkDir(filepath.Join(repo, root), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, err := filepath.Rel(repo, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if _, ok := oldCallerAllowed[rel]; ok {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			f(rel, strings.Split(string(b), "\n"))
			return nil
		})
		if err != nil {
			t.Fatalf("read %s: %v", root, err)
		}
	}
}

// reportOldCallers fails with the count and the first callers, so the
// sessions that move them see their own number go to 0.
func reportOldCallers(t *testing.T, found []string) {
	t.Helper()
	const shown = 40
	if len(found) == 0 {
		return
	}
	t.Errorf("%d lines still name a conn verb; the first %d:\n%s", len(found), min(shown, len(found)),
		strings.Join(found[:min(shown, len(found))], "\n"))
}
