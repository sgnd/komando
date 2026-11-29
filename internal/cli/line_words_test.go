package cli

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// lineWords finds the command of a command line in the whole command tree
// and reads its words as the safety checks do. These tests pin what it
// answers today, so that building the tree some other way (from the
// capability table, instead of newRoot) cannot change an answer.

func TestLineWordsFindsEveryCommand(t *testing.T) {
	root := newRoot(treeCall())
	n := 0
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, s := range c.Commands() {
			walk(s)
			if s.Hidden || !s.Runnable() || strings.HasPrefix(s.Name(), "__") {
				continue
			}
			path := strings.Fields(strings.TrimPrefix(s.CommandPath(), root.Name()+" "))
			got, _, _ := lineWords(path)
			switch {
			case got == nil:
				t.Errorf("lineWords(%q) found no command, want %s", path, s.CommandPath())
			case got.CommandPath() != s.CommandPath():
				t.Errorf("lineWords(%q) found %s, want %s", path, got.CommandPath(), s.CommandPath())
			}
			for _, alias := range s.Aliases {
				apath := append(slices.Clone(path[:len(path)-1]), alias)
				if got, _, _ := lineWords(apath); got == nil || got.CommandPath() != s.CommandPath() {
					t.Errorf("lineWords(%q), the alias of %s, did not find it", apath, s.CommandPath())
				}
			}
			n++
		}
	}
	walk(root)
	if n < 150 {
		t.Fatalf("only %d commands walked", n)
	}
}

func TestRiskOfLineEveryCommandHasATier(t *testing.T) {
	root := newRoot(treeCall())
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, s := range c.Commands() {
			walk(s)
			if s.Hidden || !s.Runnable() || strings.HasPrefix(s.Name(), "__") {
				continue
			}
			path := strings.Fields(strings.TrimPrefix(s.CommandPath(), root.Name()+" "))
			got := riskOfLine(path)
			want := riskOf(s, nil)
			if got.tier != want.tier || got.what != want.what || got.dynamic != want.dynamic {
				t.Errorf("riskOfLine(%q) = tier %d, want %d: the line and the command disagree", path, got.tier, want.tier)
			}
		}
	}
	walk(root)
}

var unreachableIDs = map[string]string{
	"komando": "the root has no words: lineWords answers nothing for it, on purpose",
}

// TestLineWordsEveryCommandID: every command ID of today, split into path
// words, goes through lineWords and finds the command with that ID. An ID
// whose command a path cannot reach is named in unreachableIDs with the
// reason.
func TestLineWordsEveryCommandID(t *testing.T) {
	b, err := os.ReadFile("testdata/command_ids.txt")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, id := range strings.Fields(string(b)) {
		if _, ok := unreachableIDs[id]; ok {
			seen[id] = true
			continue
		}
		c, _, _ := lineWords(strings.Split(id, "."))
		switch {
		case c == nil:
			t.Errorf("lineWords(%q) found no command", id)
		case cmdID(c) != id:
			t.Errorf("lineWords(%q) found the command with ID %q", id, cmdID(c))
		}
	}
	for id := range unreachableIDs {
		if !seen[id] {
			t.Errorf("unreachableIDs has %q, which is no command ID: drop it", id)
		}
	}
}
