package cli

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// An import never replaces a snippet of the same name unless --overwrite is given: the name is
// skipped and said so; with --overwrite the imported one is taken.
func TestImportRecipesKeepASavedSnippetWithoutOverwrite(t *testing.T) {
	saved := &store.Snippet{Name: "my-df", Command: "df -h"}
	for _, c := range []struct {
		name      string
		overwrite bool
		want      []string // names taken
		skipped   []string // names skipped
	}{
		{"without --overwrite", false, []string{"my-new"}, []string{"my-df"}},
		{"with --overwrite", true, []string{"my-df", "my-new"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := &store.State{Snippets: map[string]*store.Snippet{"my-df": saved}}
			plan := &importPlan{Recipes: []*store.Snippet{{Name: "my-df", Command: "df -i"}, {Name: "my-new", Command: "uptime"}}}
			res := &importResult{}
			var got []string
			for _, r := range vetImportRecipes(st, plan, c.overwrite, res) {
				got = append(got, r.Name)
			}
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Errorf("taken %v, want %v", got, c.want)
			}
			var skipped []string
			for _, s := range res.Skipped {
				skipped = append(skipped, s.Name)
				if !strings.Contains(s.Reason, "a snippet with this name exists") {
					t.Errorf("skipped %s for %q", s.Name, s.Reason)
				}
			}
			if strings.Join(skipped, ",") != strings.Join(c.skipped, ",") {
				t.Errorf("skipped %v, want %v", skipped, c.skipped)
			}
			if strings.Join(res.Recipes, ",") != strings.Join(c.want, ",") {
				t.Errorf("result lists %v, want %v", res.Recipes, c.want)
			}
		})
	}
	if saved.Command != "df -h" {
		t.Errorf("the saved snippet changed: %q", saved.Command)
	}
}
