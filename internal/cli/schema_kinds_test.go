package cli

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/sgnd/komando/internal/driver"
)

// schemaAddKinds is the add_kinds list of `komando schema PATH...`.
func schemaAddKinds[T any](t *testing.T, path ...string) (kinds []T, flags []string) {
	t.Helper()
	invHome(t)
	d := mustRun(t, append([]string{"schema"}, path...)...)
	cmds, _ := d["commands"].([]any)
	if len(cmds) != 1 {
		t.Fatalf("schema %v: %d commands", path, len(cmds))
	}
	c := cmds[0].(map[string]any)
	for _, f := range c["flags"].([]any) {
		flags = append(flags, f.(map[string]any)["name"].(string))
	}
	b, _ := json.Marshal(c["add_kinds"])
	if err := json.Unmarshal(b, &kinds); err != nil || len(kinds) == 0 {
		t.Fatalf("schema %v: no add_kinds (%v): %s", path, err, b)
	}
	return kinds, flags
}

// kindFlags are the flags a kind lists, all together.
func kindFlags(required []string, oneOf [][]string, optional []string) []string {
	res := slices.Clone(required)
	for _, g := range oneOf {
		res = append(res, g...)
	}
	return append(res, optional...)
}

// `komando schema TYPE PROVIDER add` lists the kinds of that provider with
// their URL schemes and the flags its add takes for each; the add of every
// provider of every kind driver knows has such a list.
func TestSchemaConnAddKinds(t *testing.T) {
	for _, dk := range driver.Kinds() {
		words := entryWordsOfKind(dk)
		kinds, flags := schemaAddKinds[connKindSchema](t, append(slices.Clone(words), "add")...)
		i := slices.IndexFunc(kinds, func(k connKindSchema) bool { return k.ID == dk.Name })
		if i < 0 {
			t.Errorf("schema %v add: no kind %s in %+v", words, dk.Name, kinds)
			continue
		}
		// a provider's schema lists the kinds of that provider only
		for _, other := range kinds {
			if od, ok := driver.Lookup(other.ID); !ok || !slices.Equal(entryWordsOfKind(od), words) {
				t.Errorf("schema %v add lists %s, a kind of %v", words, other.ID, entryWordsOfKind(od))
			}
		}
		k := kinds[i]
		if k.ID == "k8s" && (!slices.Contains(k.Required, "credential") || slices.Contains(k.Optional, "ask-password")) {
			t.Errorf("k8s add: it logs in with a whole kubeconfig, so --credential is required and --ask-password is not offered: required %v optional %v", k.Required, k.Optional)
		}
		d, ok := driver.Lookup(k.ID)
		if !ok || k.Family != d.Family || !slices.Equal(k.URLSchemes, d.Schemes) || k.DisplayName == "" {
			t.Errorf("%s: %+v", k.ID, k)
		}
		if tg, err := driver.Parse(k.URLExample); err != nil || tg.Kind.Name != k.ID {
			t.Errorf("%s: url_example %q is not a %s URL: %v", k.ID, k.URLExample, k.ID, err)
		}
		for _, f := range kindFlags(k.Required, k.OneOf, k.Optional) {
			if !slices.Contains(flags, f) {
				t.Errorf("%s lists --%s, which %v add does not have", k.ID, f, words)
			}
		}
		if slices.Contains(k.Optional, "via") == k.File {
			t.Errorf("%s: a file kind takes no --via, others do: %v", k.ID, k.Optional)
		}
	}
	wantCode(t, "USAGE", "database", "sqlite", "add", "local", "sqlite:///var/lib/app.db", "--via", "web1")

	wantCode(t, "USAGE", "cluster", "kubernetes", "add", "prod-k8s", "k8s://api.cluster.example:6443")
}
