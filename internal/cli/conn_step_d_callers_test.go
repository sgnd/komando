package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
)

// Cut step D, the callers (row C488): what komando runs or tells a person to
// type after the conn group left names the entry's own TYPE PROVIDER path.

// doctor's fix for a conn is its type's edit, and running it does the fix.
func TestDoctorFixesAConnWithItsTypePath(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "db", "u@10.0.0.5", "--protected")
	mustRun(t, "database", "postgres", "add", "db1", "postgres://app@10.0.0.5/app", "--label", "host=db")
	mustRun(t, "database", "postgres", "add", "db2", "postgres://app@10.0.0.5/app", "--label", "host=db", "--protected")
	d, _ := invRun(t, "doctor")
	b, _ := json.Marshal(d)
	var r struct {
		Inventory []struct {
			Name, Detail string
			Fix          []string
		}
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	var fix []string
	for _, c := range r.Inventory {
		switch c.Name {
		case "conn:db1":
			if len(c.Fix) > 0 {
				fix = c.Fix
			}
		case "conn:db2":
			if !strings.Contains(c.Detail, "`komando database postgres remove db2`") {
				t.Errorf("the duplicate names its own remove: %q", c.Detail)
			}
		}
	}
	if got := strings.Join(fix, " "); got != "komando database postgres edit db1 --protected" {
		t.Fatalf("conn:db1 fix %q", got)
	}
	if _, e := cliRun(t, fix[1:]...); e != nil {
		t.Fatalf("`%s`: %s: %s", strings.Join(fix, " "), e.Code, e.Message)
	}
	if c := connOf(t, "db1"); c == nil || !c.Protected {
		t.Errorf("the fix did not protect db1: %+v", c)
	}
}

// writeKubeconfigOf is a kubeconfig file with one context per name.
func writeKubeconfigOf(t *testing.T, names ...string) string {
	t.Helper()
	var clusters, users, contexts strings.Builder
	for _, n := range names {
		clusters.WriteString("- name: " + n + "\n  cluster:\n    server: https://" + n + ".k.example.com\n")
		users.WriteString("- name: " + n + "\n  user:\n    token: test-token-abcdef\n")
		contexts.WriteString("- name: " + n + "\n  context: {cluster: " + n + ", user: " + n + "}\n")
	}
	kc := "apiVersion: v1\nkind: Config\ncurrent-context: " + names[0] + "\nclusters:\n" + clusters.String() +
		"users:\n" + users.String() + "contexts:\n" + contexts.String()
	p := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(p, []byte(kc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// With protected=yes the kubeconfig form protects every cluster the import
// wrote, the one it renamed (prod-2) as much as the others, through the
// cluster's own edit. The audit's finding 2 of the cut.
func TestKubeconfigFormProtectsEveryNameTheImportWrote(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "postgres", "add", "prod", "postgres://u@127.0.0.1:5/db")
	file := writeKubeconfigOf(t, "prod", "stage", "dev")
	names := runKubeconfigForm(t, formAnswers{"file": file, "protected": "yes"})
	slices.Sort(names)
	if want := []string{"dev", "prod-2", "stage"}; !slices.Equal(names, want) {
		t.Fatalf("the import returned %v, want %v", names, want)
	}
	for _, n := range names {
		if c := connOf(t, n); c == nil || !c.Protected {
			t.Errorf("%s is not protected: %+v", n, c)
		}
	}
	if c := connOf(t, "prod"); c == nil || c.Protected {
		t.Errorf("the form changed prod, which the import did not write: %+v", c)
	}
	for _, w := range kubeconfigAfter(formAnswers{"protected": "yes"}, names) {
		if c, _, err := newRoot(tcl).Find(w); err != nil || cmdPathOf(c) != "cluster kubernetes edit" {
			t.Errorf("protect step %v is not the cluster's edit: %v", w, err)
		}
	}
}

// A driver's hint names the entry's path with KIND or PROVIDER in place of
// the provider; fillHint puts in the target's own.
func TestDriverHintGetsTheTargetsPath(t *testing.T) {
	invHome(t)
	mustRun(t, "database", "postgres", "add", "pg", "postgres://app@10.0.0.5/app")
	mustRun(t, "queue", "kafka", "add", "orders", "kafka://10.0.0.8:9092?insecure=1")
	for _, c := range []struct{ target, hint, want string }{
		{"pg", "check the user (`komando database KIND show NAME`)", "`komando database postgres show pg`"},
		{"orders", "check it (`komando queue PROVIDER edit NAME --url URL`)", "`komando queue kafka edit orders --url URL`"},
		{"pg", "fix it (`komando TYPE PROVIDER edit NAME --via SERVER`)", "`komando database postgres edit pg --via SERVER`"},
	} {
		e := &out.Error{Hint: c.hint}
		fillHint(e, c.target)
		if !strings.Contains(e.Hint, c.want) {
			t.Errorf("%s: %q, want %s", c.target, e.Hint, c.want)
		}
	}
}

// The first screens point at the type paths: no conn group, which is gone.
func TestFirstScreenNamesTheTypePaths(t *testing.T) {
	invHome(t)
	for where, text := range map[string]string{"komando --help": rootLong, "komando alone": personHelp()} {
		if oldCommand.MatchString(text) || strings.Contains(text, "con"+"n add") || strings.Contains(text, " con"+"n ") {
			t.Errorf("%s names the conn group:\n%s", where, text)
		}
		if !strings.Contains(text, "database postgres add") {
			t.Errorf("%s does not name database postgres add:\n%s", where, text)
		}
	}
}

// Every provider's add lists the kinds it takes under add_kinds: an app
// builds its add form from it, and it is where the URL schemes of the old
// kinds list went.
func TestSchemaAddKindsOnEveryProviderAdd(t *testing.T) {
	seen := map[string]bool{}
	walk(newRoot(tcl), func(c *cobra.Command) {
		p := strings.Fields(cmdPathOf(c))
		if len(p) != 3 || p[2] != "add" || !slices.Contains(connTypes, p[0]) {
			return
		}
		kinds, flags := schemaAddKinds[connKindSchema](t, p...)
		for _, k := range kinds {
			seen[k.ID] = true
			d, ok := driver.Lookup(k.ID)
			if !ok || typeWord(d.Family) != p[0] || providerWord(d) != p[1] {
				t.Errorf("%s lists %s, which is not one of its kinds", strings.Join(p, " "), k.ID)
				continue
			}
			if !slices.Equal(k.URLSchemes, d.Schemes) || k.DisplayName == "" || k.URLExample == "" {
				t.Errorf("%s, %s: %+v", strings.Join(p, " "), k.ID, k)
			}
			for _, f := range kindFlags(k.Required, k.OneOf, k.Optional) {
				if !slices.Contains(flags, f) {
					t.Errorf("%s, %s lists --%s, which the command does not have", strings.Join(p, " "), k.ID, f)
				}
			}
			if need := k.ID == "k8s"; slices.Contains(k.Required, "credential") != need {
				t.Errorf("%s, %s: required %v", strings.Join(p, " "), k.ID, k.Required)
			}
		}
	})
	for _, k := range driver.Kinds() {
		if !seen[k.Name] {
			t.Errorf("no provider's add lists %s", k.Name)
		}
	}
}

// Every add form of the six conn types saves what it asks, protected when
// the person answers yes and open when no: its add line runs on the type
// path and the entry is in the list after (the audit's finding 2 of the cut:
// the database, cache, queue, storage and registry forms could not save
// while they ran the old add).
func TestEveryConnAddFormSaves(t *testing.T) {
	saved := map[string]map[string]bool{} // type -> protected answer -> saved
	for _, g := range formGroups(tcl) {
		if g.label == "Server" || g.label == "VPN" {
			continue
		}
		for _, k := range g.kinds {
			for _, protected := range []string{"yes", "no"} {
				invHome(t)
				st, err := loadState()
				if err != nil {
					t.Fatal(err)
				}
				sp := k.spec(tcl)
				a := formAnswers{}
				for _, q := range sp.qs {
					if q.visible(st, a) {
						a[q.key] = formSample(st, q, a)
					}
				}
				line := sp.build(st, a)[0]
				if line[0] == "host" || line[0] == "import" {
					continue // a server, a swarm manager, an import
				}
				if !slices.Contains(connTypes, line[0]) || len(line) < 5 {
					t.Errorf("%s/%s: `komando %s` is no add of a type (the URL does not parse?)", g.label, k.label, pickCommandLine(line))
					continue
				}
				if _, asked := a["protected"]; !asked {
					t.Errorf("%s/%s does not ask whether it is production", g.label, k.label)
					continue
				}
				a["protected"] = protected
				line = slices.DeleteFunc(slices.Clone(sp.build(st, a)[0]), func(w string) bool { return w == "--ask-password" })
				for i, w := range line[:len(line)-1] {
					switch w {
					case "--credential":
						saveSecrets(t, line[i+1])
					case "--via":
						mustRun(t, "host", "ssh", "add", line[i+1], "u@10.0.0.9")
					}
				}
				if _, e := cliRun(t, line...); e != nil {
					t.Errorf("%s/%s: `komando %s`: %s: %s", g.label, k.label, pickCommandLine(line), e.Code, e.Message)
					continue
				}
				c := connOf(t, line[3])
				if c == nil || !slices.Equal(entryWords(c), line[:2]) {
					t.Errorf("%s/%s: `komando %s` saved %+v", g.label, k.label, pickCommandLine(line), c)
					continue
				}
				if c.Protected != (protected == "yes") {
					t.Errorf("%s/%s, production %s: `komando %s` saved protected=%v", g.label, k.label, protected, pickCommandLine(line), c.Protected)
				}
				if saved[line[0]] == nil {
					saved[line[0]] = map[string]bool{}
				}
				saved[line[0]][protected] = true
			}
		}
	}
	for _, typ := range []string{"database", "cache", "queue", "storage", "registry"} { // a cluster comes in by import (TestKubeconfigFormProtectsEveryNameTheImportWrote)
		if !saved[typ]["yes"] || !saved[typ]["no"] {
			t.Errorf("no add form saved a %s both protected and open: %v", typ, saved[typ])
		}
	}
}

// A hint built from the kind word (host, conn, vpn) names the entry's own
// path, never the old noun.
func TestKindHintsNameTheEntrysPath(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.5")
	mustRun(t, "database", "postgres", "add", "pg", "postgres://app@10.0.0.5/app")
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{
		{"host", "web1", "komando host ssh edit web1"},
		{"conn", "pg", "komando database postgres edit pg"},
		{"conn", "gone", "komando TYPE PROVIDER edit gone"},
		{"vpn", "office", "komando vpn KIND edit office"},
	} {
		if got := entryVerbCmd(st, c[0], c[1], "edit"); got != c[2] {
			t.Errorf("%s %s: %q, want %q", c[0], c[1], got, c[2])
		}
	}
	e := wantCode(t, "CONN_EXISTS", "database", "postgres", "add", "pg", "postgres://app@10.0.0.6/app")
	if !strings.Contains(e.Hint, "`komando database postgres edit pg`") {
		t.Errorf("CONN_EXISTS hint %q", e.Hint)
	}
	e = wantCode(t, "NAME_TAKEN", "database", "postgres", "add", "web1", "postgres://app@10.0.0.6/app")
	if !strings.Contains(e.Hint, "`komando list web1`") {
		t.Errorf("NAME_TAKEN hint %q", e.Hint)
	}
}
