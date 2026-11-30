package cli

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// C-S04: an unknown short letter gets a did-you-mean: the habits of
// other tools first, then the long flags with that letter; never an
// approval flag.
func TestShorthandDidYouMean(t *testing.T) {
	invHome(t)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"docker", "exec", "web1", "api", "-it", "--", "sh"}, "`komando host ssh shell TARGET`"},
		{[]string{"cluster", "kubernetes", "exec", "k", "api", "-it", "--", "sh"}, "`komando cluster kubernetes shell NAME POD`"},
		{[]string{"host", "ssh", "exec", "web1", "-L", "8080:localhost:80", "--", "true"}, "`komando host ssh tunnel start TARGET -L SPEC`"},
		{[]string{"queue", "kafka", "topic", "list", "q1", "-j"}, ""},
	} {
		e := mainErr(t, c.args...)
		if e.Code != "USAGE" {
			if c.want != "" {
				t.Errorf("%v: %+v", c.args, e)
			}
			continue
		}
		if c.want != "" && !strings.Contains(e.Message, c.want) {
			t.Errorf("%v: %q, want %q in it", c.args, e.Message, c.want)
		}
		if strings.Contains(e.Message, "--yes") || strings.Contains(e.Message, "--allow-dangerous") || strings.Contains(e.Message, "--reveal") {
			t.Errorf("%v suggests an approval flag: %q", c.args, e.Message)
		}
	}
	c, _, _ := newRoot(treeCall()).Find([]string{"docker", "ps"})
	_ = c.ParseFlags(nil)
	if s := shorthandSuggest(c, "y", "-y"); s != "" {
		t.Errorf("-y on docker ps suggests %q", s)
	}
	if s := shorthandSuggest(c, "a", "-a"); s != "did you mean --all?" {
		t.Errorf("-a: %q", s)
	}
}

// TestStandardShorthands walks the tree and checks every short letter
// against the reserved table (docs/design/command-standard.md, S-5.14 and
// S-5.15): one meaning per letter within its scope, and none at all for
// the flags that must be typed in full.
func TestStandardShorthands(t *testing.T) {
	in := func(path string, list ...string) bool {
		return slices.Contains(list, strings.TrimPrefix(path, "komando "))
	}
	cluster := func(path string) bool { return strings.HasPrefix(path, "komando cluster ") }
	editOrAdd := func(path string) bool {
		n := path[strings.LastIndex(path, " ")+1:]
		return n == "add" || n == "edit" || n == "import"
	}
	logStreamers := []string{"logs", "docker logs"}
	// letter -> long flag -> where it may be (nil: everywhere)
	table := map[string]map[string]func(path string) bool{
		"o": {"output": nil}, "P": {"parallel": nil}, "y": {"yes": nil}, "h": {"help": nil},
		"v": {"version": func(p string) bool { return p == "komando" }},
		"a": {"all": func(p string) bool {
			return in(p, "docker ps", "docker prune", "guide")
		}},
		"A": {"all-namespaces": cluster},
		"c": {"container": nil, "cmd": func(p string) bool { return in(p, "host ssh exec", "host winrm exec") }},
		"C": {"dir": nil, "comment": func(p string) bool { return in(p, "credential key create") }},
		"e": {"env": nil},
		"f": {"follow": func(p string) bool { return in(p, logStreamers...) }, "file": func(p string) bool { return !in(p, logStreamers...) }},
		"g": {"group": editOrAdd},
		"l": {"selector": cluster},
		"n": {"namespace": cluster, "limit": func(p string) bool { return !cluster(p) && !in(p, "storage s3 object delete") }},
		"p": {"parents": func(p string) bool { return in(p, "copy") },
			"priority": func(p string) bool { return in(p, "logs", "docker logs") }},
		"r": {"recursive": nil}, "s": {"sudo": nil},
		"t": {"tag": editOrAdd},
		"u": {"unit": func(p string) bool { return in(p, "logs", "docker logs") }}, // the logs family
		"b": {"bits": func(p string) bool { return in(p, "credential key create") }},
		"D": {"dynamic": func(p string) bool { return in(p, "host ssh tunnel start") }},
		"L": {"local": func(p string) bool { return in(p, "host ssh tunnel start") }},
		"R": {"remote": func(p string) bool { return in(p, "host ssh tunnel start") }},
	}
	never := []string{"allow-dangerous", "reveal", "write", "dry-run", "port", "user", "label"}
	root := newRoot(tcl)
	check := func(path string, c *cobra.Command, f *pflag.Flag) {
		if f.Shorthand == "" {
			return
		}
		if slices.Contains(never, f.Name) {
			t.Errorf("%s --%s has -%s; it must be typed in full (S-5.15)", path, f.Name, f.Shorthand)
		}
		if f.Name == "all" && c != nil && !in(path, "docker prune") { // docker prune -a: docker's own
			if k, ok := kindOf(c); ok && k.Kind == "change" {
				t.Errorf("%s --all has -a on a change command (S-5.15)", path)
			}
		}
		longs, ok := table[f.Shorthand]
		if !ok {
			t.Errorf("%s --%s: -%s is not in the reserved table; add a row with the reference CLI first", path, f.Name, f.Shorthand)
			return
		}
		where, ok := longs[f.Name]
		if !ok {
			t.Errorf("%s --%s: -%s is reserved for another flag (%v)", path, f.Name, f.Shorthand, slices.Sorted(maps.Keys(longs)))
			return
		}
		if where != nil && !where(path) {
			t.Errorf("%s --%s: -%s is outside its scope here", path, f.Name, f.Shorthand)
		}
	}
	root.PersistentFlags().VisitAll(func(f *pflag.Flag) { check("komando", nil, f) })
	root.InitDefaultHelpFlag()
	root.InitDefaultVersionFlag()
	for _, c := range allCommands(root) {
		c.LocalFlags().VisitAll(func(f *pflag.Flag) { check(c.CommandPath(), c, f) })
	}
	// the parser's own -n in cluster is the namespace with the number check
	c, _, _ := root.Find([]string{"cluster", "kubernetes", "exec"})
	if f := c.Flags().ShorthandLookup("n"); f == nil || f.Value.Type() != "string" {
		t.Errorf("cluster kubernetes exec: the parser's -n is %+v", f)
	}
}
