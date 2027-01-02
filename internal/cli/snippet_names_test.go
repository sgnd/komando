package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/snippet"
)

// The names of the 15 built-in snippets and what each one is rated, pinned
// by name (a review finding). A new snippet, a renamed one or a
// changed tier fails here and is read on purpose.
var snippetTiers = map[string]capability.Tier{
	"facts": capability.Read, "facts-only": capability.Read,
	"svc-list": capability.Read, "svc-status": capability.Read,
	"docker-ps": capability.Read, "docker-images": capability.Read, "docker-stats": capability.Read, "docker-prune-preview": capability.Read,
	"logs": capability.Read, "docker-logs": capability.Read,
	"pkg-upgradable": capability.Read, "pkg-security": capability.Read, "pkg-security-refresh": capability.Change,
	"helm-list": capability.Read, "helm-release": capability.Read,
}

func TestSnippetTiersPinnedByName(t *testing.T) {
	var names []string
	for n := range snippetTiers {
		names = append(names, n)
	}
	got := slices.Clone(builtinSnippets.Names())
	slices.Sort(names)
	slices.Sort(got)
	if !slices.Equal(got, names) {
		t.Fatalf("the built-in snippets are %v, the pinned list is %v", got, names)
	}
	for n, tier := range snippetTiers {
		if b := production(n); b.Tier != tier {
			t.Errorf("%s is %v, pinned at %v", n, b.Tier, tier)
		}
	}
	// only the package security snippets run with sudo
	for _, b := range registered() {
		if want := strings.HasPrefix(b.Name, "pkg-security"); b.Sudo != want {
			t.Errorf("%s: sudo is %v, want %v", b.Name, b.Sudo, want)
		}
	}
}

// A built-in snippet name is never the name of a built-in recipe: exec
// reads the snippet first, so the recipe would be unreachable (finding O3).
func TestRecipeNamesAndSnippetNamesStayApart(t *testing.T) {
	for _, n := range builtinSnippets.Names() {
		if builtinRecipe(n) != nil {
			t.Errorf("%q is a built-in recipe and a built-in snippet", n)
		}
	}
}

// What a Read snippet's text does, not only what it replaces is rated:
// a package index call that refreshes when it may is a change (finding O4).
func TestNotWeakerSeesTheTextsRealEffect(t *testing.T) {
	for _, b := range registered() {
		if why := notWeaker(b); why != "" {
			t.Errorf("%s %s", b.Name, why)
		}
	}
	for _, c := range []struct{ name, was, now string }{
		{"pkg-upgradable", "-q -C check-update", "-q check-update"},
		{"pkg-upgradable", "--no-refresh list-updates", "list-updates"},
		{"pkg-security", "-q $CC check-update", "-q check-update"},
		{"pkg-security", "-q $CC updateinfo", "-q updateinfo"},
		{"pkg-security", "-q $ZN list-patches", "-q list-patches"},
		{"pkg-security", "-q $ZN list-updates", "-q list-updates"},
	} {
		b := production(c.name)
		text := b.Text[snippet.Unix]
		if !strings.Contains(text, c.was) {
			t.Errorf("%s: the text has no %q any more; update this test", c.name, c.was)
			continue
		}
		b.Text = map[snippet.Family]string{snippet.Unix: strings.ReplaceAll(text, c.was, c.now)}
		if notWeaker(b) == "" {
			t.Errorf("%s: a Read text with %q instead of %q passed", c.name, c.now, c.was)
		}
	}
}

// A recipe saved under the name of a built-in snippet before it was a
// built-in does not run silently as the built-in (finding O1): exec
// refuses with the way out, and show shows what runs.
func TestSavedRecipeWithABuiltinSnippetName(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web", "root@127.0.0.1", "--port", "2")
	was := snippetsOn
	snippetsOn = false // the name was free when this one was saved
	mustRun(t, "snippet", "create", "logs", "journalctl -n 5", "--read-only")
	snippetsOn = was
	e := wantCode(t, "SNIPPET_NAME_CONFLICT", "snippet", "exec", "logs", "web", "--var", "unit=nginx")
	for _, want := range []string{"snippet create", "snippet remove logs"} {
		if !strings.Contains(e.Hint, want) {
			t.Errorf("the hint %q does not name %q", e.Hint, want)
		}
	}
	d := mustRun(t, "snippet", "show", "logs")
	rows, _ := d["recipes"].([]any)
	if len(rows) != 1 {
		t.Fatalf("show: %v", d)
	}
	row, _ := rows[0].(map[string]any)
	if row["builtin"] != true || strings.Contains(row["command"].(string), "journalctl -n 5") || !strings.Contains(row["command"].(string), "journalctl") {
		t.Errorf("show logs does not show the built-in snippet: %v", row)
	}
	// the saved one can still be removed, which is the way out the hint names
	mustRun(t, "snippet", "remove", "logs")
	if _, e := invRun(t, "snippet", "exec", "logs", "web", "--var", "unit=nginx"); e != nil && e.Code == "SNIPPET_NAME_CONFLICT" {
		t.Errorf("after the remove, exec still says %v", e)
	}
}

// The real-effect check judges each call, not each line: a line whose first
// call reads the cache and whose second does not is caught (C721 T1).
func TestNotWeakerJudgesEachCall(t *testing.T) {
	b := production("pkg-security")
	text := b.Text[snippet.Unix]
	const was, now = "|| $PM -q $CC updateinfo", "|| $PM -q updateinfo"
	if strings.Count(text, was) != 1 {
		t.Fatalf("the text has %d of %q; update this test", strings.Count(text, was), was)
	}
	b.Text = map[snippet.Family]string{snippet.Unix: strings.Replace(text, was, now, 1)}
	if notWeaker(b) == "" {
		t.Errorf("a Read text whose second updateinfo call refreshes passed")
	}
	for text, refreshes := range map[string]bool{
		"dnf -q -C check-update; dnf -q check-update":               true,
		"dnf -q -C check-update && dnf -q updateinfo":               true,
		"zypper -n --no-refresh list-updates | zypper list-patches": true,
		"dnf -q -C check-update && dnf -q -C updateinfo":            false,
		"zypper -n --no-refresh list-updates | grep -c v":           false,
	} {
		if got := listsWithoutTheCache(text) != ""; got != refreshes {
			t.Errorf("%q: refreshes %v, want %v", text, got, refreshes)
		}
	}
}

// `snippet exec TARGET NAME` says the order is the other way round, for a
// built-in snippet too; a word that names no snippet gets no such hint.
func TestSnippetExecSwappedArgumentsHint(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web1", "root@10.0.0.5")
	const order = "the snippet name goes first, then the target: `komando snippet exec "
	for _, name := range []string{"logs", "disk"} { // a built-in snippet, a built-in recipe
		e := mainErr(t, "snippet", "exec", "web1", name)
		if want := order + name + " web1`"; e.Hint != want {
			t.Errorf("snippet exec web1 %s: hint %q, want %q", name, e.Hint, want)
		}
	}
	if e := mainErr(t, "snippet", "exec", "web1", "no-such-snippet"); strings.Contains(e.Hint, order) {
		t.Errorf("an unknown name gets the swap hint: %q", e.Hint)
	}
}
