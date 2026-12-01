package cli

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/store"
)

// The forms follow the v2.7 tree: the path a person chose (host ssh add,
// database postgres add) already says the type and the provider, so no
// question and no choice asks for it again or names a sibling provider.

func addSpecOf(t *testing.T, key string) formSpec {
	t.Helper()
	cmd := cmdByKey(newRoot(tcl), key)
	if cmd == nil || !formAddCmd(cmd) {
		t.Fatalf("%s: no add form", key)
	}
	gs := formAddGroups(cmd)
	if len(gs) != 1 || len(gs[0].kinds) != 1 {
		t.Fatalf("%s: want one group with one kind, got %d groups", key, len(gs))
	}
	return gs[0].kinds[0].spec(tcl)
}

func questionKeys(sp formSpec) []string {
	var ks []string
	for _, q := range sp.qs {
		ks = append(ks, q.key)
	}
	return ks
}

// `host ssh add` asks what the server runs: Linux, or Windows over OpenSSH.
// It never offers WinRM and never asks how komando reaches it.
func TestHostSSHAddOffersNoWinRM(t *testing.T) {
	invHome(t)
	sp := addSpecOf(t, "host ssh add")
	keys := questionKeys(sp)
	for _, bad := range []string{"transport", "winrmtls", "winrmport"} {
		if slices.Contains(keys, bad) {
			t.Errorf("host ssh add asks %q", bad)
		}
	}
	var os *formQ
	for i := range sp.qs {
		if sp.qs[i].key == "os" {
			os = &sp.qs[i]
		}
	}
	if os == nil {
		t.Fatalf("host ssh add has no system question: %v", keys)
	}
	var vals []string
	for _, r := range os.choices(nil, formAnswers{}) {
		vals = append(vals, r.value)
		if strings.Contains(strings.ToLower(r.label+" "+r.detail), "winrm") {
			t.Errorf("choice %q names WinRM: %q", r.label, r.detail)
		}
		// the question is needed (Windows runs PowerShell): the row says why
		if r.value == "windows" && !strings.Contains(r.detail, "OpenSSH") || r.value == "windows" && !strings.Contains(r.detail, "PowerShell") {
			t.Errorf("the Windows row %q does not say OpenSSH and PowerShell", r.detail)
		}
	}
	if !slices.Equal(vals, []string{"linux", "windows"}) {
		t.Errorf("system choices = %v, want linux and windows", vals)
	}
	got := formBuild(nil, sp, formAnswers{"name": "w1", "address": "10.0.0.5", "user": "Administrator", "os": "windows", "port": "22", "login": "password", "protected": "no"})
	want := []string{"host", "ssh", "add", "w1", "Administrator@10.0.0.5", "--os", "windows", "--ask-password"}
	if !slices.Equal(got[0], want) {
		t.Errorf("built %v, want %v", got[0], want)
	}
}

// `host winrm add` goes straight to the WinRM questions: no system
// question, no connection question.
func TestHostWinRMAddGoesStraightToWinRM(t *testing.T) {
	invHome(t)
	sp := addSpecOf(t, "host winrm add")
	keys := questionKeys(sp)
	for _, bad := range []string{"os", "transport", "port", "login", "identity", "key", "code"} {
		if slices.Contains(keys, bad) {
			t.Errorf("host winrm add asks %q", bad)
		}
	}
	for _, want := range []string{"name", "address", "user", "winrmtls", "winrmport"} {
		if !slices.Contains(keys, want) {
			t.Errorf("host winrm add does not ask %q: %v", want, keys)
		}
	}
	a := formAnswers{"name": "w1", "address": "10.0.0.5", "user": "Administrator", "winrmtls": "", "winrmport": "5986", "protected": "no"}
	got := formBuild(nil, sp, a)
	if want := []string{"host", "winrm", "add", "w1", "winrm://Administrator@10.0.0.5", "--ask-password"}; !slices.Equal(got[0], want) {
		t.Errorf("built %v, want %v", got[0], want)
	}
	var user *formQ
	for i := range sp.qs {
		if sp.qs[i].key == "user" {
			user = &sp.qs[i]
		}
	}
	if d := formDefault(nil, *user, formAnswers{}); d != "Administrator" {
		t.Errorf("user default %q, want Administrator", d)
	}
}

// What each provider is called in a sentence, besides its word in the
// tree. A text under one provider names none of its siblings.
var providerNames = map[string][]string{
	"postgres": {"postgresql"}, "sqlserver": {"sql server"}, "mongodb": {"mongo"}, "bigquery": {"big query"},
	"pubsub": {"pub/sub"}, "gcs": {"google cloud storage"}, "azblob": {"azure blob"},
	"kubernetes": {"k8s"}, "openshift": {"oc"}, "pulse": {"ivanti"}, "fortinet": {"forticlient"},
	"anyconnect": {"cisco anyconnect"}, "globalprotect": {"global protect"}, "rabbitmq": {"rabbit"},
	// a SOCKS proxy is called a proxy; L2TP is L2TP/IPsec; an HTTP proxy is the other provider's word
	"socks": {"socks proxy", "proxy"}, "l2tp": {"l2tp/ipsec", "ipsec"}, "proxy": {"http proxy"},
}

// siblingWords are the words of the other providers of a type, from the
// table (planned ones too).
func siblingWords(typ, provider string) []string {
	var ws []string
	seen := map[string]bool{provider: true}
	for _, l := range allLeaves {
		p := l.Key.Provider
		if l.Key.Type != typ || p == "" || seen[p] {
			continue
		}
		seen[p] = true
		ws = append(ws, p)
		ws = append(ws, providerNames[p]...)
	}
	// a provider that is another's own product name is not a sibling word
	return slices.DeleteFunc(ws, func(w string) bool { return slices.Contains(providerNames[provider], w) || w == provider })
}

// questionTexts is every text a person is shown for a command's questions
// and the lines after it: questions, labels, helps, examples, choices.
func questionTexts(cmd *cobra.Command) []string {
	h, _ := hintOf(commandKey(cmd))
	st := &store.State{}
	var ts []string
	add := func(s ...string) {
		for _, x := range s {
			if x != "" {
				ts = append(ts, x)
			}
		}
	}
	addSpec := func(sp formSpec) {
		add(sp.title)
		for _, q := range sp.qs {
			add(q.label, q.ask, q.help, q.example)
			if q.choices != nil {
				for _, r := range q.choices(st, formAnswers{}) {
					add(r.label, r.detail, r.value)
				}
			}
		}
	}
	add(h.next...)
	if h.form != nil {
		for _, g := range h.form(callOf(cmd)) {
			if len(g.kinds) > 1 { // the kind list is shown only when there is a choice
				add(g.ask)
			}
			for _, k := range g.kinds {
				if len(g.kinds) > 1 {
					add(k.label, k.detail)
				}
				addSpec(k.spec(tcl))
			}
		}
		return ts
	}
	addSpec(formCmdSpec(cmd))
	return ts
}

func wordRe(w string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)(^|[^a-z0-9])` + regexp.QuoteMeta(w) + `($|[^a-z0-9])`)
}

func walkFormLeaves(c *cobra.Command, f func(*cobra.Command)) {
	for _, s := range c.Commands() {
		if s.Runnable() && len(s.Commands()) == 0 {
			f(s)
		}
		walkFormLeaves(s, f)
	}
}

// Under a provider chosen by the path, no question, help or choice names
// another provider of the same type.
func TestFormsNameNoSiblingProvider(t *testing.T) {
	invHome(t)
	root := newRoot(tcl)
	typed := map[string]bool{}
	for _, l := range allLeaves {
		typed[l.Key.Type] = true
	}
	n := 0
	walkFormLeaves(root, func(cmd *cobra.Command) {
		w := strings.Fields(commandKey(cmd))
		if len(w) < 3 || !typed[w[0]] || !slices.Contains(scopedTypes, w[0]) {
			return
		}
		typ, prov := w[0], w[1]
		sibs := siblingWords(typ, prov)
		if len(sibs) == 0 {
			return
		}
		n++
		for _, text := range questionTexts(cmd) {
			for _, s := range sibs {
				if wordRe(s).MatchString(text) {
					t.Errorf("%s: names its sibling %q in %q", commandKey(cmd), s, text)
				}
			}
		}
	})
	if n < 100 {
		t.Fatalf("walked only %d leaves", n)
	}
}

// removedWords are the first words of commands the v2.7 tree does not
// have (spec section 1, "Gone from the CLI"; fs, pkg, docker and logs
// leave in v0.19.0).
//
// login and logout are not here: the cloud commands that replace them are
// not built yet, so the texts that name `komando login aws` stay until they are.
var removedWords = []string{"conn", "db", "key", "secret", "recipe", "guide", "cert", "rename",
	"job", "cron", "docker", "fs", "svc", "pkg", "user", "net", "logs", "facts", "reboot", "tunnel", "cp", "upload", "download", "sync"}

var komandoCmdWord = regexp.MustCompile("komando ([a-z][a-z-]*)")

// A form's text, in a command of the v2.7 tree, names only commands of
// that tree: no `komando fs`, `komando pkg`, `komando docker`, `komando
// logs`, and no Next: line that starts with one.
func TestFormsNameOnlyTreeCommands(t *testing.T) {
	invHome(t)
	for kind, lines := range itemCommands {
		for _, l := range lines {
			if f := strings.Fields(l); slices.Contains(removedWords, f[0]) {
				t.Errorf("itemCommands[%q]: %q starts a command that leaves", kind, l)
			}
		}
	}
	root := newRoot(tcl)
	walkFormLeaves(root, func(cmd *cobra.Command) {
		key := commandKey(cmd)
		if slices.Contains(removedWords, strings.Fields(key)[0]) {
			return // a command that leaves names itself
		}
		h, _ := hintOf(key)
		for _, nx := range h.next {
			if f := strings.Fields(nx); len(f) > 0 && slices.Contains(removedWords, f[0]) {
				t.Errorf("%s: Next: line %q starts a command that leaves", key, nx)
			}
		}
		for _, text := range questionTexts(cmd) {
			// "the user komando logs in as" is a sentence, not the command
			for _, m := range komandoCmdWord.FindAllStringSubmatch(strings.ReplaceAll(text, "komando logs in", ""), -1) {
				if slices.Contains(removedWords, m[1]) {
					t.Errorf("%s: %q names `komando %s`, which the tree does not have", key, text, m[1])
				}
			}
		}
	})
}

// A list under a provider offers that provider's own entries: a PostgreSQL
// database is not offered to `database mysql query`, an SSH server not to
// `host winrm exec`. Groups and "all" stay.
func TestPickListsKeepToTheProvidersOwnEntries(t *testing.T) {
	invHome(t)
	st := &store.State{
		Hosts: map[string]*store.Host{
			"lin1": {Name: "lin1", Address: "10.0.0.1", User: "root"},
			"win1": {Name: "win1", Address: "10.0.0.2", User: "Administrator", Transport: store.TransportWinRM},
		},
		Conns: map[string]*store.Conn{
			"pg":  {Name: "pg", Kind: "postgres", URL: "postgres://app@10.0.0.5/shop"},
			"my":  {Name: "my", Kind: "mysql", URL: "mysql://app@10.0.0.6/shop"},
			"rds": {Name: "rds", Kind: "redis", URL: "redis://10.0.0.7:6379"},
		},
	}
	root := newRoot(tcl)
	names := func(key string) []string {
		cmd := cmdByKey(root, key)
		if cmd == nil {
			t.Fatalf("%s: no such command", key)
		}
		sp := formCmdSpec(cmd)
		var out []string
		for _, r := range sp.qs[0].choices(st, formAnswers{}) {
			out = append(out, r.value)
		}
		return out
	}
	for key, want := range map[string][]string{
		"database mysql query":    {"my"},
		"database postgres query": {"pg"},
		"cache redis raw":         {"rds"},
	} {
		if got := names(key); !slices.Equal(got, want) {
			t.Errorf("%s offers %v, want %v", key, got, want)
		}
	}
	if got := names("host winrm exec"); !slices.Equal(got, []string{"win1", "all"}) {
		t.Errorf("host winrm exec offers %v, want win1 and all", got)
	}
	if got := names("host ssh exec"); !slices.Equal(got, []string{"lin1", "all"}) {
		t.Errorf("host ssh exec offers %v, want lin1 and all", got)
	}
}
