package cli

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// `komando import --help` names each source's usual file, and only when it
// has one.
func TestImportHelpNamesDefaults(t *testing.T) {
	long := importCmd().Long
	for _, s := range importSources {
		line := ""
		for _, l := range strings.Split(long, "\n") {
			if strings.HasPrefix(l, "  "+s.Name+" ") {
				line = l
			}
		}
		if has := strings.Contains(line, "(default "); has != (s.Default != "") || s.Default != "" && !strings.HasSuffix(line, "(default "+s.Default+")") {
			t.Errorf("%s: %q", s.Name, line)
		}
	}
}

// homeIn makes dir the home ~ stands for, on every system.
func homeIn(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

// Without a file, an import reads its source's usual file; for kubeconfig
// KUBECONFIG names it, as for kubectl, and for no other source.
func TestImportDefaultFile(t *testing.T) {
	invHome(t)
	home := t.TempDir()
	homeIn(t, home)
	if err := os.WriteFile(filepath.Join(home, ".pgpass"), []byte("db.example.com:5432:shop:app:pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kube := filepath.Join(t.TempDir(), "kube-from-env")
	t.Setenv("KUBECONFIG", kube)
	if d := mustRun(t, "import", "pgpass", "--dry-run"); asJSON(d["conns"]) != `["shop"]` {
		t.Errorf("pgpass: %v", d)
	}
	if e := wantCode(t, "FILE_NOT_FOUND", "import", "kubeconfig", "--dry-run"); !strings.Contains(e.Message, kube) {
		t.Errorf("kubeconfig read %+v, want %s", e, kube)
	}
}

// A CSV is the user's own list: one server komando refuses stops the
// whole file, and nothing comes in.
func TestImportStrictStopsWhole(t *testing.T) {
	invHome(t)
	e := wantCode(t, "USAGE", "import", "csv", writeTemp(t, "servers.csv", "name,address,via\nweb,10.0.0.5,\nweb2,10.0.0.6,nobastion\n"))
	if !strings.Contains(e.Message, "1 server cannot be added: web2: ") || !strings.Contains(e.Message, "nothing was imported") {
		t.Errorf("%+v", e)
	}
	if st := storedState(t); len(st.Hosts) != 0 {
		t.Errorf("imported %v", slices.Sorted(maps.Keys(st.Hosts)))
	}
}

// A refused server makes the import fail (exit 1, IMPORT_INCOMPLETE), the
// rest still in; a dry run says it would, and writes nothing. An import
// that refuses nothing ends well, its lists never null.
func TestImportIncomplete(t *testing.T) {
	bad := exportOf(t, `"hosts":[{"name":"web","address":"10.0.0.5"},{"name":"aws","address":"10.0.0.6"}]`)
	good := exportOf(t, `"hosts":[{"name":"web","address":"10.0.0.5"}]`)
	for _, c := range []struct {
		name, file string
		dry        bool
		msg        string // "" no error
	}{
		{"refused", bad, false, "1 server was not imported (see skipped)"},
		{"refused, dry run", bad, true, "1 server would not be imported (see skipped)"},
		{"clean", good, false, ""},
		{"clean, dry run", good, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			invHome(t)
			args := []string{"import", "komando", c.file}
			if c.dry {
				setGate(tcl, true, gateDryRun)
				args = append(args, "--dry-run")
			}
			d, e := invRun(t, args...)
			switch {
			case c.msg == "" && e != nil:
				t.Fatalf("%+v", e)
			case c.msg != "" && (e == nil || e.Code != "IMPORT_INCOMPLETE" || e.Exit != 1 || e.Message != c.msg):
				t.Fatalf("%+v, want %q", e, c.msg)
			}
			if asJSON(d["not_imported"]) != "[]" || asJSON(d["hosts"]) != `["web"]` {
				t.Errorf("%v", d)
			}
			if stored := storedState(t).Hosts["web"] != nil; stored == c.dry {
				t.Errorf("stored %v on a dry run %v", stored, c.dry)
			}
		})
	}
}

// What a whole export brings besides servers comes in: its VPNs and its
// new deny rules, each rule once; an empty, invalid or repeated rule is
// left out (an empty one would match every command).
func TestImportDenyRules(t *testing.T) {
	invHome(t)
	if err := store.Update(tcl.storeWrite(), func(s *store.State) error {
		s.Settings.ExtraDenyPattern = []string{"known"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	d := mustRun(t, "import", "komando", exportOf(t, `"deny_rules":["rm -rf /srv","",  "  ","(","known","rm -rf /srv"]`,
		`"vpns":[{"name":"office","kind":"ikev2","server":"vpn.example.com","user":"alice"}]`))
	if asJSON(d["deny_rules_added"]) != `["rm -rf /srv"]` || asJSON(d["vpns"]) != `["office"]` {
		t.Fatalf("%v", d)
	}
	st := storedState(t)
	if !slices.Equal(st.Settings.ExtraDenyPattern, []string{"known", "rm -rf /srv"}) || st.Vpns["office"] == nil {
		t.Errorf("deny rules %q, vpns %v", st.Settings.ExtraDenyPattern, st.Vpns)
	}
	rules, _ := importRulesAndSettings(&store.State{}, &importPlan{DenyRules: []string{"a", "a", "", "("}})
	if !slices.Equal(rules, []string{"a"}) {
		t.Errorf("rules %q", rules)
	}
}

// A conn or VPN whose name komando refuses is left out with why.
func TestImportRefusesEntryNames(t *testing.T) {
	invHome(t)
	d := mustRun(t, "import", "komando", exportOf(t, `"conns":[{"name":"aws","kind":"postgres","url":"postgres://app@db.example.com/shop"}]`,
		`"vpns":[{"name":"gcp","kind":"ikev2","server":"vpn.example.com","user":"alice"}]`))
	if r := skipReason(d, "aws"); !strings.Contains(r, "`komando login aws` is the cloud login") {
		t.Errorf("conn: %q", r)
	}
	if r := skipReason(d, "gcp"); !strings.Contains(r, "`komando login gcp` is the cloud login") {
		t.Errorf("vpn: %q", r)
	}
	if asJSON(d["conns"]) != "[]" || asJSON(d["vpns"]) != "[]" {
		t.Errorf("%v", d)
	}
}

// An import says which of its names replace an entry that was there, and
// what to test next: after a real import, not after a dry run. A conn
// whose password came with it gets no note on setting one.
func TestImportReplacedAndNext(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "web", "u@10.0.0.5")
	file := exportOf(t, `"hosts":[{"name":"web","address":"10.0.0.7","user":"u"},{"name":"new","address":"10.0.0.8","user":"u"}]`)
	setGate(tcl, true, gateDryRun)
	tcl.nextNow = nil
	d := mustRun(t, "import", "komando", file, "--overwrite", "--dry-run")
	if asJSON(d["replaced"]) != `["web"]` || d["next"] != "komando test web,new" || tcl.nextNow != nil {
		t.Errorf("dry run: %v, next said %q", d, tcl.nextNow)
	}
	d = mustRun(t, "import", "komando", file, "--overwrite")
	if asJSON(d["replaced"]) != `["web"]` || !slices.Equal(tcl.nextNow, []string{"komando test web,new"}) {
		t.Errorf("real: %v, next said %q", d, tcl.nextNow)
	}
	d = mustRun(t, "import", "env", writeTemp(t, ".env", "DATABASE_URL=postgres://app:pw@db.example.com/shop\n"))
	if asJSON(d["conns"]) != `["database"]` || strings.Contains(asJSON(d), "set its password") {
		t.Errorf("env: %v", d)
	}
}

// The text of an import: what was (or would be) added, replaced and
// stored, the settings it left, what it skipped, its notes, and what it
// did not import.
func TestImportText(t *testing.T) {
	r := importResult{File: "f.json", Hosts: []string{"web"}, Conns: []string{"shop"}, Vpns: []string{"office"}, Recipes: []string{"disk2"},
		Keys: []string{"deploy"}, Secrets: []string{"shop-pass"}, Replaced: []string{"web"}, DenyRules: []string{"rm -rf"},
		SettingsDiffer: []settingDiffers{{"audit", "off", "on", "komando config set audit off"}},
		Skipped:        []importSkip{{"aws", "a cloud name"}}, Notes: []string{"shop: a note"},
		NotFound: []string{"web: about web", "ftp: not SFTP"}, aboutAdded: []string{"web: about web"}}
	want := `servers added: web
conns added: shop
VPNs added: office
recipes added: disk2
keys added: deploy
logins stored in the vault: shop-pass
of these replaced (the old settings are gone; a protected one stays protected): web
deny rules added: rm -rf
setting audit is off in the file, on here (not changed; ` + "`komando config set audit off`" + ` sets it)
skipped aws: a cloud name
shop: a note
web: about web
not imported: ftp: not SFTP
`
	if got := r.Text(); got != want {
		t.Errorf("text:\n%s\nwant:\n%s", got, want)
	}
	r.dryRun = true
	for _, w := range []string{"servers would add: web\n", "logins it would store in the vault: shop-pass\n", "of these it would replace: web\n", "deny rules would add: rm -rf\n"} {
		if !strings.Contains(r.Text(), w) {
			t.Errorf("dry run text lacks %q:\n%s", w, r.Text())
		}
	}
	if got := (importResult{File: "f.json", NotFound: []string{"x"}}).Text(); got != "nothing to import from f.json\nnot imported: x\n" {
		t.Errorf("empty: %q", got)
	}
	for _, c := range []struct {
		names, groups []string
		want          string
	}{
		{nil, []string{"g"}, ""},
		{[]string{"a"}, []string{"shop", "x"}, "komando test @shop"},
		{[]string{"a", "b"}, nil, "komando test a,b"},
		{[]string{"a", "b", "c", "d", "e", "f"}, nil, "komando test all"},
	} {
		if got := importNext(c.names, c.groups); got != c.want {
			t.Errorf("importNext(%v, %v) = %q, want %q", c.names, c.groups, got, c.want)
		}
	}
}

// A refused server makes an import incomplete, a real one and a preview
// each in their own words; none refused, no error.
func TestImportIncompleteWords(t *testing.T) {
	setGate(tcl, false, gateDryRun)
	if importIncomplete(tcl, 0) != nil {
		t.Error("nothing refused")
	}
	for _, c := range []struct {
		dry  bool
		n    int
		want string
	}{
		{false, 1, "1 server was not imported (see skipped)"},
		{false, 2, "2 servers were not imported (see skipped)"},
		{true, 2, "2 servers would not be imported (see skipped)"},
	} {
		setGate(tcl, c.dry, gateDryRun)
		if e := toErr(importIncomplete(tcl, c.n)); e == nil || e.Message != c.want {
			t.Errorf("dry %v, %d: %+v", c.dry, c.n, e)
		}
	}
	setGate(tcl, false, gateDryRun)
}

// A renamed conn takes the first free name, and its password moves with it.
func TestImportRenameTakesFirstFreeName(t *testing.T) {
	st := &store.State{Hosts: map[string]*store.Host{"shop-3": {Name: "shop-3"}}, Conns: map[string]*store.Conn{"shop": {Name: "shop"}},
		Vpns: map[string]*store.Vpn{}}
	plan := newPlan()
	plan.Secrets["shop-pass"] = "pw"
	c := &store.Conn{Name: "shop", PasswordRef: "credential:shop-pass"}
	renameImported(st, plan, c)
	if c.Name != "shop-2" || c.PasswordRef != "credential:shop-2-pass" || plan.Secrets["shop-2-pass"] != "pw" {
		t.Errorf("%+v %v", c, plan.Secrets)
	}
}

// A name made from a file's parts drops the empty ones, and is never empty
// or `all` (the selector of every server).
func TestImportNames(t *testing.T) {
	p := newPlan()
	for _, c := range []struct {
		parts []string
		want  string
	}{
		{[]string{"", "db"}, "db"},
		{[]string{"--", "Shop", "eu.1"}, "shop-eu.1"},
		{[]string{"all"}, "imported"},
		{[]string{"ALL"}, "imported"},
		{[]string{"!!"}, "imported"},
	} {
		if got := p.name(c.parts...); got != c.want {
			t.Errorf("name(%q) = %q, want %q", c.parts, got, c.want)
		}
	}
}

// .pgpass: a line without five fields is named in a note.
func TestImportPgpassFields(t *testing.T) {
	p, err := importPgpass(tcl, writeTemp(t, "pgpass", "a:5432:db:u:pw:extra\nshort:5432\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Conns) != 0 || !slices.Equal(p.Notes, []string{"line 1: expected host:port:database:user:password", "line 2: expected host:port:database:user:password"}) {
		t.Errorf("conns %+v notes %q", p.Conns, p.Notes)
	}
}

// my.cnf: a section named twice is one; only client and mysql sections
// with a user or a host count; host and port default to localhost:3306;
// no password, no secret.
func TestImportMycnfSections(t *testing.T) {
	p, err := importMycnf(tcl, writeTemp(t, "my.cnf", "[client]\nuser=root\n[mysqld]\nuser=mysql\nhost=dbd\n[client]\nhost=db\nport=3307\n[client_ro]\npassword=onlypw\n[client_local]\nuser=me\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range p.Conns {
		got[c.Name] = c.URL + " " + c.PasswordRef
	}
	if want := map[string]string{"mysql": "mysql://root@db:3307/ ", "local": "mysql://me@localhost:3306/ "}; len(got) != 2 || got["mysql"] != want["mysql"] || got["local"] != want["local"] {
		t.Errorf("conns %v, want %v", got, want)
	}
	if len(p.Secrets) != 0 {
		t.Errorf("secrets %d", len(p.Secrets))
	}
}

// A URL that komando's drivers refuse is named in a note, not added.
func TestImportEnvRefusedURL(t *testing.T) {
	p, err := importEnv(tcl, writeTemp(t, ".env", "CACHE_URL=redis://app:pw@cache:6379/main\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Conns) != 0 || len(p.Secrets) != 0 || len(p.Notes) != 1 || !strings.HasPrefix(p.Notes[0], "CACHE_URL: ") || strings.Contains(p.Notes[0], "not a URL") {
		t.Errorf("conns %+v secrets %d notes %q", p.Conns, len(p.Secrets), p.Notes)
	}
}

// A file the reader cannot or may not read is a refusal, never a plan with
// nothing in it: a missing file says so, and an AI agent pointed at
// komando's own folder is stopped with SENSITIVE_FILE.
func TestImportSourceReadersRefuseUnreadable(t *testing.T) {
	for _, imp := range []struct {
		name  string
		run   func(*call, string) (*importPlan, error)
		agent bool // reads through readImportFile
	}{
		{"ssh-config", importSSHConfig, false},
		{"pgpass", importPgpass, true},
		{"mycnf", importMycnf, true},
		{"env", importEnv, true},
		{"filezilla", importFileZilla, true},
		{"rclone", importRclone, true},
		{"dbeaver", importDBeaver, true},
		{"aws", importAWS, true},
	} {
		t.Run(imp.name+"/missing", func(t *testing.T) {
			invHome(t)
			if p, err := imp.run(tcl, filepath.Join(t.TempDir(), "gone")); err == nil || p != nil {
				t.Fatalf("a missing file gave a plan: %+v %v", p, err)
			}
		})
		if !imp.agent {
			continue
		}
		t.Run(imp.name+"/agent", func(t *testing.T) {
			invHome(t)
			own := filepath.Join(os.Getenv("KOMANDO_HOME"), "export")
			if err := os.WriteFile(own, []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			setCallerEnv(t, "CLAUDECODE", "1")
			p, err := imp.run(tcl, own)
			if err == nil || p != nil || toErr(err).Code != "SENSITIVE_FILE" {
				t.Fatalf("an agent's import of komando's own folder: %+v %v", p, err)
			}
		})
	}
}
