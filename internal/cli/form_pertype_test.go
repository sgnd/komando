package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// perTypeAdds are the add commands of the conn types that are built.
func perTypeAdds(t *testing.T) []capability.Key {
	t.Helper()
	var keys []capability.Key
	for _, l := range capability.All() {
		if l.State == capability.Built && l.Key.Verb == "add" && l.Key.Area == "" && slices.Contains(connTypes, l.Key.Type) {
			keys = append(keys, l.Key)
		}
	}
	if len(keys) == 0 {
		t.Fatal("no per-type add in the table")
	}
	return keys
}

// Every per-type add typed alone at a terminal asks its provider's own
// questions: one group, with the form of that kind only.
func TestPerTypeAddOpensItsForm(t *testing.T) {
	root := newRoot(tcl)
	for _, k := range perTypeAdds(t) {
		cmd := cmdByKey(root, k.String())
		if cmd == nil {
			t.Errorf("%s: not a command", k)
			continue
		}
		if !formAddCmd(cmd) {
			t.Errorf("%s: typed alone it asks no form", k)
			continue
		}
		// a registry has one add for every login a registry takes
		if gs := formAddGroups(cmd); len(gs) != 1 || len(gs[0].kinds) == 0 || (len(gs[0].kinds) != 1 && k.Type != "registry") {
			t.Errorf("%s: %d groups, want one group with the form of its kind", k, len(gs))
		}
	}
}

// `komando database postgres add` alone asks the PostgreSQL questions, the
// name first, not the bare NAME of the command.
func TestPerTypeAddAsksTheKindQuestions(t *testing.T) {
	invHome(t)
	saved := promptable
	promptable = func(*call, string) bool { return true }
	defer func() { promptable = saved }()
	drawn := promptFake(t) // Ctrl-C at the first question
	if _, err := promptFill(tcl, []string{"database", "postgres", "add"}); err == nil {
		t.Fatalf("a bare add ran\n%s", drawn)
	}
	if !strings.Contains(drawn.String(), "Name, like app-db: ") || strings.Contains(drawn.String(), "NAME: ") {
		t.Errorf("not the PostgreSQL form:\n%s", drawn)
	}
}

// formSampleLines builds the lines of one kind's form from sample answers.
func formSampleLines(st *store.State, sp formSpec) [][]string {
	a := formAnswers{}
	for _, q := range sp.qs {
		if q.visible(st, a) {
			a[q.key] = formSample(st, q, a)
		}
	}
	return sp.build(st, a)
}

// What an add form builds is the add of the URL's own type and provider,
// never the conn group, and the URL is that provider's.
func TestFormAddBuildsThePerTypePath(t *testing.T) {
	st := &store.State{Hosts: map[string]*store.Host{}}
	for _, g := range formGroups(tcl) {
		if g.label == "Server" || g.label == "VPN" {
			continue
		}
		for _, k := range g.kinds {
			line := formSampleLines(st, k.spec(tcl))[0]
			if line[0] == "host" || line[0] == "import" {
				continue // a server, a swarm manager, an import
			}
			if !slices.Contains(connTypes, line[0]) || len(line) < 5 {
				t.Errorf("%s/%s: `komando %s` is no add of a type (the URL does not parse?)", g.label, k.label, pickCommandLine(line))
				continue
			}
			if want := entryWordsOfURL(line[4]); !slices.Equal(line[:3], append(slices.Clone(want), "add")) {
				t.Errorf("%s/%s: `komando %s`, want %v add", g.label, k.label, pickCommandLine(line), want)
			}
			if _, err := driver.Parse(line[4]); err != nil {
				t.Errorf("%s/%s: URL %q: %v", g.label, k.label, line[4], err)
			}
		}
	}
}

// A saved secret is named with --credential, never --password-ref, and a
// file path is never a reference (the store refuses file: since format 3).
func TestFormAddNamesSecretsWithCredential(t *testing.T) {
	invHome(t)
	saveSecrets(t, "a-key")
	st := &store.State{Hosts: map[string]*store.Host{}}
	for _, g := range formGroups(tcl) {
		for _, k := range g.kinds {
			sp := k.spec(tcl)
			for _, q := range sp.qs {
				if q.choices == nil {
					continue
				}
				for _, row := range q.choices(st, formAnswers{}) {
					a := formAnswers{}
					for _, qq := range sp.qs {
						switch {
						case qq.key == q.key:
							a[qq.key] = row.value
						case qq.key == "secret":
							a[qq.key] = "a-key"
						case qq.visible(st, a):
							a[qq.key] = formSample(st, qq, a)
						}
					}
					for _, line := range sp.build(st, a) {
						for _, w := range line {
							if w == "--password-ref" || strings.HasPrefix(w, "file:") || strings.HasPrefix(w, "credential:a-key") && !strings.Contains(w, "?") {
								t.Errorf("%s/%s %s=%s: `komando %s`", g.label, k.label, q.key, row.value, pickCommandLine(line))
							}
						}
					}
				}
			}
		}
	}
}

// writeKubeconfig writes a kubeconfig with one cluster, called name.
func writeKubeconfig(t *testing.T, name string) string {
	t.Helper()
	kc := "apiVersion: v1\nkind: Config\ncurrent-context: " + name + "\nclusters:\n- name: " + name +
		"\n  cluster:\n    server: https://k.example.com\nusers:\n- name: " + name + "\n  user:\n    token: test-token-abcdef\n" +
		"contexts:\n- name: " + name + "\n  context: {cluster: " + name + ", user: " + name + "}\n"
	p := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(p, []byte(kc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The cluster form protects what the import returned with the cluster's own edit.
func TestKubeconfigFormProtectsWithTheTypePath(t *testing.T) {
	got := kubeconfigAfter(formAnswers{"protected": "yes"}, []string{"prod", "prod-2"})
	want := [][]string{{"cluster", "kubernetes", "edit", "prod", "--protected"}, {"cluster", "kubernetes", "edit", "prod-2", "--protected"}}
	if !slices.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Errorf("protect step %v, want %v", got, want)
	}
	if got := kubeconfigAfter(formAnswers{"protected": "no"}, []string{"prod"}); len(got) != 0 {
		t.Errorf("protected=no builds no step: %v", got)
	}
	for _, c := range kubeconfigBuild(&store.State{Hosts: map[string]*store.Host{}}, formAnswers{"file": "f", "protected": "yes"}) {
		if slices.Contains(c, "--protected") {
			t.Errorf("the build guesses names, the step after the import knows them: %v", c)
		}
	}
}

// A failed add names the entry's own remove, as the form's add made it.
func TestFormRemoveCmdFollowsTheAdd(t *testing.T) {
	for _, c := range []struct{ add, want string }{
		{"database postgres add app-db postgres://app@h/app", "database postgres remove app-db"},
		{"storage s3 add media s3://b", "storage s3 remove media"},
		{"host ssh add web1 root@10.0.0.5", "host ssh remove web1"},
		{"host winrm add win1 winrm://u@10.0.0.9", "host winrm remove win1"},
		{"vpn wireguard add office", "vpn wireguard remove office"},
	} {
		got := formRemoveCmd([][]string{strings.Fields(c.add), {"test", "x"}})
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %q, want %q", c.add, strings.Join(got, " "), c.want)
		}
	}
	if got := formRemoveCmd([][]string{{"import", "kubeconfig", "f"}, {"test", "x"}}); got != nil {
		t.Errorf("an import has no remove: %v", got)
	}
}

// A question about several entries names them in the plural a person says.
func TestEntryQuestionsUseTheRightPlural(t *testing.T) {
	for noun, want := range map[string]string{"registry": "registries", "cache": "caches", "database": "databases", "queue": "queues", "storage": "file storages"} {
		if got := formPlural(noun); got != want {
			t.Errorf("%s: %q, want %q", noun, got, want)
		}
	}
	h, ok := hintOf("registry oci remove")
	if !ok || len(h.args) == 0 || !strings.Contains(h.args[0].ask, "registries") {
		t.Errorf("registry oci remove asks %+v", h.args)
	}
}

// runKubeconfigForm runs the form's lines as the prompter does: the import,
// then the protect step for the names the import returned. It gives back
// those names.
func runKubeconfigForm(t *testing.T, a formAnswers) []string {
	t.Helper()
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	spec := kubeconfigForm(nil)
	var names []string
	for _, c := range formBuild(st, spec, a) {
		if c[0] == "test" { // only reaches the port
			continue
		}
		d, e := cliRun(t, c...)
		if e != nil {
			t.Fatalf("`komando %s`: %s: %s", pickCommandLine(c), e.Code, e.Message)
		}
		if c[0] == "import" {
			names = nil
			for _, v := range d["conns"].([]any) {
				names = append(names, v.(string))
			}
			for _, x := range formAfter(st, spec, a, names) {
				if _, e := cliRun(t, x...); e != nil {
					t.Fatalf("`komando %s`: %s: %s", pickCommandLine(x), e.Code, e.Message)
				}
			}
		}
	}
	return names
}

func connOf(t *testing.T, name string) *store.Conn {
	t.Helper()
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	return st.Conns[name]
}

func kubeconfigNotesOf(t *testing.T, a formAnswers) []string {
	t.Helper()
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	return formNotes(st, kubeconfigForm(nil), a)
}

// The form protects what the import returned: a cluster added under another
// name (prod-2, because prod is another conn's) as much as one added as it is.
func TestKubeconfigFormProtectsWhatTheImportReturned(t *testing.T) {
	file := writeKubeconfig(t, "prod")
	t.Run("fresh name", func(t *testing.T) {
		invHome(t)
		if n := runKubeconfigForm(t, formAnswers{"file": file, "protected": "yes"}); !slices.Equal(n, []string{"prod"}) {
			t.Fatalf("the import returned %v", n)
		}
		if c := connOf(t, "prod"); c == nil || !c.Protected {
			t.Errorf("prod is not protected: %+v", c)
		}
	})
	t.Run("renamed", func(t *testing.T) {
		invHome(t)
		mustRun(t, "database", "postgres", "add", "prod", "postgres://u@127.0.0.1:5/db")
		if n := runKubeconfigForm(t, formAnswers{"file": file, "protected": "yes"}); !slices.Equal(n, []string{"prod-2"}) {
			t.Fatalf("the import returned %v", n)
		}
		if c := connOf(t, "prod-2"); c == nil || !c.Protected {
			t.Errorf("prod-2 is not protected: %+v", c)
		}
		if c := connOf(t, "prod"); c == nil || c.Protected {
			t.Errorf("the form changed prod, which it did not write: %+v", c)
		}
	})
	t.Run("protected no", func(t *testing.T) {
		invHome(t)
		mustRun(t, "database", "postgres", "add", "prod", "postgres://u@127.0.0.1:5/db")
		runKubeconfigForm(t, formAnswers{"file": file, "protected": "no"})
		if c := connOf(t, "prod-2"); c == nil || c.Protected {
			t.Errorf("prod-2 was added and must stay unprotected: %+v", c)
		}
		if n := kubeconfigNotesOf(t, formAnswers{"file": file, "protected": "no"}); len(n) != 0 {
			t.Errorf("protected=no needs no warning: %v", n)
		}
	})
	t.Run("overwrite replaces an unprotected cluster", func(t *testing.T) {
		invHome(t)
		mustRun(t, "import", "kubeconfig", file)
		if n := runKubeconfigForm(t, formAnswers{"file": file, "protected": "yes", "overwrite": "yes"}); !slices.Equal(n, []string{"prod"}) {
			t.Fatalf("the import returned %v", n)
		}
		if c := connOf(t, "prod"); c == nil || !c.Protected {
			t.Errorf("prod was replaced and is not protected: %+v", c)
		}
	})
}

// A cluster the import skips is not changed by the form: no protect step for
// it, and the warning names the command that protects it.
func TestKubeconfigFormWarnsOfASkippedCluster(t *testing.T) {
	invHome(t)
	file := writeKubeconfig(t, "prod")
	mustRun(t, "import", "kubeconfig", file)
	a := formAnswers{"file": file, "protected": "yes"}
	if n := runKubeconfigForm(t, a); len(n) != 0 {
		t.Fatalf("the import skips a known cluster, it returned %v", n)
	}
	if c := connOf(t, "prod"); c == nil || c.Protected {
		t.Fatalf("the form changed prod, which the import skipped: %+v", c)
	}
	n := kubeconfigNotesOf(t, a)
	if len(n) != 1 {
		t.Fatalf("want one warning, got %v", n)
	}
	cmd := regexp.MustCompile("`komando ([^`]*)`").FindStringSubmatch(n[0])
	if cmd == nil || cmd[1] != "cluster kubernetes edit prod --protected" {
		t.Fatalf("the warning must name the command that protects prod: %q", n[0])
	}
	// that command exists in the CLI tree and does what the warning says
	if c, _, err := newRoot(tcl).Find(strings.Fields(cmd[1])); err != nil || !c.Runnable() || cmdPathOf(c) != "cluster kubernetes edit" {
		t.Errorf("no such command in the tree: %v %v", c, err)
	}
	if _, e := cliRun(t, strings.Fields(cmd[1])...); e != nil {
		t.Fatalf("`komando %s`: %s: %s", cmd[1], e.Code, e.Message)
	}
	if c := connOf(t, "prod"); !c.Protected {
		t.Errorf("the named command did not protect prod: %+v", c)
	}
	if n := kubeconfigNotesOf(t, a); len(n) != 0 {
		t.Errorf("a protected cluster needs no warning: %v", n)
	}
}

// A server named like the cluster: the import skips the cluster, and the
// warning says so; nothing is written, so nothing is protected.
func TestKubeconfigFormWarnsOfAServerNamedLikeTheCluster(t *testing.T) {
	invHome(t)
	file := writeKubeconfig(t, "prod")
	mustRun(t, "host", "ssh", "add", "prod", "u@192.0.2.10")
	a := formAnswers{"file": file, "protected": "yes"}
	n := kubeconfigNotesOf(t, a)
	if len(n) != 1 || !strings.Contains(n[0], "server") || !strings.Contains(n[0], "skips") {
		t.Fatalf("want one warning naming the server and the skip, got %v", n)
	}
	if got := runKubeconfigForm(t, a); len(got) != 0 || connOf(t, "prod") != nil || connOf(t, "prod-2") != nil {
		t.Errorf("the import skips it: returned %v, prod %+v, prod-2 %+v", got, connOf(t, "prod"), connOf(t, "prod-2"))
	}
}

// The import leaves a protected cluster alone on --overwrite (replacing it
// needs --yes), so the form neither changes nor warns of it.
func TestKubeconfigFormKeepsAProtectedClusterOnOverwrite(t *testing.T) {
	invHome(t)
	file := writeKubeconfig(t, "prod")
	mustRun(t, "import", "kubeconfig", file)
	mustRun(t, "cluster", "kubernetes", "edit", "prod", "--protected")
	a := formAnswers{"file": file, "protected": "yes", "overwrite": "yes"}
	if n := runKubeconfigForm(t, a); len(n) != 0 {
		t.Errorf("the import skips a protected cluster, it returned %v", n)
	}
	if c := connOf(t, "prod"); c == nil || !c.Protected {
		t.Errorf("prod lost its protection: %+v", c)
	}
	if n := kubeconfigNotesOf(t, a); len(n) != 0 {
		t.Errorf("nothing to warn of: %v", n)
	}
}

// A saved login named NAME-kubeconfig makes the import skip the cluster; the
// warning says what to do.
func TestKubeconfigFormWarnsOfASavedLogin(t *testing.T) {
	invHome(t)
	file := writeKubeconfig(t, "prod")
	if err := vault.Set(store.Save(), "prod-kubeconfig", "kept"); err != nil {
		t.Fatal(err)
	}
	a := formAnswers{"file": file, "protected": "yes"}
	n := kubeconfigNotesOf(t, a)
	if len(n) != 1 || !strings.Contains(n[0], "prod-kubeconfig") || !strings.Contains(n[0], "Replace") {
		t.Fatalf("want one warning naming prod-kubeconfig and Replace, got %v", n)
	}
	if got := runKubeconfigForm(t, a); len(got) != 0 || connOf(t, "prod") != nil {
		t.Errorf("the import skips it: returned %v, prod %+v", got, connOf(t, "prod"))
	}
}

// fakeKomandoEnv names the file the stand-in komando logs its arguments to.
const fakeKomandoEnv = "KOMANDO_TEST_FAKE_KOMANDO_LOG"

// fakeKomandoFailEnv, when set, makes the stand-in komando fail every
// `cluster` command (the protect step).
const fakeKomandoFailEnv = "KOMANDO_TEST_FAKE_KOMANDO_FAIL"

// fakeKomandoFailWordEnv, when set, makes the stand-in komando fail every
// command whose first word it names (vpn: the add after a credential step).
const fakeKomandoFailWordEnv = "KOMANDO_TEST_FAKE_KOMANDO_FAIL_WORD"

// fakeKomandoChild: when fakeKomandoEnv is set, this test binary is run as
// komando (formRunAll runs os.Executable), as the same program on every
// system, not a shell script. It logs its arguments and prints an import
// result for `import`. Called first in TestMain.
func fakeKomandoChild() {
	log := os.Getenv(fakeKomandoEnv)
	if log == "" {
		return
	}
	f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Fprintln(f, strings.Join(os.Args[1:], " "))
	f.Close()
	if len(os.Args) > 1 && os.Args[1] == "import" {
		fmt.Println(cmp.Or(os.Getenv(fakeImportOutEnv), fakeImportOut("added")))
	}
	if w := os.Getenv(fakeKomandoFailWordEnv); w != "" && len(os.Args) > 1 && os.Args[1] == w {
		fmt.Fprintln(os.Stderr, "stopped: a test made it fail")
		os.Exit(1)
	}
	if os.Getenv(fakeKomandoFailEnv) != "" && len(os.Args) > 1 && os.Args[1] == "cluster" {
		fmt.Fprintln(os.Stderr, "the store is locked")
		os.Exit(1)
	}
	os.Exit(0)
}

// fakeImportOutEnv holds what the stand-in import prints instead of its
// usual result.
const fakeImportOutEnv = "KOMANDO_TEST_FAKE_IMPORT_OUT"

func fakeImportOut(action string) string {
	return `{"ok":true,"command":"import","data":{"action":"` + action + `","conns":["prod-2"],"hosts":[],"vpns":[],"recipes":[],"secrets":[],"skipped":[],"not_imported":[]},"meta":{}}`
}

// The form fails closed when it cannot read what the import added: a last
// line that is not the result, a result that did not add, or an error that
// still exited 0.
// It says so, stops before the protect step and the test, and exits non-zero.
func TestFormRunAllStopsWhenTheImportResultIsUnread(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for name, printed := range map[string]string{
		"text after the result": fakeImportOut("added") + "\nsomething else",
		"not added":             fakeImportOut("would_add"),
		"an error with exit 0":  `{"ok":false,"command":"import","error":{"code":"IMPORT_INCOMPLETE","message":"one cluster was refused"},"meta":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "log")
			t.Setenv(fakeKomandoEnv, log)
			t.Setenv(fakeImportOutEnv, printed)
			var stdout, stderr strings.Builder
			savedOut, savedErr := tcl.out.W, tcl.out.Err
			tcl.out.W, tcl.out.Err = &stdout, &stderr
			defer func() { tcl.out.W, tcl.out.Err = savedOut, savedErr }()
			a := formAnswers{"protected": "yes"}
			cmds := [][]string{{"import", "kubeconfig", "/f"}, {"test", "prod-2"}}
			ran, err := formRunAll(tcl, self, cmds, func(names []string) [][]string { return kubeconfigAfter(a, names) })
			code := ran.code
			if err != nil || code == 0 {
				t.Errorf("code %d, err %v: want a non-zero code", code, err)
			}
			b, _ := os.ReadFile(log)
			if got := strings.ReplaceAll(string(b), "\r\n", "\n"); got != "import kubeconfig /f -o json\n" {
				t.Errorf("ran:\n%swant only the import", got)
			}
			if !strings.Contains(stderr.String(), "could not read what the import added") || !strings.Contains(stderr.String(), "did not protect or test what came in") {
				t.Errorf("stderr does not say it: %q", stderr.String())
			}
			if !strings.Contains(stderr.String(), "`komando cluster kubernetes edit NAME --protected`") {
				t.Errorf("stderr does not name the protect command: %q", stderr.String())
			}
		})
	}
}

// The runner reads the import's result instead of showing JSON, prints its
// text, and runs the protect step for the returned names before the test.
func TestFormRunAllProtectsTheNamesTheImportPrinted(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv(fakeKomandoEnv, log)
	var stdout, stderr strings.Builder
	savedOut, savedErr := tcl.out.W, tcl.out.Err
	tcl.out.W, tcl.out.Err = &stdout, &stderr
	defer func() { tcl.out.W, tcl.out.Err = savedOut, savedErr }()
	a := formAnswers{"protected": "yes"}
	cmds := [][]string{{"import", "kubeconfig", "/f"}, {"test", "prod-2"}}
	ran, err := formRunAll(tcl, self, cmds, func(names []string) [][]string { return kubeconfigAfter(a, names) })
	code := ran.code
	if err != nil || code != 0 {
		t.Fatalf("code %d, err %v", code, err)
	}
	b, _ := os.ReadFile(log)
	got := strings.ReplaceAll(string(b), "\r\n", "\n")
	want := "import kubeconfig /f -o json\ncluster kubernetes edit prod-2 --protected\ntest prod-2\n"
	if got != want {
		t.Errorf("ran:\n%swant:\n%s", got, want)
	}
	if !strings.Contains(stdout.String(), "prod-2") || strings.Contains(stdout.String(), `"ok"`) {
		t.Errorf("the import's text is printed, not its JSON: %q", stdout.String())
	}
}

// formImportResult reads the JSON an import printed: its result, or its error.
func TestFormImportResultReadsTheJSON(t *testing.T) {
	good, _ := json.Marshal(out.Envelope{OK: true, Command: "import", Data: importResult{Conns: []string{"prod-2"}, Skipped: []importSkip{{"prod", "exists"}}}})
	res, e, ok := formImportResult(append([]byte("noise\n"), good...))
	if !ok || e != nil || !slices.Equal(res.Conns, []string{"prod-2"}) || len(res.Skipped) != 1 {
		t.Errorf("ok result: %+v %v %v", res, e, ok)
	}
	bad, _ := json.Marshal(out.Envelope{Command: "import", Error: out.Errf(out.ExitUsage, "USAGE", "fix it", "no file")})
	if _, e, ok := formImportResult(bad); !ok || e == nil || e.Code != "USAGE" {
		t.Errorf("error result: %v %v", e, ok)
	}
	if _, _, ok := formImportResult([]byte("not json")); ok {
		t.Errorf("text is no result")
	}
}

// A saved key on a cache whose URL komando cannot read still lands after the
// URL: the add has no type words then, and the flag went past the slice.
func TestCacheBuildKeepsTheSavedKeyWhenTheURLIsNotKnown(t *testing.T) {
	a := formAnswers{"name": "c1", "host": "localhost", "password": "secret", "secret": "credential:cache-key", "protected": "yes"}
	cmds := cacheBuild(a, &url.URL{Scheme: "nosuchscheme", Host: "h"}, url.Values{})
	got := strings.Join(cmds[0], " ")
	if !strings.Contains(got, "nosuchscheme://h --credential cache-key --protected") {
		t.Errorf("the add is %q, want --credential cache-key right after the URL, before --protected", got)
	}
}

// The form's own step reaches the runner: the prompter runs the commands
// through formRunSpec, so the clusters the import added are protected.
func TestFormRunSpecHandsTheSpecsStepToTheRunner(t *testing.T) {
	invHome(t)
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv(fakeKomandoEnv, log)
	var stdout, stderr strings.Builder
	savedOut, savedErr := tcl.out.W, tcl.out.Err
	tcl.out.W, tcl.out.Err = &stdout, &stderr
	defer func() { tcl.out.W, tcl.out.Err = savedOut, savedErr }()
	cmds := [][]string{{"import", "kubeconfig", "/f"}, {"test", "prod-2"}}
	ran, err := formRunSpec(tcl, self, st, kubeconfigForm(nil), formAnswers{"protected": "yes"}, cmds)
	code := ran.code
	if err != nil || code != 0 {
		t.Fatalf("code %d, err %v", code, err)
	}
	b, _ := os.ReadFile(log)
	got := strings.ReplaceAll(string(b), "\r\n", "\n")
	if want := "import kubeconfig /f -o json\ncluster kubernetes edit prod-2 --protected\ntest prod-2\n"; got != want {
		t.Errorf("ran:\n%swant:\n%s", got, want)
	}
}

// A protect edit that fails stops the form non-zero and names the clusters
// that were not protected and the command that protects each.
func TestFormRunAllNamesTheClustersLeftOpen(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeKomandoEnv, filepath.Join(t.TempDir(), "log"))
	t.Setenv(fakeKomandoFailEnv, "1")
	var stdout, stderr strings.Builder
	savedOut, savedErr := tcl.out.W, tcl.out.Err
	tcl.out.W, tcl.out.Err = &stdout, &stderr
	defer func() { tcl.out.W, tcl.out.Err = savedOut, savedErr }()
	a := formAnswers{"protected": "yes"}
	cmds := [][]string{{"import", "kubeconfig", "/f"}, {"test", "prod-2"}}
	ran, err := formRunAll(tcl, self, cmds, func(names []string) [][]string { return kubeconfigAfter(a, names) })
	code := ran.code
	if err != nil || code == 0 {
		t.Fatalf("a failed protect edit must stop non-zero: code %d, err %v", code, err)
	}
	if want := "not protected yet: run `komando cluster kubernetes edit NAME --protected` for each of: prod-2"; !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr lacks %q:\n%s", want, stderr.String())
	}
}

// The protect step reads the last line of the import's output as one JSON
// envelope (formImportResult): the real import prints it as a single compact
// line when asked for JSON.
func TestKubeconfigImportPrintsOneJSONLine(t *testing.T) {
	invHome(t)
	s, err := runCache(t, "-o", "json", "import", "kubeconfig", kubeconfigAt(t, "https://"+closedAddr(t)))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.TrimSpace(s), "\n") {
		t.Fatalf("the import printed more than one line:\n%s", s)
	}
	res, e, ok := formImportResult([]byte(s))
	if !ok || e != nil || res.Action != "added" || len(res.Conns) == 0 {
		t.Errorf("result %+v, error %v, ok %v:\n%s", res, e, ok, s)
	}
}
