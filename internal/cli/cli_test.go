package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/auditlog"
	"github.com/sgnd/komando/internal/cloud"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/testhome"
	"github.com/sgnd/komando/internal/vault"
)

// the production window functions, kept before TestMain replaces them
var (
	realAskOnScreen = askOnScreen
	realAskMac      = askMac
	realAXTrust     = axTrustOutput
	realOwnerCheck  = ownerCheckOutput
)

func TestMain(m *testing.M) {
	fakeKomandoChild() // this binary standing in for komando, when a test says so
	fakeHelperChild()  // or for a window program (osascript, zenity, kdialog)
	// no test of this package sees the real home folder (internal/testhome)
	// nor an agent's real settings folder its variable names
	homeDone := testhome.Use()
	agentFileReached = func(p string) {
		if !testhome.InTemp(p) {
			panic("a test reached an AI agent's settings outside the throwaway home: " + p)
		}
	}
	// never wait for a confirmation prompt, even when run from a terminal;
	// a test that plays a person at a terminal sets it, whatever CI says
	tcl.terminal = false
	os.Unsetenv("CI")
	// the hooks of the lower packages (call_hooks.go) answer for tcl also when
	// a test calls komando's code without running a command
	tcl.enter()
	// tests run as a script, even inside an AI agent's shell; the ones about
	// agents set the variables themselves
	ancestorAgent = func() string { return "" }
	store.AncestorAgent = ancestorAgent
	// the daily check of the newest release would start this test binary
	newestCheckProgram = func() (string, error) { return "", os.ErrNotExist }
	for _, a := range agentVars {
		os.Unsetenv(a.env)
		resetApproval()
	}
	// TestApprovalWindowPerson puts the real ones back for a person at the screen
	realAskOnScreen, realAskMac, realAXTrust, realOwnerCheck = askOnScreen, askMac, axTrustOutput, ownerCheckOutput
	askOnScreen = func(*call, string) (bool, bool) { panic("a test opened an approval window") }
	askMac = func(approvalView, io.Writer) (macOutcome, bool) { panic("a test opened the macOS window") }
	// an audit event outside the closed list is a bug to find here (audit A5)
	auditEventBug = func(event string) { panic(fmt.Sprintf("%q is not in auditEvents", event)) }
	auditKeyBug = func(key string) {
		panic(fmt.Sprintf("audit key %q is in neither auditTargetFields nor auditKeepFields", key))
	}
	promptWithoutPersonBug = func() { panic("a question was asked without a person at a terminal") }
	// the window speaks English in tests, whatever the machine's language
	approvalLang = func(*call) string { return "en" }
	// no test runs the real Accessibility check (osascript)
	axTrustOutput = func(context.Context) ([]byte, error) { return []byte("false\n"), nil }
	// nor the device-owner availability check
	ownerCheckOutput = func(context.Context) ([]byte, error) { return []byte("false\n"), nil }
	// nor macOS's codesign on the test binary: doctor reads an ad-hoc one
	selfCodesign = func() (string, error) { return "Signature=adhoc\nTeamIdentifier=not set\n", nil }
	// no password window either: an agent's login-ask server finds no
	// screen (NEEDS_PERSON) unless a test stands in for the person
	askLoginOnScreen = func(*call, string) (string, bool, bool) { return "", false, false }
	// a new vault never puts its key in the login keychain of whoever runs
	// the tests (credential_keychain_test.go uses stand-ins)
	os.Setenv("KOMANDO_KEYCHAIN", "off")
	// an agent's KOMANDO_KEYCHAIN=off still reads the store's change count
	// from the keychain (vault.countOff); the tests that run as an agent
	// must not ask the real one (internal/vault tests that rule)
	vault.AgentCall = nil
	// status never lists the AWS logins of whoever runs the tests
	awsLogins = func(*call) []cloud.AWSLogin { return nil }
	// the ssh-gate never asks real DNS in tests: a name resolves to nothing
	// unless a test answers for it (sshgate_resolve_test.go)
	gateLookup = func(_ context.Context, host string) ([]net.IP, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	// every command opens the sealed store with the passphrase: a cheap
	// scrypt keeps the PTY children (this binary again) fast under -race
	vault.PassphraseN = 1 << 10
	// the account's home follows HOME, so no test reads the real one;
	// guard_home_redirect_test.go sets it apart
	store.AccountHome = os.UserHomeDir
	// each test keeps komando's data in its own KOMANDO_HOME, as the
	// person's usual folder; TestAgentOtherHome checks the real rule
	realHome := defaultHome
	defaultHome = func() string {
		if h := os.Getenv("KOMANDO_HOME"); h != "" {
			return h
		}
		return realHome()
	}
	// a person is never asked while the store is locked (storeUpdate)
	var askedInStore []string
	askedInStoreStep = func(_ *call, what string) {
		askedInStore = append(askedInStore, what+"\n"+string(debug.Stack()))
	}
	ptyKomandoChild() // komando itself, in the commands a pty test's add form runs
	code := m.Run()
	if len(askedInStore) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: a person was asked %d times while the store was locked:\n%s\n", len(askedInStore), strings.Join(askedInStore, "\n---\n"))
		code = 1
	}
	homeDone()
	os.Exit(code)
}

// setHome makes dir this test's komando home. The sealed store is closed
// when the test ends, before t.TempDir removes the folder: Windows cannot
// remove a file that is still open.
func setHome(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("KOMANDO_HOME", dir)
	closeStoreAtEnd(t)
}

// closeStoreAtEnd closes the sealed store when the test ends. Cleanups run
// last-registered first, so one registered after t.TempDir runs before
// the folder is removed.
func closeStoreAtEnd(t *testing.T) {
	t.Helper()
	t.Cleanup(store.Close)
}

// unixOnly skips a test on Windows: it needs what only a Unix computer has
// here (file modes, a POSIX shell, a Unix program, or a local stand-in
// for a Unix server); why says which.
func unixOnly(t *testing.T, why string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Unix only: " + why)
	}
}

// sleeperCmd is a stand-in program that waits a minute: this test program
// again (TestSleeperChild), so it runs on every system; Windows has no
// sleep.
func sleeperCmd() *exec.Cmd {
	c := exec.Command(os.Args[0], "-test.run=^TestSleeperChild$")
	c.Env = append(os.Environ(), "KOMANDO_TEST_SLEEPER=1")
	return c
}

// sleeperExe is the program name a sleeperCmd process runs as.
func sleeperExe() string { return filepath.Base(os.Args[0]) }

func TestSleeperChild(t *testing.T) {
	if os.Getenv("KOMANDO_TEST_SLEEPER") != "1" {
		t.Skip("the stand-in program of sleeperCmd")
	}
	time.Sleep(time.Minute)
	os.Exit(0)
}

func testState() *store.State {
	s := &store.State{Hosts: map[string]*store.Host{}}
	add := func(name string, groups, tags []string, labels map[string]string) {
		s.Hosts[name] = &store.Host{Name: name, Address: name + ".lan", Groups: groups, Tags: tags, Labels: labels}
	}
	add("web-1", []string{"web"}, []string{"prod"}, map[string]string{"dc": "jkt"})
	add("web-2", []string{"web"}, []string{"prod"}, map[string]string{"dc": "sgp"})
	add("db-1", []string{"db"}, []string{"prod"}, map[string]string{"dc": "jkt"})
	add("dev-1", nil, []string{"dev"}, nil)
	return s
}

func TestResolveTargets(t *testing.T) {
	st := testState()
	cases := map[string]string{
		"web-1":             "web-1",
		"@web":              "web-1,web-2",
		"tag:prod":          "db-1,web-1,web-2",
		"label:dc=jkt":      "db-1,web-1",
		"web-*":             "web-1,web-2",
		"WEB-*":             "web-1,web-2",
		"all":               "db-1,dev-1,web-1,web-2",
		"all,!tag:prod":     "dev-1",
		"@web,db-1":         "db-1,web-1,web-2",
		"tag:prod,!web-2":   "db-1,web-1",
		"root@1.2.3.4:2222": "root@1.2.3.4:2222",
	}
	for expr, want := range cases {
		hs, err := resolveTargets(tcl, st, expr)
		if err != nil {
			t.Errorf("%s: %v", expr, err)
			continue
		}
		if got := strings.Join(hostNames(hs), ","); got != want {
			t.Errorf("%s: got %s want %s", expr, got, want)
		}
	}
	if _, err := resolveTargets(tcl, st, "nope"); err == nil || toErr(err).Code != "TARGET_NOT_FOUND" {
		t.Errorf("expected TARGET_NOT_FOUND, got %v", err)
	}
	if _, err := resolveTargets(tcl, st, "@missing"); err == nil || toErr(err).Code != "TARGET_EMPTY" {
		t.Errorf("expected TARGET_EMPTY, got %v", err)
	}
}

func TestRender(t *testing.T) {
	got, err := render("echo {{who}} {{n=3}} {{path}}", map[string]string{"path": "/"}, map[string]string{"who": "it's"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `echo 'it'"'"'s' '3' '/'`; got != want {
		t.Errorf("got %s want %s", got, want)
	}
	if _, err := render("x {{need}}", nil, nil); err == nil {
		t.Error("expected missing parameter error")
	}
	// docker-style templates are left alone
	if got, _ := render("docker ps --format '{{.Names}}'", nil, nil); !strings.Contains(got, "{{.Names}}") {
		t.Errorf("docker template mangled: %s", got)
	}
}

func TestParseSSHConfig(t *testing.T) {
	dir := t.TempDir()
	inc := filepath.Join(dir, "extra.conf")
	os.WriteFile(inc, []byte("Host extra\n  HostName 9.9.9.9\n"), 0o600)
	cfg := filepath.Join(dir, "config")
	os.WriteFile(cfg, []byte(`Include extra.conf
Host web
  HostName 10.0.0.1
  Port 2200
  User deploy
  ProxyJump bastion
Host bastion
  HostName bastion.example.com
  ServerAliveInterval 30
Host ec2
  HostName i-0abc
  ProxyCommand aws ssm start-session --target %h
Match host *.internal
  User ops
Host *
  User fallback
`), 0o600)
	hosts, notes, err := parseSSHConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]*store.Host{}
	for _, h := range hosts {
		by[h.Name] = h
	}
	if w := by["web"]; w == nil || w.Address != "10.0.0.1" || w.Port != 2200 || w.User != "deploy" || w.Via != "bastion" {
		t.Errorf("web parsed wrong: %+v", w)
	}
	if b := by["bastion"]; b == nil || b.User != "fallback" {
		t.Errorf("wildcard default not applied: %+v", b)
	}
	if by["extra"] == nil || by["extra"].Address != "9.9.9.9" {
		t.Error("Include not followed")
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "Match block") || strings.Contains(joined, "proxycommand") {
		t.Errorf("notes must report Match, and ProxyCommand is carried over now: %q", notes)
	}
	if e := by["ec2"]; e == nil || e.ProxyCommand != "aws ssm start-session --target %h" {
		t.Errorf("ProxyCommand not carried over: %+v", e)
	}
	if strings.Contains(joined, "serveraliveinterval") || strings.Contains(joined, "bastion:") {
		t.Errorf("harmless directives must not be reported: %q", notes)
	}
}

func TestSplitRemote(t *testing.T) {
	cases := []struct {
		in, target, path string
		remote           bool
	}{
		{"web1:/tmp/x", "web1", "/tmp/x", true},
		{"@web:/etc/hosts", "@web", "/etc/hosts", true},
		{"./local:file", "", "./local:file", false},
		{"/abs/path", "", "/abs/path", false},
		{"file.txt", "", "file.txt", false},
		{"web1:", "web1", "", true},
		{"web1:8080", "web1", "8080", true},
		{"tag:edge:/srv/site", "tag:edge", "/srv/site", true},
		{"tag:edge:", "tag:edge", "", true},
		{"label:env=prod:/tmp/x", "label:env=prod", "/tmp/x", true},
		{"kind:host:/p", "kind:host", "/p", true},
		{"web1,!tag:old:~/x", "web1,!tag:old", "~/x", true},
		{"root@192.0.2.50:2222:/tmp/x", "root@192.0.2.50:2222", "/tmp/x", true},
		{"[2001:db8::1]:/tmp/x", "[2001:db8::1]", "/tmp/x", true},
		{"root@[2001:db8::1]:22:/tmp/x", "root@[2001:db8::1]:22", "/tmp/x", true},
		{"192.0.2.50:2222:/tmp/x", "192.0.2.50:2222", "/tmp/x", true},
		{"web1:12:30.log", "web1", "12:30.log", true},
	}
	for _, c := range cases {
		tg, p, ok := splitRemote(c.in)
		if tg != c.target || p != c.path || ok != c.remote {
			t.Errorf("%s: got (%s,%s,%v)", c.in, tg, p, ok)
		}
	}
}

func TestUnifiedDiff(t *testing.T) {
	d := unifiedDiff("a\nb\nc\n", "a\nB\nc\n", 1)
	if !strings.Contains(d, "-b\n") || !strings.Contains(d, "+B\n") {
		t.Errorf("bad diff:\n%s", d)
	}
}

// auditText is every audit record, one per line, from the file or the
// sealed store.
func auditText(t *testing.T) string {
	t.Helper()
	var lines []string
	if err := auditlog.Each(func(_ int, b []byte) error { lines = append(lines, string(b)); return nil }); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}
