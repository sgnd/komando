package cli

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/engine"
	"github.com/sgnd/komando/internal/interactive"
)

// The switch is on in the program: komando alone at a terminal gives a
// person the screen (decided by the owner, 2026-12-02). The gate
// (screenGate) is unchanged: TestInteractiveGate and the ways out in
// interactive_waysout_pty_test.go hold it.
func TestInteractiveSwitchOn(t *testing.T) {
	if !interactiveOn {
		t.Fatal("the interactive mode is off in the program")
	}
}

// TestInteractiveGate: the screen starts only when every condition holds;
// any one that fails gives no screen. Agent detection counts a variable
// whatever its value, so an agent told to clear it still gets no screen.
func TestInteractiveGate(t *testing.T) {
	type in struct {
		on, terminal, stdout, person bool
		ci, term, format             string
		windows                      bool
		args                         []string
	}
	ok := in{on: true, terminal: true, stdout: true, person: true, term: "xterm-256color", format: "text", args: []string{"host", "ssh", "exec"}}
	gate := func(c in) bool {
		return screenGate(c.on, c.terminal, c.stdout, c.person, c.ci, c.term, c.format, c.windows, c.args)
	}
	if !gate(ok) {
		t.Fatal("a person at a terminal with the switch on gets no screen")
	}
	for _, f := range []string{"", "auto", "text"} {
		if !screenGate(true, true, true, true, "", "xterm", f, false, nil) {
			t.Errorf("format %q gives no screen", f)
		}
	}
	tests := []struct {
		name string
		mod  func(*in)
	}{
		{"switch off", func(c *in) { c.on = false }},
		{"stdin or stderr not a terminal", func(c *in) { c.terminal = false }},
		{"stdout not a terminal (a pipe)", func(c *in) { c.stdout = false }},
		{"not a person (an AI agent, a script)", func(c *in) { c.person = false }},
		{"CI=1", func(c *in) { c.ci = "1" }},
		{"CI=true", func(c *in) { c.ci = "true" }},
		{"TERM=dumb", func(c *in) { c.term = "dumb" }},
		{"TERM=dumb on Windows", func(c *in) { c.term, c.windows = "dumb", true }},
		{"TERM empty outside Windows", func(c *in) { c.term = "" }},
		{"TERM unknown", func(c *in) { c.term = "teletype-33" }},
		{"TERM unknown on Windows", func(c *in) { c.term, c.windows = "teletype-33", true }},
		{"-o json", func(c *in) { c.format = "json" }},
		{"-o yaml", func(c *in) { c.format = "yaml" }},
		{"--yes", func(c *in) { c.args = append(c.args, "--yes") }},
		{"--yes=true", func(c *in) { c.args = append(c.args, "--yes=true") }},
		{"--yes=false still a decision", func(c *in) { c.args = append(c.args, "--yes=false") }},
		{"-y", func(c *in) { c.args = append(c.args, "-y") }},
		{"-y in a group", func(c *in) { c.args = append(c.args, "-ny") }},
		{"--allow-dangerous", func(c *in) { c.args = append(c.args, "--allow-dangerous") }},
		{"--allow-dangerous=true", func(c *in) { c.args = append(c.args, "--allow-dangerous=true") }},
		{"--reveal", func(c *in) { c.args = append(c.args, "--reveal") }},
		{"--reveal=1", func(c *in) { c.args = append(c.args, "--reveal=1") }},
		{"flag before the command", func(c *in) { c.args = append([]string{"--yes"}, c.args...) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ok
			c.args = append([]string(nil), ok.args...)
			tt.mod(&c)
			if gate(c) {
				t.Errorf("%s: the screen would start", tt.name)
			}
		})
	}
	for _, ci := range []string{"", "0", "false"} {
		if !screenGate(true, true, true, true, ci, "xterm", "text", false, nil) {
			t.Errorf("CI=%q counts as CI", ci)
		}
	}
	// a flag-like word that is not an approval flag does not stop it
	for _, a := range []string{"--dry-run", "-o", "text", "--yesterday-is-not-yes"} {
		if carriesApproval([]string{a}) {
			t.Errorf("%q counts as an approval flag", a)
		}
	}
}

// Every agent variable, set to anything (also empty, 0 and false), makes
// the caller an agent, and an ssh login from this computer makes it a
// script: neither is a person, so the screen never starts for it.
func TestInteractiveGateAgentVars(t *testing.T) {
	person := func(env map[string]string) bool {
		lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
		return engine.CallerFrom(lookup, true).Kind == engine.Person
	}
	if !person(nil) || !person(map[string]string{"SSH_CONNECTION": "192.0.2.7 50022 192.0.2.1 22"}) {
		t.Fatal("a person at a terminal is not a person")
	}
	for _, v := range engine.AgentVars() {
		for _, val := range []string{"", "0", "false", "1"} {
			if p := person(map[string]string{v: val}); p || screenGate(true, true, true, p, "", "xterm", "text", false, nil) {
				t.Errorf("%s=%q gets the screen", v, val)
			}
		}
	}
	for _, conn := range []string{"127.0.0.1 50022 127.0.0.1 22", "::1 50022 ::1 22"} {
		if p := person(map[string]string{"SSH_CONNECTION": conn}); p || screenGate(true, true, true, p, "", "xterm", "text", false, nil) {
			t.Errorf("a program logged in over ssh from this computer (%s) gets the screen", conn)
		}
	}
}

// The screen is drawn only in a terminal komando knows; an empty TERM is
// one only on Windows, where the console check decides.
func TestScreenTerm(t *testing.T) {
	for _, c := range []struct {
		name    string
		windows bool
		want    bool
	}{
		{"xterm-256color", false, true},
		{"xterm", false, true},
		{"screen.xterm-256color", false, true},
		{"tmux-256color", false, true},
		{"rxvt-unicode-256color", false, true},
		{"linux", false, true},
		{"vt100", false, true},
		{"XTERM-256COLOR", false, true},
		{"xterm-256color", true, true},
		{"", true, true},
		{"", false, false},
		{"dumb", false, false},
		{"vt52", false, false},
		{"teletype-33", false, false},
		{"teletype-33", true, false},
		{"xtermish", false, false},
	} {
		if got := screenTerm(c.name, c.windows); got != c.want {
			t.Errorf("screenTerm(%q, windows %v) = %v, want %v", c.name, c.windows, got, c.want)
		}
	}
}

// screenStub stands in for the terminal screen: scripted keys in, bytes
// out, and a count of how often the screen was opened. No raw mode, no
// pty, no window.
type screenStub struct {
	keys     []term.Key
	end      error // what ReadKey says when the keys are used up
	openErr  error // what opening says
	opened   int
	restored int
	out      bytes.Buffer
}

func (s *screenStub) ReadKey() (term.Key, error) {
	if len(s.keys) == 0 {
		return term.Key{}, s.end
	}
	k := s.keys[0]
	s.keys = s.keys[1:]
	return k, nil
}
func (s *screenStub) Write(p []byte) (int, error) { return s.out.Write(p) }
func (s *screenStub) Size() (int, int)            { return 80, 24 }
func (s *screenStub) Suspend() error              { return nil }

func keys(ks ...term.KeyKind) []term.Key {
	var out []term.Key
	for _, k := range ks {
		out = append(out, term.Key{Kind: k})
	}
	return out
}

// useScreen makes tcl a person at a terminal with the switch on, a screen
// that is the stub, and a menu of one command (host ssh list). The test
// changes one condition at a time from this. It also catches what the
// command says on stderr.
func useScreen(t *testing.T, s *screenStub) *bytes.Buffer {
	t.Helper()
	oldOn, oldTTY, oldOpen, oldLeaves, oldText := interactiveEnabled, stdoutIsTerminal, openScreen, interactiveLeaves, interactiveText
	oldForm := interactiveForm
	// the menu's tests take the command's words: no form (form_screen_test.go has the forms)
	interactiveForm = func(*screenForms) func([]string) (interactive.FormSpec, bool) {
		return func([]string) (interactive.FormSpec, bool) { return interactive.FormSpec{}, false }
	}
	oldTerm, oldIn, oldErr, oldW := tcl.terminal, tcl.stdin, tcl.out.Err, tcl.out.W
	oldArgs := tcl.args
	var errBuf bytes.Buffer
	interactiveEnabled = func() bool { return true }
	stdoutIsTerminal = func(*call) bool { return true }
	openScreen = func(*os.File, io.Writer, term.ScreenOptions) (interactive.Terminal, func(), error) {
		s.opened++
		if s.openErr != nil {
			return nil, nil, s.openErr
		}
		return s, func() { s.restored++ }, nil
	}
	interactiveLeaves = func(*call) []capability.Leaf {
		return []capability.Leaf{{Key: capability.Key{Type: "host", Provider: "ssh", Verb: "list"}, Short: "list hosts", State: capability.Built}}
	}
	interactiveText = func(*call) func([]string) string {
		return func(path []string) string {
			return map[string]string{"host": "Servers: log in, run commands", "host ssh": "Servers over SSH", "host ssh list": "list hosts"}[strings.Join(path, " ")]
		}
	}
	oldIOTerm := tcl.io.Terminal
	tcl.terminal, tcl.stdin, tcl.out.Err = true, os.Stdin, &errBuf
	tcl.io.Terminal = true // the caller is read from it: a person at a terminal
	tcl.args = []string{"komando"}
	t.Cleanup(func() {
		interactiveEnabled, stdoutIsTerminal, openScreen, interactiveLeaves, interactiveText = oldOn, oldTTY, oldOpen, oldLeaves, oldText
		interactiveForm = oldForm
		tcl.screenReviewed = false
		tcl.terminal, tcl.stdin, tcl.out.Err, tcl.out.W = oldTerm, oldIn, oldErr, oldW
		tcl.io.Terminal = oldIOTerm
		tcl.args = oldArgs
		tcl.askedScreen = false
		tcl.screenResume, tcl.screenLeft = nil, nil
		resetApproval()
	})
	tcl.askedScreen = false
	t.Setenv("TERM", "xterm-256color") // a case changes one of these
	t.Setenv("KOMANDO_OUTPUT", "")
	t.Setenv("CI", "")
	t.Setenv("SSH_CONNECTION", "") // a test run over ssh is still a person here
	resetApproval()
	return &errBuf
}

// A person at a terminal with the switch on takes the menu: the words come
// back, the terminal is put back, the line is printed as a typed one is,
// and the audit will say the screen built it.
func TestInteractiveStartTakesTheMenu(t *testing.T) {
	s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
	errBuf := useScreen(t, s)
	resetApproval()
	got, err := interactiveStart(tcl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"host", "ssh", "list"}; !slices.Equal(got, want) {
		t.Fatalf("words = %q, want %q", got, want)
	}
	if s.opened != 1 || s.restored == 0 {
		t.Errorf("opened %d times, restored %d times", s.opened, s.restored)
	}
	if !tcl.askedScreen {
		t.Error("the call does not say the screen built the line")
	}
	if want := []string{"komando", "host", "ssh", "list"}; !slices.Equal(tcl.args, want) {
		t.Errorf("the call names %q, want %q", tcl.args, want)
	}
	// the owner's look: the three chevrons and the name as a block, numbered
	// rows, one key line, no question and no tagline
	for _, want := range []string{"██  ██  ██     ██   ██  ██████", "1. Servers  Servers and clusters: add them, run commands, copy files", "Enter open", "Q quit"} {
		if !strings.Contains(s.out.String(), want) {
			t.Errorf("the first screen has no %q:\n%q", want, s.out.String())
		}
	}
	if strings.Contains(s.out.String(), "One safe command line") {
		t.Errorf("the first screen has a tagline:\n%q", s.out.String())
	}
	if strings.Contains(s.out.String(), "Which command?") {
		t.Errorf("the first screen still asks Which command?:\n%q", s.out.String())
	}
	if want := "$ komando host ssh list\n"; !strings.HasSuffix(errBuf.String(), want) {
		t.Errorf("stderr = %q, want it to end with %q", errBuf.String(), want)
	}
}

// ssh-gate is sshd's entry for a restricted key. A person who finds it by
// search and presses Enter gets its help, not a refused row in the audit log
// (T1 of the read at c819272a).
func TestInteractiveStartSshGateShowsHelp(t *testing.T) {
	s := &screenStub{end: io.EOF}
	for _, r := range "ssh-gate" { // found by search: it is in no group
		s.keys = append(s.keys, term.Key{Kind: term.KeyRune, Rune: r})
	}
	s.keys = append(s.keys, term.Key{Kind: term.KeyEnter})
	useScreen(t, s)
	interactiveLeaves = func(*call) []capability.Leaf {
		return []capability.Leaf{{Key: capability.Key{Type: "ssh-gate"}, Short: "sshd's entry", State: capability.Built}}
	}
	interactiveText = func(*call) func([]string) string { return func([]string) string { return "sshd's entry" } }
	resetApproval()
	got, err := interactiveStart(tcl, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"ssh-gate", "--help"}; !slices.Equal(got, want) {
		t.Errorf("words = %q, want %q", got, want)
	}
}

// Whoever is not a person at a terminal with every condition holding never
// gets the screen: it is not even opened, and nothing is returned.
func TestInteractiveStartNeverOpensFor(t *testing.T) {
	cases := []struct {
		name string
		mod  func(t *testing.T)
		args []string
	}{
		{"the switch is off", func(t *testing.T) { interactiveEnabled = func() bool { return false } }, nil},
		{"stdin and stderr are no terminal", func(t *testing.T) { tcl.terminal = false }, nil},
		{"stdout is a pipe", func(t *testing.T) { stdoutIsTerminal = func(*call) bool { return false } }, nil},
		{"stdin is piped input", func(t *testing.T) { tcl.stdin = strings.NewReader("host ssh list\n") }, nil},
		{"CI=1", func(t *testing.T) { t.Setenv("CI", "1") }, nil},
		{"CI=true", func(t *testing.T) { t.Setenv("CI", "true") }, nil},
		{"TERM=dumb", func(t *testing.T) { t.Setenv("TERM", "dumb") }, nil},
		{"TERM names a terminal komando does not know", func(t *testing.T) { t.Setenv("TERM", "teletype-33") }, nil},
		{"TERM is empty outside Windows", func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("a Windows console sets no TERM: the console check decides there")
			}
			t.Setenv("TERM", "")
		}, nil},
		{"a program logged in over ssh from this computer", func(t *testing.T) {
			setCallerEnv(t, "SSH_CONNECTION", "127.0.0.1 50022 127.0.0.1 22")
		}, nil},
		{"a program logged in over ssh from this computer (IPv6)", func(t *testing.T) {
			setCallerEnv(t, "SSH_CONNECTION", "::1 50022 ::1 22")
		}, nil},
		{"KOMANDO_OUTPUT=json", func(t *testing.T) { t.Setenv("KOMANDO_OUTPUT", "json") }, nil},
		{"KOMANDO_OUTPUT=yaml", func(t *testing.T) { t.Setenv("KOMANDO_OUTPUT", "yaml") }, nil},
		{"a command was typed", func(t *testing.T) {}, []string{"host", "ssh", "list"}},
		{"a flag was typed", func(t *testing.T) {}, []string{"--no-color"}},
		{"--yes", func(t *testing.T) {}, []string{"--yes"}},
		{"--allow-dangerous", func(t *testing.T) {}, []string{"--allow-dangerous"}},
		{"--reveal", func(t *testing.T) {}, []string{"--reveal"}},
		{"-o json", func(t *testing.T) {}, []string{"-o", "json"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
			useScreen(t, s)
			t.Setenv("TERM", "xterm-256color")
			t.Setenv("KOMANDO_OUTPUT", "")
			c.mod(t)
			resetApproval()
			tcl.args = append([]string{"komando"}, c.args...)
			got, err := interactiveStart(tcl, c.args)
			if s.opened != 0 || got != nil || err != nil {
				t.Fatalf("opened %d times, got %q, %v: the screen started", s.opened, got, err)
			}
			t.Cleanup(resetApproval)
		})
	}
}

// The same conditions with one changed back: the person is the one case
// that opens it, so the table above cannot pass because the screen is
// closed for another reason.
func TestInteractiveStartOpensForAPersonOnly(t *testing.T) {
	s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
	useScreen(t, s)
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("KOMANDO_OUTPUT", "")
	resetApproval()
	if k := tcl.caller().Kind; k != engine.Person {
		t.Fatalf("the caller is %v, want a person", k)
	}
	if _, err := interactiveStart(tcl, nil); err != nil || s.opened != 1 {
		t.Fatalf("a person at a terminal: opened %d times, %v", s.opened, err)
	}
	// a person who logged in over ssh from another computer still gets it
	s2 := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
	useScreen(t, s2)
	setCallerEnv(t, "SSH_CONNECTION", "192.0.2.7 50022 192.0.2.1 22")
	if _, err := interactiveStart(tcl, nil); err != nil || s2.opened != 1 {
		t.Fatalf("a person over ssh: opened %d times, %v", s2.opened, err)
	}
}

// An AI agent never gets the screen, whatever its variable holds (empty,
// 0 and false still count), even at a terminal with the switch on.
func TestInteractiveStartNeverOpensForAnAgent(t *testing.T) {
	for _, v := range engine.AgentVars() {
		for _, val := range []string{"", "0", "false", "1"} {
			t.Run(v+"="+val, func(t *testing.T) {
				s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
				useScreen(t, s)
				t.Setenv("TERM", "xterm-256color")
				t.Setenv("KOMANDO_OUTPUT", "")
				setCallerEnv(t, v, val)
				if !tcl.isAgent() {
					t.Fatalf("%s=%q is not an agent", v, val)
				}
				got, err := interactiveStart(tcl, nil)
				if s.opened != 0 || got != nil || err != nil {
					t.Fatalf("opened %d times, got %q, %v: an agent got the screen", s.opened, got, err)
				}
			})
		}
	}
}

// TestInteractiveAgentPTY (design note, 1.3): an AI agent that opens a pty
// of its own gives komando a terminal on stdin, stdout and stderr. With its
// variables set, or cleared so that only the processes above name it,
// komando alone and a command with its target left out end as they do with
// the switch off: the screen is never opened (so raw mode is never
// entered and the terminal is left as it was), no escape byte the screen
// draws with is written, and the exit code and the output are today's.
// The terminal is a stand-in: no test puts a real one in raw mode.
func TestInteractiveAgentPTY(t *testing.T) {
	type result struct {
		code             int
		stdout, stderr   string
		opened, restored int
	}
	run := func(t *testing.T, on bool, args []string) result {
		s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
		errBuf := useScreen(t, s)
		var stdout bytes.Buffer
		tcl.out.W = &stdout
		interactiveEnabled = func() bool { return on }
		code := executeArgs(args)
		// the envelope's time is the one field two runs may differ in
		return result{code, durationMS.ReplaceAllString(stdout.String(), `"duration_ms":0`), errBuf.String(), s.opened, s.restored}
	}
	agents := []struct {
		name string
		set  func(t *testing.T)
	}{
		{"CLAUDECODE=1", func(t *testing.T) { setCallerEnv(t, "CLAUDECODE", "1") }},
		{"KOMANDO_AGENT=1", func(t *testing.T) { setCallerEnv(t, "KOMANDO_AGENT", "1") }},
		{"AI_AGENT=1", func(t *testing.T) { setCallerEnv(t, "AI_AGENT", "1") }},
		{"variables cleared, an agent above", agentAbove},
	}
	lines := [][]string{nil, {"host", "ssh", "exec"}, {"group", "create"}, {"database", "postgres", "query"}, {"host", "ssh", "add"}}
	for _, a := range agents {
		for _, args := range lines {
			t.Run(a.name+" "+strings.Join(append([]string{"komando"}, args...), " "), func(t *testing.T) {
				a.set(t)
				if !tcl.isAgent() {
					t.Fatalf("%s is not an agent", a.name)
				}
				off := run(t, false, args)
				on := run(t, true, args)
				if !tcl.isAgent() || tcl.caller().Kind == engine.Person {
					t.Fatalf("the caller became %+v during the run", tcl.caller())
				}
				if on.opened != 0 || on.restored != 0 {
					t.Fatalf("the screen opened %d times (restored %d) for an agent", on.opened, on.restored)
				}
				for _, out := range []string{on.stdout, on.stderr} {
					if strings.ContainsRune(out, 0x1b) {
						t.Errorf("an escape byte was written for an agent: %q", out)
					}
				}
				if on != off {
					t.Errorf("with the switch on: %+v\nwith it off: %+v", on, off)
				}
			})
		}
	}
}

// durationMS is the time field of an envelope.
var durationMS = regexp.MustCompile(`"duration_ms":\d+`)

// What the screen ends with decides what komando does next: a stop or an
// idle screen cancels, Esc at the top leaves quietly, and a terminal that
// cannot carry the screen goes on as if there was none.
func TestInteractiveStartOutcomes(t *testing.T) {
	cases := []struct {
		name     string
		s        *screenStub
		wantWord bool
		wantErr  func(error) bool
	}{
		{"Ctrl-C", &screenStub{keys: keys(term.KeyInterrupt)}, false, func(err error) bool { return errors.Is(err, errPromptCancel) }},
		{"nobody presses a key", &screenStub{end: term.ErrIdle}, false, func(err error) bool { return errors.Is(err, errPromptCancel) }},
		{"the terminal closes", &screenStub{end: io.EOF}, false, func(err error) bool { return errors.Is(err, errPromptCancel) }},
		{"Esc at the top", &screenStub{keys: keys(term.KeyEsc)}, false, func(err error) bool {
			var done fillDone
			return errors.As(err, &done) && done.code == 0
		}},
		{"the window is too small", &screenStub{end: term.ErrTooSmall}, false, func(err error) bool { return err == nil }},
		{"the terminal cannot carry it", &screenStub{openErr: term.ErrNoScreen}, false, func(err error) bool { return err == nil }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			useScreen(t, c.s)
			t.Setenv("TERM", "xterm-256color")
			t.Setenv("KOMANDO_OUTPUT", "")
			resetApproval()
			got, err := interactiveStart(tcl, nil)
			if got != nil || !c.wantErr(err) {
				t.Fatalf("got %q, %v", got, err)
			}
			if c.s.opened == 1 && c.s.openErr == nil && c.s.restored == 0 {
				t.Error("the terminal was not put back")
			}
			if tcl.askedScreen {
				t.Error("the call says the screen built a line that was never built")
			}
		})
	}
}

// Every command the menu offers is one the tree has, runnable and not
// hidden, under exactly the words the menu shows. The two that say they are
// not built yet (menuNotBuilt) are the one exception: hidden in the tree, and
// their line says so.
func TestInteractiveLeavesAreInTheTree(t *testing.T) {
	leaves := treeLeaves(tcl)
	if len(leaves) == 0 {
		t.Fatal("the menu has no command to offer")
	}
	root := treeOf(tcl)
	for _, l := range leaves {
		path := l.Key.Path()
		openPath(root, path)
		cmd, rest, err := root.Find(path)
		notBuilt := slices.ContainsFunc(menuNotBuilt, func(nb []string) bool { return slices.Equal(nb, path) })
		if notBuilt {
			if err != nil || len(rest) != 0 || cmd == root || !strings.Contains(l.Short, "later release") {
				t.Errorf("%q is listed as not built, but the tree has no such command or its line does not say so (%v, %q)", path, err, l.Short)
			}
			continue
		}
		if err != nil || len(rest) != 0 || cmd == root || !cmd.Runnable() || cmd.Hidden ||
			cmd.CommandPath() != "komando "+strings.Join(path, " ") {
			t.Errorf("%q is offered but the tree has no such command (%v)", path, err)
		}
		if slices.Contains(promptSkip, path[0]) {
			t.Errorf("%q is a command nobody is filled in for", path)
		}
	}
}

// The screen has one way in: interactiveStart is called once, in execute,
// and opens the screen only after the start rule said yes. openScreen is
// named nowhere else, and only it opens a screen (design note, 1.3).
func TestInteractiveOneEntry(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var starts []string     // where interactiveStart is called
	var opens []string      // where openScreen is called or named
	var osCalls []string    // where term.OpenScreen is named
	var builds []string     // where interactive.Build is named
	var gateBeforeOpen bool // in interactiveStart: screenGate decides before openScreen is called
	var gatePos, openPos token.Pos
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok {
						switch id.Name {
						case "interactiveStart":
							starts = append(starts, fn.Name.Name)
						case "openScreen":
							opens = append(opens, fn.Name.Name)
							if fn.Name.Name == "interactiveStart" {
								openPos = x.Pos()
							}
						case "screenGate":
							if fn.Name.Name == "interactiveStart" {
								gatePos = x.Pos()
							}
						}
					}
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok && x.Sel.Name == "OpenScreen" && id.Name == "kitterm" {
						osCalls = append(osCalls, fn.Name.Name)
					}
					if id, ok := x.X.(*ast.Ident); ok && x.Sel.Name == "Build" && id.Name == "interactive" {
						builds = append(builds, fn.Name.Name)
					}
				}
				return true
			})
		}
		// the variable's own initializer is the one other place that names it
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok {
				continue
			}
			ast.Inspect(g, func(n ast.Node) bool {
				if x, ok := n.(*ast.SelectorExpr); ok && x.Sel.Name == "OpenScreen" {
					osCalls = append(osCalls, "var "+name)
				}
				return true
			})
		}
	}
	gateBeforeOpen = gatePos.IsValid() && openPos.IsValid() && gatePos < openPos
	if !slices.Equal(starts, []string{"execute"}) {
		t.Errorf("interactiveStart is called from %q, want only execute", starts)
	}
	if !slices.Equal(builds, []string{"interactiveStart"}) {
		t.Errorf("interactive.Build is named in %q, want only interactiveStart", builds)
	}
	// menuReturn reads one key under a command's output (Enter back to the
	// menu | Q quit); it does nothing unless interactiveStart passed the gate
	// and left a place (TestMenuReturnNeverForATypedCommandOrALeftMenu)
	if !slices.Equal(opens, []string{"interactiveStart", "menuReturn"}) {
		t.Errorf("openScreen is called from %q, want only interactiveStart and menuReturn", opens)
	}
	if !slices.Equal(osCalls, []string{"var prompter_screen.go"}) {
		t.Errorf("term.OpenScreen is named in %q, want only the openScreen variable", osCalls)
	}
	if !gateBeforeOpen {
		t.Error("interactiveStart opens the screen before it asks screenGate")
	}
	// no other package of the module reaches the screen: the importers of
	// internal/interactive are this file and form.go, whose forms only make
	// fields and lines (TestScreenFormRunsNothing)
	var importers []string
	err = filepath.WalkDir(filepath.Join("..", ".."), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".")) && path != filepath.Join("..", "..") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, im := range f.Imports {
			if strings.Trim(im.Path.Value, "`\"") == "github.com/sgnd/komando/internal/interactive" {
				importers = append(importers, filepath.ToSlash(path))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(importers)
	if want := []string{"../../internal/cli/form.go", "../../internal/cli/prompter_screen.go"}; !slices.Equal(importers, want) {
		t.Errorf("internal/interactive is imported by %q, want only %q", importers, want)
	}
}

// The audit record says how the line was built: by the screen, or by the
// line prompts; a typed line says nothing.
func TestAuditSaysHowTheLineWasBuilt(t *testing.T) {
	cl := testCall()
	if got := askedHow(cl); got != "" {
		t.Errorf("a typed line says %q", got)
	}
	cl.fillSeen.prompted = true
	if got := askedHow(cl); got != "lines" {
		t.Errorf("line prompts say %q, want lines", got)
	}
	cl.askedScreen = true
	if got := askedHow(cl); got != "screen" {
		t.Errorf("the screen says %q, want screen", got)
	}
}

// The audit record of a command carries how its line was built: the
// field is written, for the menu, for line questions that filled the line,
// and for a line question that only confirmed it; a typed line has none.
func TestAuditRecordSaysHowTheLineWasBuilt(t *testing.T) {
	invHome(t)
	t.Cleanup(func() { tcl.askedScreen, tcl.fillSeen.prompted, tcl.promptConfirmed = false, false, "" })
	cases := []struct {
		name string
		set  func()
		want any
	}{
		{"a typed line", func() {}, nil},
		{"line questions filled it", func() { tcl.fillSeen.prompted = true }, "lines"},
		{"a line question confirmed it", func() { tcl.promptConfirmed = "host ssh list" }, "lines"},
		{"the menu built it", func() { tcl.askedScreen = true }, "screen"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tcl.askedScreen, tcl.fillSeen.prompted, tcl.promptConfirmed = false, false, ""
			c.set()
			auditRecord(tcl, nil, "host.list", "", nil, "", true, nil)
			if got := lastAudit(t)["asked"]; got != c.want {
				t.Errorf("asked = %v, want %v", got, c.want)
			}
		})
	}
}

// The banner is drawn whole in the smallest window the screen opens in: the
// mark and the name are narrower than it, so nothing is cut.
func TestInteractiveBannerFitsTheSmallestWindow(t *testing.T) {
	for _, line := range screenBanner {
		if w := term.DisplayWidth(line) + 4; w > screenMin.MinWidth { // the three chevrons and a space
			t.Errorf("banner line %q is %d columns, the window is %d", line, w, screenMin.MinWidth)
		}
	}
}

// Every row of the main menu and of every group row below it says one
// purpose sentence, and it is the Short of the command itself, read from the
// command tree: one source, no copy in the menu. The seven rows that said
// nothing (doctor, export, import, list, status, test, update) say what
// their own help says.
func TestInteractiveEveryRowHasTheCommandsOwnShort(t *testing.T) {
	root := treeOf(tcl)
	m := interactive.NewMenu(treeLeaves(tcl))
	m.SetText(treeText(tcl))
	rows := 0
	var walk func(path []string)
	walk = func(path []string) {
		for i, r := range slices.Clone(m.List().Shown()) {
			if r.Value == "" { // "this command": the opened word's own row
				continue
			}
			words := append(slices.Clone(path), r.Value)
			openPath(root, words)
			cmd, rest, err := root.Find(words)
			if err != nil || len(rest) != 0 || cmd == root {
				t.Errorf("%q has a row but the tree has no command: %v", words, err)
				continue
			}
			rows++
			// the menu is a person's screen: the "(person only)" mark of a Short
			// is said once, on the review ("person only"), not on every row
			own := strings.TrimSuffix(cmd.Short, " "+personOnlyMark)
			if r.Detail == "" || r.Detail != own {
				t.Errorf("row %q says %q, the command's own Short (without its person-only mark) is %q", strings.Join(words, " "), r.Detail, own)
			}
			if strings.Contains(r.Detail, "person only") {
				t.Errorf("row %q says %q: the person-only mark is not on a menu row", strings.Join(words, " "), r.Detail)
			}
			if strings.Contains(r.Detail, "\n") {
				t.Errorf("row %q says %q: one line", strings.Join(words, " "), r.Detail)
			}
			m.Key(term.Key{Kind: term.KeyHome})
			for range i {
				m.Key(term.Key{Kind: term.KeyDown})
			}
			if res, _ := m.Key(term.Key{Kind: term.KeyEnter}); res == interactive.Stay { // a group: its level opens
				walk(words)
				m.Key(term.Key{Kind: term.KeyEsc})
			}
		}
	}
	walk(nil)
	if rows < 100 {
		t.Fatalf("only %d rows were checked: the walk did not reach the tree", rows)
	}
	top := map[string]string{}
	for _, r := range mainMenu(t).List().Shown() {
		top[r.Value] = r.Detail
	}
	for _, word := range []string{"doctor", "export", "import", "list", "status", "test", "update"} {
		if top[word] == "" {
			t.Errorf("the main menu row %q says nothing", word)
		}
	}
}

// mainMenu is the main menu of the real tree with its text.
func mainMenu(t *testing.T) *interactive.Menu {
	t.Helper()
	m := interactive.NewMenu(treeLeaves(tcl))
	m.SetText(treeText(tcl))
	return m
}
