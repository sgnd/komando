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
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/engine"
	"github.com/sgnd/komando/internal/interactive"
)

// The switch stays off until the v0.18.0 cut: a person sees no screen yet.
func TestInteractiveSwitchOff(t *testing.T) {
	if interactiveOn {
		t.Fatal("the interactive mode is on before the cut (C162)")
	}
}

// TestInteractiveGate: the screen starts only when every condition holds;
// any one that fails gives no screen. Agent detection counts a variable
// whatever its value, so an agent told to clear it still gets no screen.
func TestInteractiveGate(t *testing.T) {
	type in struct {
		on, terminal, stdout, agent bool
		ci, term, format            string
		args                        []string
	}
	ok := in{on: true, terminal: true, stdout: true, term: "xterm-256color", format: "text", args: []string{"host", "ssh", "exec"}}
	if !screenGate(ok.on, ok.terminal, ok.stdout, ok.agent, ok.ci, ok.term, ok.format, ok.args) {
		t.Fatal("a person at a terminal with the switch on gets no screen")
	}
	for _, f := range []string{"", "auto", "text"} {
		if !screenGate(true, true, true, false, "", "xterm", f, nil) {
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
		{"an AI agent", func(c *in) { c.agent = true }},
		{"CI=1", func(c *in) { c.ci = "1" }},
		{"CI=true", func(c *in) { c.ci = "true" }},
		{"TERM=dumb", func(c *in) { c.term = "dumb" }},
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
			if screenGate(c.on, c.terminal, c.stdout, c.agent, c.ci, c.term, c.format, c.args) {
				t.Errorf("%s: the screen would start", tt.name)
			}
		})
	}
	for _, ci := range []string{"", "0", "false"} {
		if !screenGate(true, true, true, false, ci, "xterm", "text", nil) {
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
// the caller an agent, so the screen never starts for it.
func TestInteractiveGateAgentVars(t *testing.T) {
	for _, v := range engine.AgentVars() {
		for _, val := range []string{"", "0", "false", "1"} {
			lookup := func(k string) (string, bool) {
				if k == v {
					return val, true
				}
				return "", false
			}
			agent := engine.AgentName(lookup) != ""
			if !agent {
				t.Errorf("%s=%q is not an agent", v, val)
				continue
			}
			if screenGate(true, true, true, agent, "", "xterm", "text", nil) {
				t.Errorf("%s=%q gets the screen", v, val)
			}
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
	oldOn, oldTTY, oldOpen, oldLeaves := interactiveEnabled, stdoutIsTerminal, openScreen, interactiveLeaves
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
	tcl.terminal, tcl.stdin, tcl.out.Err = true, os.Stdin, &errBuf
	tcl.args = []string{"komando"}
	t.Cleanup(func() {
		interactiveEnabled, stdoutIsTerminal, openScreen, interactiveLeaves = oldOn, oldTTY, oldOpen, oldLeaves
		tcl.terminal, tcl.stdin, tcl.out.Err, tcl.out.W = oldTerm, oldIn, oldErr, oldW
		tcl.args = oldArgs
		tcl.askedScreen = false
	})
	tcl.askedScreen = false
	t.Setenv("TERM", "xterm-256color") // a case changes one of these
	t.Setenv("KOMANDO_OUTPUT", "")
	t.Setenv("CI", "")
	return &errBuf
}

// A person at a terminal with the switch on takes the menu: the words come
// back, the terminal is put back, the line is printed as a typed one is,
// and the audit will say the screen built it.
func TestInteractiveStartTakesTheMenu(t *testing.T) {
	s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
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
	// the owner's look: the name and what komando does, numbered rows, one key line
	for _, want := range []string{"komando\r\n", screenBanner[1], "> 1  host", "number jumps"} {
		if !strings.Contains(s.out.String(), want) {
			t.Errorf("the first screen has no %q:\n%q", want, s.out.String())
		}
	}
	if want := "$ komando host ssh list\n"; !strings.HasSuffix(errBuf.String(), want) {
		t.Errorf("stderr = %q, want it to end with %q", errBuf.String(), want)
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
			s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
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
	s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
	useScreen(t, s)
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("KOMANDO_OUTPUT", "")
	resetApproval()
	if _, err := interactiveStart(tcl, nil); err != nil || s.opened != 1 {
		t.Fatalf("a person at a terminal: opened %d times, %v", s.opened, err)
	}
}

// An AI agent never gets the screen, whatever its variable holds (empty,
// 0 and false still count), even at a terminal with the switch on.
func TestInteractiveStartNeverOpensForAnAgent(t *testing.T) {
	for _, v := range engine.AgentVars() {
		for _, val := range []string{"", "0", "false", "1"} {
			t.Run(v+"="+val, func(t *testing.T) {
				s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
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

// komando alone, as an agent at a terminal runs it with the switch on,
// ends as it does with the switch off, and no screen opens.
func TestInteractiveAgentGetsTodaysOutcome(t *testing.T) {
	run := func(t *testing.T, on bool) (int, int) {
		s := &screenStub{keys: keys(term.KeyEnter, term.KeyEnter, term.KeyEnter), end: io.EOF}
		useScreen(t, s)
		var stdout bytes.Buffer
		tcl.out.W = &stdout
		interactiveEnabled = func() bool { return on }
		code := executeArgs(nil)
		return code, s.opened
	}
	// the whole command, through execute, for the variables agents set most;
	// TestInteractiveStartNeverOpensForAnAgent covers every one of them
	for _, v := range []string{"CLAUDECODE", "KOMANDO_AGENT", "AI_AGENT"} {
		t.Run(v, func(t *testing.T) {
			setCallerEnv(t, v, "1")
			t.Setenv("TERM", "xterm-256color")
			t.Setenv("KOMANDO_OUTPUT", "")
			off, _ := run(t, false)
			on, opened := run(t, true)
			if opened != 0 {
				t.Fatalf("%s: the screen opened for an agent", v)
			}
			if on != off {
				t.Errorf("%s: exit code %d with the switch on, %d with it off", v, on, off)
			}
		})
	}
}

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
// hidden, under exactly the words the menu shows.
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
	if !slices.Equal(opens, []string{"interactiveStart"}) {
		t.Errorf("openScreen is called from %q, want only interactiveStart", opens)
	}
	if !slices.Equal(osCalls, []string{"var prompter_screen.go"}) {
		t.Errorf("term.OpenScreen is named in %q, want only the openScreen variable", osCalls)
	}
	if !gateBeforeOpen {
		t.Error("interactiveStart opens the screen before it asks screenGate")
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

// The banner is drawn whole in the smallest window the screen opens in:
// a line wider than it would be cut in the middle of a word.
func TestInteractiveBannerFitsTheSmallestWindow(t *testing.T) {
	for _, line := range screenBanner {
		if w := term.DisplayWidth(line); w > screenMin.MinWidth {
			t.Errorf("banner line %q is %d columns, the window is %d", line, w, screenMin.MinWidth)
		}
	}
}
