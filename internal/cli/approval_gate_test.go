package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/engine"
)

// gateWindows makes tcl an AI agent's call whose approval window is played
// by the test: every window's text is kept, and the person answers allow
// (shown is false for no screen). The desktop is one where the click-only
// window opens (clickForgeable is false), with no approval code.
func gateWindows(t *testing.T, allow, shown bool) *[]string {
	t.Helper()
	setHome(t, t.TempDir())
	for _, k := range []string{"KOMANDO_NO_DIALOG", "SSH_CONNECTION", "SSH_TTY", "DISPLAY", "WAYLAND_DISPLAY"} {
		t.Setenv(k, "")
	}
	savedArgs, savedOS, savedAsk := tcl.args, desktopOS, askOnScreen
	t.Cleanup(func() {
		tcl.args, desktopOS, askOnScreen = savedArgs, savedOS, savedAsk
		setGate(tcl, false, gateDryRun, gateYes, gateAllowDangerous)
		tcl.out.Reset()
		resetApproval()
	})
	desktopOS = "windows"
	tcl.args = []string{"komando", "host", "ssh", "remove", "web1", "--yes"}
	var texts []string
	askOnScreen = func(_ *call, text string) (bool, bool) { texts = append(texts, text); return allow && shown, shown }
	setCallerEnv(t, "CLAUDECODE", "1")
	return &texts
}

// TestApprovalGate: one approval covers what its window showed and no
// more. A body, a named program or a reason the window did not show asks
// again; a window that cannot show the command is not opened; no screen,
// a gate with nobody to ask, and a dry run each decide without a click.
func TestApprovalGate(t *testing.T) {
	t.Run("a yes for one body does not cover another", func(t *testing.T) {
		texts := gateWindows(t, true, true)
		setGate(tcl, true, gateYes)
		a, b := []byte("echo one\n"), []byte("rm -rf /srv/app\n")
		noteApprovalScript(tcl, scriptLabel("the script", "./run.sh"), a)
		if !tcl.yesOK() || len(*texts) != 1 {
			t.Fatalf("first body: %d windows", len(*texts))
		}
		// the same label, other content: a new window shows the new body
		noteApprovalScript(tcl, scriptLabel("the script", "./run.sh"), b)
		if !tcl.yesOK() || len(*texts) != 2 {
			t.Fatalf("a changed body was covered by the first yes: %d windows", len(*texts))
		}
		sum := sha256.Sum256(b)
		if !strings.Contains((*texts)[1], hex.EncodeToString(sum[:])) || !strings.Contains((*texts)[1], "rm -rf /srv/app") {
			t.Errorf("the second window does not show the new body:\n%s", (*texts)[1])
		}
		// both bodies shown: the first one again asks nothing
		noteApprovalScript(tcl, scriptLabel("the script", "./run.sh"), a)
		if !tcl.yesOK() || len(*texts) != 2 {
			t.Errorf("a body already shown asked again: %d windows", len(*texts))
		}
	})

	t.Run("a yes for one program does not cover another", func(t *testing.T) {
		texts := gateWindows(t, true, true)
		setGate(tcl, true, gateYes)
		for i, c := range []struct {
			what    string
			windows int
		}{{"the program /usr/local/bin/a", 1}, {"the program /usr/local/bin/b", 2}, {"the program /usr/local/bin/a", 2}, {"", 2}} {
			if !tcl.yesOKFor(c.what) || len(*texts) != c.windows {
				t.Errorf("%d %q: %d windows, want %d", i, c.what, len(*texts), c.windows)
			}
		}
		if !strings.Contains((*texts)[1], "/usr/local/bin/b") {
			t.Errorf("the second window does not name the program:\n%s", (*texts)[1])
		}
	})

	t.Run("a new reason asks again", func(t *testing.T) {
		texts := gateWindows(t, true, true)
		setGate(tcl, true, gateYes)
		for i, c := range []struct {
			why     []string
			windows int
		}{{[]string{"rule A"}, 1}, {[]string{"rule A", " "}, 1}, {[]string{"rule B"}, 2}, {nil, 2}} {
			if !tcl.yesOK(c.why...) || len(*texts) != c.windows {
				t.Errorf("%d %q: %d windows, want %d", i, c.why, len(*texts), c.windows)
			}
		}
	})

	t.Run("the keys", func(t *testing.T) {
		gateWindows(t, true, true)
		if k := shownKeys(tcl, "", []string{"", "  "}); k != nil {
			t.Errorf("no what, blank reasons: %q", k)
		}
		body := []byte("echo hi\n")
		sum := sha256.Sum256(body)
		noteApprovalScript(tcl, "the script ./x.sh", body)
		want := []string{"the program /bin/x", "body the script ./x.sh " + hex.EncodeToString(sum[:]), "why rule A"}
		if k := shownKeys(tcl, "the program /bin/x", []string{" rule A "}); !slices.Equal(k, want) {
			t.Errorf("keys %q, want %q", k, want)
		}
	})

	t.Run("a no stands for the whole command", func(t *testing.T) {
		texts := gateWindows(t, false, true)
		setGate(tcl, true, gateYes, gateAllowDangerous)
		if tcl.yesOK("rule A") || tcl.dangerOK("rule B") || tcl.yesOKFor("the program /bin/x") || len(*texts) != 1 {
			t.Errorf("after a no: %d windows", len(*texts))
		}
		if w := tcl.sess.Window().Why; w != "denied" {
			t.Errorf("why %q", w)
		}
	})

	t.Run("each flag's check", func(t *testing.T) {
		texts := gateWindows(t, true, true)
		if tcl.dangerOK() || tcl.yesOK() || len(*texts) != 0 {
			t.Fatalf("a flag not typed counted: %d windows", len(*texts))
		}
		setGate(tcl, true, gateAllowDangerous)
		if !tcl.dangerOK("deletes files") || len(*texts) != 1 {
			t.Fatalf("--allow-dangerous: %d windows", len(*texts))
		}
		if !strings.Contains((*texts)[0], "--allow-dangerous skips") || !strings.Contains((*texts)[0], "deletes files") {
			t.Errorf("window:\n%s", (*texts)[0])
		}
		resetApproval()
		if !tcl.personAllows("--yes", "rule A") || len(*texts) != 2 || !strings.Contains((*texts)[1], "--yes skips") {
			t.Errorf("personAllows: %d windows", len(*texts))
		}
		if !tcl.gate().personAllows("--yes", "rule A") || len(*texts) != 2 {
			t.Errorf("the gate's personAllows asked again: %d windows", len(*texts))
		}
	})

	t.Run("a protected target names --yes too", func(t *testing.T) {
		texts := gateWindows(t, true, true)
		setGate(tcl, true, gateAllowDangerous, gateYes)
		if !tcl.dangerAndYesOK("", "deletes files") || len(*texts) != 1 {
			t.Fatalf("no protected target: %d windows", len(*texts))
		}
		if strings.Contains((*texts)[0], "--yes skips") {
			t.Errorf("no protected target, but the window names --yes:\n%s", (*texts)[0])
		}
		resetApproval()
		if !tcl.dangerAndYesOK("web1 is protected", "deletes files") || len(*texts) != 2 {
			t.Fatalf("protected: %d windows", len(*texts))
		}
		for _, want := range []string{"--yes skips", "--allow-dangerous skips", "web1 is protected", "deletes files"} {
			if !strings.Contains((*texts)[1], want) {
				t.Errorf("protected: no %q in\n%s", want, (*texts)[1])
			}
		}
		resetApproval()
		setGate(tcl, false, gateYes)
		if !tcl.dangerAndYesOK("web1 is protected", "deletes files") || len(*texts) != 3 || strings.Contains((*texts)[2], "--yes skips") {
			t.Errorf("protected without --yes: %d windows", len(*texts))
		}
		resetApproval()
		setGate(tcl, false, gateAllowDangerous)
		if tcl.dangerAndYesOK("web1 is protected") || len(*texts) != 3 {
			t.Errorf("without --allow-dangerous: %d windows", len(*texts))
		}
	})

	t.Run("no screen", func(t *testing.T) {
		texts := gateWindows(t, true, false)
		setGate(tcl, true, gateYes)
		if tcl.yesOK() || len(*texts) != 1 {
			t.Fatalf("no screen: %d windows", len(*texts))
		}
		if w := tcl.sess.Window().Why; w != "no-screen" {
			t.Errorf("why %q, want no-screen", w)
		}
	})

	t.Run("no window where no window can show", func(t *testing.T) {
		texts := gateWindows(t, true, false)
		setGate(tcl, true, gateYes)
		desktopOS = "linux"
		t.Setenv("DISPLAY", ":0")
		for _, k := range []string{"KOMANDO_NO_DIALOG", "SSH_CONNECTION", "SSH_TTY"} {
			t.Run(k, func(t *testing.T) {
				t.Setenv(k, "1")
				resetApproval()
				if clickForgeable(tcl) {
					t.Errorf("%s: click-forgeable", k)
				}
				n := len(*texts)
				if tcl.yesOK() || len(*texts) != n+1 || tcl.sess.Window().Why != "no-screen" {
					t.Errorf("%s: why %q, %d windows", k, tcl.sess.Window().Why, len(*texts)-n)
				}
			})
		}
		for goos, want := range map[string]bool{"linux": true, "openbsd": true, "windows": false, "plan9": false} {
			desktopOS = goos
			if got := clickForgeable(tcl); got != want {
				t.Errorf("%s with DISPLAY: click-forgeable %v, want %v", goos, got, want)
			}
		}
	})

	t.Run("the call's own ask", func(t *testing.T) {
		texts := gateWindows(t, false, true)
		c := testCall()
		c.begin(nil)
		setTestCaller(c, engine.Caller{Kind: engine.Agent, Agent: "Claude Code"})
		setGate(c, true, gateYes)
		var asked []string
		c.ask = func(text string) (bool, bool) { asked = append(asked, text); return true, true }
		if !c.yesOK() || len(asked) != 1 || len(*texts) != 0 {
			t.Errorf("the call's ask: %d, the screen: %d", len(asked), len(*texts))
		}
	})

	t.Run("a gate with nobody to ask", func(t *testing.T) {
		// a call that never stored a gate reads one without hooks (noGate);
		// the helpers change a copy of it
		noHooks := func() *call {
			c := &call{}
			if c.gate().hooks != nil {
				t.Fatal("the call's gate has hooks")
			}
			return c
		}
		agent := engine.Caller{Kind: engine.Agent, Agent: "Claude Code"}
		c := noHooks()
		setTestCaller(c, agent)
		setGate(c, true, gateYes, gateAllowDangerous)
		if g := c.gate(); g.yesOK() || g.dangerOK() || g.personAllows("--yes") {
			t.Error("an agent's gate without hooks allowed")
		}
		c = noHooks()
		setTestCaller(c, engine.Caller{Kind: engine.Script})
		setGate(c, true, gateYes)
		if !c.gate().yesOK() {
			t.Error("a script's --yes did not count")
		}
		c = noHooks()
		setTestCaller(c, agent)
		setGate(c, true, gateYes, gateDryRun)
		if !c.gate().yesOK() {
			t.Error("a dry run asked")
		}
	})

	t.Run("a command line the window cannot show", func(t *testing.T) {
		texts := gateWindows(t, true, true)
		setGate(tcl, true, gateYes)
		for _, c := range []struct {
			name string
			args []string
			why  string
		}{
			{"bidi override", []string{"host", "ssh", "exec", "web1", "--", "echo \u202eolleh"}, "U+202E"},
			{"zero width", []string{"host", "ssh", "exec", "web1", "--", "rm\u200b -rf /"}, "U+200B"},
			{"too long", []string{"host", "ssh", "exec", "web1", "--", strings.Repeat("x", approvalMaxLen)}, "more than the 500"},
			{"not text", []string{"host", "ssh", "exec", "web1", "--", "echo \xff"}, "not valid text"},
		} {
			tcl.args = append([]string{"komando"}, c.args...)
			resetApproval()
			if tcl.yesOK() || len(*texts) != 0 {
				t.Errorf("%s: %d windows", c.name, len(*texts))
			}
			if w := tcl.sess.Window(); w.Why != "unshowable" || !strings.Contains(w.Unshown, c.why) {
				t.Errorf("%s: why %q, unshown %q", c.name, w.Why, w.Unshown)
			}
		}
	})

	t.Run("the window shows a noted argument in its other form", func(t *testing.T) {
		gateWindows(t, true, true)
		typed := "SELECT * FROM u WHERE pw = 'S3cretLiteral'"
		tcl.args = []string{"komando", "database", "postgres", "query", "db1", typed}
		noteWindowArg(tcl, typed, "SELECT * FROM u WHERE pw = '…'")
		if l := windowLine(tcl); strings.Contains(l, "S3cretLiteral") || !strings.Contains(l, "…") {
			t.Errorf("window line %q", l)
		}
		if l := commandLine(tcl); !strings.Contains(l, "S3cretLiteral") {
			t.Errorf("command line %q", l)
		}
	})

	t.Run("a dry run records the stop", func(t *testing.T) {
		gateWindows(t, true, true)
		noAgent(t)
		tcl.out.Reset()
		setGate(tcl, true, gateDryRun)
		e := approvalErr(tcl, "PROTECTED_TARGET", "web1 is protected")
		if err := tcl.policyStop(e); err != nil {
			t.Fatalf("a dry run stopped: %v", err)
		}
		if b := tcl.out.Blocked(); b == nil || b.Code != e.Code || b.Message != e.Message || !strings.HasPrefix(e.Hint, "run it again without --dry-run and with --yes") {
			t.Errorf("blocked %v, hint %q", tcl.out.Blocked(), e.Hint)
		}
		setGate(tcl, false, gateDryRun)
		if err := tcl.policyStop(e); err != e {
			t.Errorf("a real run did not stop: %v", err)
		}
		nowhere := &call{}
		setGate(nowhere, true, gateDryRun)
		if nowhere.gate().hooks != nil || nowhere.gate().policyStop(e) != e {
			t.Error("a gate without hooks has nowhere to record a stop")
		}
	})
}

// The macOS window closes its debug log when it is done: no file of this
// process stays open after the window.
func TestApprovalDebugLogClosed(t *testing.T) {
	unixOnly(t, "open files are listed in /dev/fd")
	debugRunDir(t)
	t.Setenv(approvalDebugEnv, "1")
	saved := askMac
	t.Cleanup(func() { askMac = saved; resetApproval() })
	askMac = func(_ approvalView, w io.Writer) (macOutcome, bool) {
		if w == nil {
			t.Error("no debug log")
		}
		return macDenied, true
	}
	open := func() int {
		fds, err := os.ReadDir("/dev/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(fds)
	}
	before := open()
	if allowed, shown := askMacWindow(tcl, "text"); allowed || !shown {
		t.Errorf("allowed %v, shown %v", allowed, shown)
	}
	if after := open(); after != before {
		t.Errorf("%d files open after the window, %d before", after, before)
	}
}
