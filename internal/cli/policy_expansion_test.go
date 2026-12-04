package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/policy"
	"github.com/sgnd/komando/internal/store"
)

// The agent guard reads a line with its own reader (guard_shell.go): a
// command that starts with an expansion that is empty when it runs is the
// command after it there too, so what the guard refuses without the
// expansion it refuses with it.
func TestGuardReadsACommandAfterAnExpansion(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, line := range []string{"cat ~/.komando/store.db", "rm -rf ~/.komando", "printenv"} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home); !d.Deny {
			t.Fatalf("%s: the guard does not refuse it without an expansion", line)
		}
		for _, p := range []string{"$(true) ", "`true` ", "${x:-} ", "$UNSET ", "$@ ", "$(true)"} {
			if d := checkTool(tcl, "Bash", map[string]any{"command": p + line}, home, home); !d.Deny {
				t.Errorf("%q: the guard lets it through", p+line)
			}
		}
	}
}

// A command that starts with an expansion stops on the rule of the command
// after it, and the approval window shows the line as it was typed.
func TestApprovalWindowShowsALineThatStartsWithAnExpansion(t *testing.T) {
	saved := tcl.args
	t.Cleanup(func() { tcl.args = saved; setGate(tcl, false, gateAllowDangerous, gateYes) })
	setCallerEnv(t, "CLAUDECODE", "1")
	var texts []string
	savedAsk := askOnScreen
	askOnScreen = func(_ *call, text string) (bool, bool) { texts = append(texts, text); return false, true }
	t.Cleanup(func() { askOnScreen = savedAsk; resetApproval() })
	st := &store.State{Hosts: map[string]*store.Host{"web": {Name: "web", Address: "10.0.0.1"}}}
	setGate(tcl, true, gateAllowDangerous, gateYes)
	for _, cmd := range []string{"$(true) rm -rf /var/lib", "$UNSET rm -rf /var/lib", "${x:-}rm -rf /var/lib"} {
		resetApproval()
		texts = nil
		tcl.args = []string{"komando", "host", "ssh", "exec", "web", "--allow-dangerous", "--", cmd}
		if err := Guard(tcl, st, []*store.Host{st.Hosts["web"]}, cmd, true); err == nil {
			t.Errorf("%q: the person said no, but it passed", cmd)
		}
		if len(texts) != 1 {
			t.Errorf("%q: %d windows, want 1", cmd, len(texts))
			continue
		}
		for _, want := range []string{"komando host ssh exec web --allow-dangerous -- '" + cmd + "'\n", "Why komando asks: [rm-system-dir"} {
			if !strings.Contains(texts[0], want) {
				t.Errorf("%q: window text has no %q: %q", cmd, want, texts[0])
			}
		}
	}
}

// A read-only key reads a command by its own list of known programs
// (readonly.go): a first word that is an expansion is not on it, so the
// command after it is refused too.
func TestReadOnlyKeyRefusesACommandAfterAnExpansion(t *testing.T) {
	for _, p := range []string{"$(true) ", "`true` ", "${x:-} ", "$UNSET ", "$@ ", "$(true)", "${x}"} {
		for _, cmd := range []string{"rm -rf /app/data", "systemctl restart nginx", "tee /etc/hosts"} {
			if why := readOnlyCheck(p+cmd, 0); why == "" {
				t.Errorf("%q: a read-only key lets it through", p+cmd)
			}
		}
	}
}

// A protected server asks for every command komando does not know only
// reads, whatever the destructive-command policy reads in it: the question
// is decided by the read-only list (--read-only, readOnlyMutates), not by
// the rules. Here for lines the rules read as nothing, for a person at a
// terminal, a script and an AI agent, on a protected and an unprotected
// server.
func TestProtectedServerAsksWhatTheRulesReadAsNothing(t *testing.T) {
	st := &store.State{Hosts: map[string]*store.Host{
		"prod": {Name: "prod", Address: "10.0.0.1", Protected: true},
		"web":  {Name: "web", Address: "10.0.0.2"},
	}}
	prod, web := []*store.Host{st.Hosts["prod"]}, []*store.Host{st.Hosts["web"]}
	saved, savedAsk := tcl.args, askOnScreen
	t.Cleanup(func() { tcl.args, askOnScreen = saved, savedAsk; setGate(tcl, false, gateYes); resetApproval() })
	var windows int
	answer := false
	askOnScreen = func(_ *call, _ string) (bool, bool) { windows++; return answer, true }
	code := func(err error) string {
		if err == nil {
			return ""
		}
		return toErr(err).Code
	}
	for _, line := range []string{"touch /srv/app/flag", "$X /srv/app/flag"} {
		if hits := policy.Check(line, nil); len(hits) > 0 {
			t.Fatalf("%q: the rules read %s; the test needs a line they read as nothing", line, hits[0].ID)
		}
		if !readOnlyMutates(line, nil) {
			t.Fatalf("%q: on the read-only list", line)
		}
		tcl.args = []string{"komando", "host", "ssh", "exec", "prod", "--", line}
		guard := func(hosts []*store.Host, yes bool) string {
			resetApproval()
			tcl.askedAbout = nil
			setGate(tcl, yes, gateYes)
			return code(Guard(tcl, st, hosts, line, true))
		}
		// a script: no terminal, no agent
		t.Run("script "+line, func(t *testing.T) {
			noAgent(t)
			if c := guard(prod, false); c != "PROTECTED_TARGET" {
				t.Errorf("protected, no --yes: %q, want PROTECTED_TARGET", c)
			}
			if c := guard(prod, true); c != "" {
				t.Errorf("protected, --yes: %q", c)
			}
			if c := guard(web, false); c != "" {
				t.Errorf("unprotected: %q", c)
			}
		})
		// a person at a terminal: asked, and the answer decides
		t.Run("person "+line, func(t *testing.T) {
			personTypes(t, "n")
			if c := guard(prod, false); c != "PROTECTED_TARGET" || !slices.Equal(tcl.askedAbout, []string{"prod"}) {
				t.Errorf("protected, answered no: %q, asked about %v", c, tcl.askedAbout)
			}
			personTypes(t, "y")
			if c := guard(prod, false); c != "" {
				t.Errorf("protected, answered yes: %q", c)
			}
			personTypes(t, "y")
			if c := guard(web, false); c != "" || len(tcl.askedAbout) > 0 {
				t.Errorf("unprotected: %q, asked about %v", c, tcl.askedAbout)
			}
		})
		// an AI agent: --yes opens the window on the person's screen
		t.Run("agent "+line, func(t *testing.T) {
			setCallerEnv(t, "CLAUDECODE", "1")
			windows, answer = 0, false
			if c := guard(prod, false); c != "PROTECTED_TARGET" || windows != 0 {
				t.Errorf("protected, no --yes: %q, %d windows", c, windows)
			}
			if c := guard(prod, true); c != "PROTECTED_TARGET" || windows != 1 {
				t.Errorf("protected, --yes, the person says no: %q, %d windows", c, windows)
			}
			answer = true
			if c := guard(prod, true); c != "" || windows != 2 {
				t.Errorf("protected, --yes, the person says yes: %q, %d windows", c, windows)
			}
			if c := guard(web, false); c != "" || windows != 2 {
				t.Errorf("unprotected: %q, %d windows", c, windows)
			}
		})
	}
	// only a line komando knows only reads skips the question
	for line, mutates := range map[string]bool{"cat /etc/hostname": false, "uptime": false, "$X /etc/hostname": true, "touch /srv/app/flag": true} {
		if got := readOnlyMutates(line, nil); got != mutates {
			t.Errorf("readOnlyMutates(%q) = %v, want %v", line, got, mutates)
		}
	}
	// the same for a snippet and for a Windows target, end to end: the
	// servers are not there, so a command the gate lets through fails on
	// the connection, after the gate
	invHome(t)
	mustRun(t, "host", "ssh", "add", "prod", "u@127.0.0.1:1", "--protected")
	mustRun(t, "host", "ssh", "add", "web", "u@127.0.0.1:2")
	mustRun(t, "host", "ssh", "add", "winprod", `Administrator@127.0.0.1:3`, "--os", "windows", "--protected")
	mustRun(t, "host", "ssh", "add", "winweb", `Administrator@127.0.0.1:4`, "--os", "windows")
	mustRun(t, "snippet", "create", "note", "touch /srv/app/flag")
	mustRun(t, "snippet", "create", "peek", "cat /etc/hostname", "--read-only")
	winLine := `New-Item -ItemType File C:\app\flag`
	for _, line := range []string{"touch /srv/app/flag", "cat /etc/hostname", winLine} {
		if hits := policy.Check(line, nil); len(hits) > 0 {
			t.Fatalf("%q: the rules read %s", line, hits[0].ID)
		}
	}
	stopped := func(c string) bool { return c == "PROTECTED_TARGET" || c == "DECLINED" }
	passed := func(c string) bool {
		return !stopped(c) && !slices.Contains([]string{"POLICY_BLOCKED", "READ_ONLY_VIOLATION", "USAGE", "NEEDS_PERSON"}, c)
	}
	run := func(args ...string) string {
		tcl.askedAbout = nil
		if _, e := invRun(t, args...); e != nil {
			return e.Code
		}
		return ""
	}
	withYes := func(args []string) []string { // before -- : after it, --yes is a word of the command
		if i := slices.Index(args, "--"); i >= 0 {
			return slices.Concat(args[:i], []string{"--yes"}, args[i:])
		}
		return append(slices.Clone(args), "--yes")
	}
	type row struct {
		args  []string
		asks  bool // the protected question stops it unless allowed
		label string
	}
	rows := []row{
		{[]string{"snippet", "exec", "note", "prod"}, true, "snippet, protected"},
		{[]string{"snippet", "exec", "note", "web"}, false, "snippet, unprotected"},
		{[]string{"snippet", "exec", "peek", "prod"}, false, "read-only snippet, protected"},
		{[]string{"host", "ssh", "exec", "winprod", "--", winLine}, true, "Windows, protected"},
		{[]string{"host", "ssh", "exec", "winweb", "--", winLine}, false, "Windows, unprotected"},
		{[]string{"host", "ssh", "exec", "winprod", "--read-only", "--", `Get-ChildItem C:\`}, false, "Windows --read-only read, protected"},
	}
	t.Run("script, snippets and Windows", func(t *testing.T) {
		noAgent(t)
		for _, r := range rows {
			c := run(r.args...)
			if r.asks && c != "PROTECTED_TARGET" || !r.asks && !passed(c) {
				t.Errorf("%s: %q", r.label, c)
			}
			if r.asks {
				if c := run(withYes(r.args)...); !passed(c) {
					t.Errorf("%s, --yes: %q", r.label, c)
				}
			}
		}
	})
	t.Run("person, snippets and Windows", func(t *testing.T) {
		for _, r := range rows {
			personTypes(t, "n")
			c := run(r.args...)
			if r.asks && (!stopped(c) || len(tcl.askedAbout) == 0) || !r.asks && (!passed(c) || len(tcl.askedAbout) > 0) {
				t.Errorf("%s, answered no: %q, asked about %v", r.label, c, tcl.askedAbout)
			}
			if r.asks {
				personTypes(t, "y")
				if c := run(r.args...); !passed(c) {
					t.Errorf("%s, answered yes: %q", r.label, c)
				}
			}
		}
	})
	t.Run("agent, snippets and Windows", func(t *testing.T) {
		texts := windowText(t, false) // the person says no
		for _, r := range rows {
			*texts = nil
			c := run(r.args...)
			if r.asks && (c != "PROTECTED_TARGET" || len(*texts) != 0) || !r.asks && (!passed(c) || len(*texts) != 0) {
				t.Errorf("%s: %q, %d windows", r.label, c, len(*texts))
			}
			if r.asks {
				if c := run(withYes(r.args)...); !stopped(c) || len(*texts) != 1 {
					t.Errorf("%s, --yes, the person says no: %q, %d windows", r.label, c, len(*texts))
				}
			}
		}
	})
	// --read-only skips the question only for a line the read-only list
	// reads whole: a line that changes something after a here-document is
	// refused, for every caller
	hidden := []string{
		"cat <<\"$x\"EOF\nx\n$xEOF\nrm -rf /app/data",
		"cat <<$x\\EOF\nx\n$xEOF\nrm -rf /app/data",
		"cat <<-\"$x\"EOF\nx\n\t$xEOF\nrm -rf /app/data",
	}
	for _, caller := range []string{"script", "person", "agent"} {
		t.Run("read-only, "+caller, func(t *testing.T) {
			switch caller {
			case "script":
				noAgent(t)
			case "person":
				personTypes(t, "y")
			case "agent":
				windowText(t, true)
			}
			for _, line := range hidden {
				if c := run("host", "ssh", "exec", "prod", "--read-only", "--", line); c != "READ_ONLY_VIOLATION" {
					t.Errorf("%q: %q, want READ_ONLY_VIOLATION", line, c)
				}
			}
		})
	}
}

// komando's facts read pending updates with apt's simulation: its line,
// plain and behind the timeout variable the facts script uses, names no
// rule (pkg-implicit-remove takes -o for this one setting only).
func TestFactsSimulationNamesNoRule(t *testing.T) {
	for _, line := range []string{aptSimCommand, "$T " + aptSimCommand, "timeout 60 " + aptSimCommand} {
		if hits := policy.Check(line, nil); len(hits) > 0 {
			t.Errorf("%q: %s", line, hits[0].ID)
		}
	}
}
