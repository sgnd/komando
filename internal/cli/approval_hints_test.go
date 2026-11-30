package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// hintFor is the hint approvalHint gives tcl for a stop with code and
// hint after a window that ended for why.
func hintFor(why, code, hint string) *out.Error {
	resetApproval()
	tcl.sess.SetWhy(why)
	e := out.Errf(out.ExitPolicy, code, hint, "web1 is protected")
	approvalHint(tcl, e)
	return e
}

// TestApprovalHints: an AI agent is told what happened at the window and
// what to do next. Where a person said no or did not answer, it is told
// not to retry; where no window could be shown, to have the person run
// the command themselves.
func TestApprovalHints(t *testing.T) {
	setHome(t, t.TempDir())
	saved := tcl.args
	t.Cleanup(func() { tcl.args = saved; tcl.body = nil; resetApproval() })
	tcl.args = []string{"komando", "host", "ssh", "remove", "web1", "--yes"}
	line := "komando host ssh remove web1 --yes"

	t.Run("agent, by why", func(t *testing.T) {
		setCallerEnv(t, "CLAUDECODE", "1")
		for _, c := range []struct {
			why  string
			want []string
		}{
			{"denied", []string{"the user clicked Deny", "do not retry"}},
			{"denied-key", []string{"Esc or Cmd-W", "Do not retry on your own"}},
			{"no-answer", []string{"nobody answered komando's window within 2 minutes", "do not retry before they say so"}},
			{"wrong-code", []string{"the code typed in komando's window was wrong or missing", "ask the user whether to try again"}},
			{"code-used", []string{"already used for another approval", "a code works once", "next code their app shows"}},
			{"needs-code", []string{"komando config approval-code", "run this exact command there: " + line}},
			{"ax-trusted", []string{"Accessibility permission", "run this exact command in their own terminal: " + line}},
			{"owner-failed", []string{"did not confirm with Touch ID", "do not retry"}},
			{"owner-timeout", []string{"within 50 seconds", "do not retry before they say so"}},
			{"no-screen", []string{"could not show the user an approval window (no screen)", "run this exact command in their own terminal: " + line}},
		} {
			e := hintFor(c.why, "PROTECTED_TARGET", "add --yes")
			for _, w := range c.want {
				if !strings.Contains(e.Hint, w) {
					t.Errorf("%s: no %q in %q", c.why, w, e.Hint)
				}
			}
			if e.Code != "PROTECTED_TARGET" {
				t.Errorf("%s: code %s", c.why, e.Code)
			}
		}
	})

	t.Run("agent, too long", func(t *testing.T) {
		setCallerEnv(t, "CLAUDECODE", "1")
		resetApproval()
		tcl.sess.SetWhy("too-long")
		tcl.sess.SetUnshown("the input is long")
		e := out.Errf(out.ExitPolicy, "PROTECTED_TARGET", "add --yes", "web1 is protected")
		approvalHint(tcl, e)
		if e.Code != "SHORTER_SCRIPT_REQUIRED" || e.Hint != "komando did not ask the user in its window, because the input is long. "+tooLongAdvice(bodyInput) {
			t.Errorf("no body: %s %q", e.Code, e.Hint)
		}
		resetApproval()
		noteApprovalScript(tcl, "the script ./a.sh", []byte("true\n"))
		tcl.sess.SetWhy("too-long")
		tcl.sess.SetUnshown("the script is long")
		e = out.Errf(out.ExitPolicy, "PROTECTED_TARGET", "add --yes", "web1 is protected")
		approvalHint(tcl, e)
		if !strings.HasSuffix(e.Hint, tooLongAdvice(bodyScript)) {
			t.Errorf("a script: %q", e.Hint)
		}
	})

	t.Run("agent, no window asked", func(t *testing.T) {
		setCallerEnv(t, "CLAUDECODE", "1")
		final := hintFor("", "PROTECTED_TARGET", "h")
		final.Hint = "h"
		final.NoFlag()
		approvalHint(tcl, final)
		if final.Hint != "h" {
			t.Errorf("a final stop: %q", final.Hint)
		}
		for _, code := range []string{"REVEAL_NEEDS_TERMINAL", "NEEDS_PERSON"} {
			if e := hintFor("", code, "h"); e.Hint != "h" {
				t.Errorf("%s: %q", code, e.Hint)
			}
		}
		for _, code := range []string{"WRITE_REQUIRES_FLAG", "READ_ONLY_VIOLATION", "DB_BYTES_LIMIT"} {
			if e := hintFor("", code, "add --write"); e.Hint != "add --write. komando does not ask the user about this, so ask them first and go on only when they agree" {
				t.Errorf("%s: %q", code, e.Hint)
			}
		}
		if e := hintFor("", "PROTECTED_TARGET", "h"); e.Hint != approvalText(tcl, []string{"--yes"}, true, false) {
			t.Errorf("a flag lifts it: %q", e.Hint)
		}
		said := "add the flag; komando asks the user in a window"
		if e := hintFor("", "SOME_STOP", said); e.Hint != said {
			t.Errorf("a hint that says so: %q", e.Hint)
		}
		if e := hintFor("", "SOME_STOP", "add --force"); e.Hint != "add --force. Tell the user what you want to do and why; when you add the flag, komando asks the user in a window on their screen" {
			t.Errorf("any other stop: %q", e.Hint)
		}
	})

	t.Run("not an agent", func(t *testing.T) {
		noAgent(t)
		if e := hintFor("", "SOME_STOP", "add --force"); e.Hint != "add --force" {
			t.Errorf("a person's stop no flag lifts: %q", e.Hint)
		}
		if e := hintFor("", "PROTECTED_TARGET", "h"); e.Hint != "check with --dry-run, then run it again with --yes: `"+line+"`" {
			t.Errorf("a person's protected target: %q", e.Hint)
		}
	})

	t.Run("not a stop", func(t *testing.T) {
		setCallerEnv(t, "CLAUDECODE", "1")
		approvalHint(tcl, nil)
		resetApproval()
		tcl.sess.SetWhy("denied")
		e := out.Errf(out.ExitUsage, "BAD_ARGS", "h", "m")
		approvalHint(tcl, e)
		if e.Hint != "h" {
			t.Errorf("a usage error: %q", e.Hint)
		}
	})

	t.Run("the one approval hint", func(t *testing.T) {
		noAgent(t)
		for _, e := range []*out.Error{
			nil,
			out.Errf(out.ExitUsage, "PROTECTED_TARGET", "h", "m"),
			out.Errf(out.ExitPolicy, "PROTECTED_TARGET", "h", "m").NoFlag(),
			out.Errf(out.ExitPolicy, "SOME_STOP", "h", "m"),
			out.Errf(out.ExitPolicy, "REVEAL_NEEDS_PERSON", "h", "m"),
		} {
			if stdApprovalHint(tcl, e) || (e != nil && e.Hint != "h") {
				t.Errorf("%v: rewritten", e)
			}
		}
		e := out.Errf(out.ExitPolicy, "POLICY_BLOCKED", "h", "m").Need("--yes")
		if !stdApprovalHint(tcl, e) || e.Hint != "check with --dry-run, then run it again with --allow-dangerous and --yes: `komando host ssh remove web1 --yes --allow-dangerous`" {
			t.Errorf("hint %q", e.Hint)
		}
	})

	t.Run("approvalText", func(t *testing.T) {
		y := []string{"--yes"}
		for _, c := range []struct {
			args       []string
			agent, dry bool
			want       string
		}{
			{[]string{"host", "ssh", "remove", "web1", "--dry-run"}, true, true, "ask the user; once they agree, run it again without --dry-run and with --yes (komando then asks them in a window on their screen)"},
			{[]string{"host", "ssh", "remove", "web1"}, true, false, "check with --dry-run, ask the user; once they agree, run it again with --yes (komando then asks them in a window on their screen)"},
			{[]string{"host", "ssh", "remove", "web1", "--dry-run"}, false, true, "run it again without --dry-run and with --yes: `komando host ssh remove web1 --yes`"},
			{[]string{"host", "ssh", "remove", "web1", "--dry-run=true", "--force"}, false, true, "run it again without --dry-run and with --yes: `komando host ssh remove web1 --force --yes`"},
			{[]string{"host", "ssh", "exec", "web1", "--dry-run", "--", "reboot"}, false, true, "run it again without --dry-run and with --yes (before the --)"},
			{[]string{"fs", "write", "web1", "/etc/x", "--dry-run", "--content=S3cret"}, false, true, "run it again without --dry-run and with --yes"},
			{[]string{"host", "ssh", "exec", "web1", "--", "reboot"}, false, false, "check with --dry-run, then run it again with --yes (before the --)"},
			{[]string{"fs", "write", "web1", "/etc/x", "--password=S3cret"}, false, false, "check with --dry-run, then run it again with --yes"},
			{[]string{"host", "ssh", "remove", "web1", "--force"}, false, false, "check with --dry-run, then run it again with --yes: `komando host ssh remove web1 --force --yes`"},
		} {
			tcl.args = append([]string{"komando"}, c.args...)
			if got := approvalText(tcl, y, c.agent, c.dry); got != c.want {
				t.Errorf("%v agent %v dry %v:\n got %q\nwant %q", c.args, c.agent, c.dry, got, c.want)
			}
		}
	})

	t.Run("lineWith", func(t *testing.T) {
		for _, c := range []struct {
			args, flags []string
			dropDry     bool
			want        string
		}{
			{[]string{"a", "--yes", "--", "b", "--yes"}, []string{"--yes", "--allow-dangerous"}, false, "komando a --yes --allow-dangerous -- b --yes"},
			{[]string{"a", "--dry-run", "--dry-run=true"}, []string{"--yes"}, true, "komando a --yes"},
			{[]string{"a", "--dry-run"}, []string{"--yes"}, false, "komando a --dry-run --yes"},
		} {
			if got := lineWith(c.args, c.flags, c.dropDry); got != c.want {
				t.Errorf("%v %v: %q, want %q", c.args, c.flags, got, c.want)
			}
		}
		if beforeDash([]string{"a", "--", "b"}) != " (before the --)" || beforeDash([]string{"a", "b"}) != "" {
			t.Error("beforeDash")
		}
	})

	t.Run("a protected target needs --yes", func(t *testing.T) {
		if protNeed(nil) != nil || !slices.Equal(protNeed([]string{"web1"}), []string{"--yes"}) {
			t.Errorf("protNeed: %q %q", protNeed(nil), protNeed([]string{"web1"}))
		}
	})
}

// The window's language: a set language is used as set, without reading
// the system's; auto reads the call's environment.
func TestApprovalLanguage(t *testing.T) {
	setHome(t, t.TempDir())
	saved := systemLanguage
	t.Cleanup(func() { systemLanguage = saved })
	systemLanguage = func(getenv func(string) string) string { return getenv("LANG") }
	t.Setenv("LANG", "id_ID.UTF-8")
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "")
	if got := resolveApprovalLang(tcl); got != "id" {
		t.Errorf("auto with LANG=id_ID: %s", got)
	}
	if got := resolveApprovalLang(nil); got != "en" {
		t.Errorf("no call: %s", got)
	}
	if err := storeUpdate(tcl, func(st *store.State) error { st.Settings.ApprovalLanguage = "en"; return nil }); err != nil {
		t.Fatal(err)
	}
	systemLanguage = func(func(string) string) string {
		t.Error("the system language was read for a set language")
		return "id"
	}
	if got := resolveApprovalLang(tcl); got != "en" {
		t.Errorf("set to en: %s", got)
	}
	for in, want := range map[string]string{"(\n    \"id-ID\",\n    \"en-US\"\n)": "id-ID", "(\n)": "", "(\n    \"id-ID": ""} {
		if got := firstAppleLanguage([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
