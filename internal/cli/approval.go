package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sgnd/komando/internal/engine"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// Who is asking decides how komando's safety stops open (docs/features/safety.md):
//
//   - a person at a terminal answers a question there, or passes the flag;
//   - a script (no terminal, no AI agent) passes the flag, as always;
//   - an AI agent passes the flag too, but then a person must allow it in a
//     window komando opens on the screen. The agent cannot click it. With no
//     screen to show it on, the agent is refused and the person runs the
//     command themselves.

// agentVars are the environment variables that make a process an AI
// agent's (engine.AgentVars): the guard hook refuses shell lines that
// change or remove them.
var agentVars = func() []struct{ env, name string } {
	var out []struct{ env, name string }
	for _, e := range engine.AgentVars() {
		out = append(out, struct{ env, name string }{e, ""})
	}
	return out
}()

// varChangeDenied is the guard's answer to a line that changes name.
func varChangeDenied(name string) guardDecision {
	if slices.Contains(startFileVars, name) {
		return startFileVarDenied(name)
	}
	if name == homeVar {
		return deny("%s moves komando's data folder: komando would use another list of servers, without the user's protected servers, deny rules, host keys and audit log. Leave it as it is; ask the user if komando should use another folder", name)
	}
	if name == agentSetVar {
		return deny("%s tells komando that an AI agent is running it; clearing it, or setting it empty or to a value set by the shell such as $X, would switch off komando's safety stops for agents. %s", name, agentSetNext)
	}
	return deny("%s tells komando that an AI agent is running it; changing or clearing it would switch off komando's safety stops for agents. Leave it as it is", name)
}

// agentSetVar is the agent variable a line may set: a value that is not
// empty only turns agent mode on. agentSetNext is the next step of a
// refusal of any other change to it.
const (
	agentSetVar  = "KOMANDO_AGENT"
	agentSetNext = "Leave it as it is: set KOMANDO_AGENT in the agent's environment (or your shell profile), not on the line"
)

// agentSetOK says whether the word w sets agentSetVar to a value the guard
// can read and that is not empty (KOMANDO_AGENT=1): that only turns agent
// mode on. KOMANDO_AGENT+=, an empty value or one the shell changes
// ($X, `...`, a glob) is a change the guard refuses.
func agentSetOK(w string) bool {
	v, ok := strings.CutPrefix(w, agentSetVar+"=")
	return ok && v != "" && !strings.ContainsAny(v, "$`*?[{~")
}

// isAgent reports an AI agent (or an ssh-gate key) as the caller. A
// variable that is there counts whatever its value: an agent told to run
// `CLAUDECODE=0 komando ...` must not turn its own safety stops off.
func (cl *call) isAgent() bool { return cl.caller().IsAgent() }

// wroteBefore reports whether this call already changed komando's store.
func (cl *call) wroteBefore() bool { return store.Commits() != cl.commits }

// yesOK reports whether --yes counts. dangerOK and revealOK do the same for
// --allow-dangerous and --reveal. Call them only where the flag would let
// something through, so an agent's window appears only when it matters.
// why, when given, says what the stop is about (the matched rule, the
// targets); the window shows it on its own line.
//
// The decisions are the gate's: each reads the flags and the caller from
// that one gate, and asks and records only through its hooks (gateIO). The
// call's methods of the same names forward to the running command's gate.
func (g *gate) yesOK(why ...string) bool {
	return g.yes && g.personAllowsFlags([]string{"--yes"}, "", why...)
}
func (g *gate) dangerOK(why ...string) bool {
	return g.allowDangerous && g.personAllowsFlags([]string{"--allow-dangerous"}, "", why...)
}

// yesOKFor is yesOK that names in the window what --yes lets through
// (personAllowsFor).
func (g *gate) yesOKFor(what string, why ...string) bool {
	return g.yes && g.personAllowsFlags([]string{"--yes"}, what, why...)
}

// dangerAndYesOK is dangerOK for a destructive change on protected
// targets: one window names both flags and both reasons, so the --yes
// check that follows is answered by it.
func (g *gate) dangerAndYesOK(prot string, why ...string) bool {
	if !g.allowDangerous {
		return false
	}
	if prot == "" || !g.yes {
		return g.personAllowsFlags([]string{"--allow-dangerous"}, "", why...)
	}
	return g.personAllowsFlags([]string{"--allow-dangerous", "--yes"}, "", append([]string{prot}, why...)...)
}

// revealOK never counts under --dry-run: a preview still prints what it
// reads, and a dry run never asks the person, so it stays masked.
func (g *gate) revealOK() bool {
	return g.reveal && !g.dryRun && g.personAllowsFlags([]string{"--reveal"}, "")
}

func (cl *call) yesOK(why ...string) bool                 { return cl.gate().yesOK(why...) }
func (cl *call) dangerOK(why ...string) bool              { return cl.gate().dangerOK(why...) }
func (cl *call) yesOKFor(what string, why ...string) bool { return cl.gate().yesOKFor(what, why...) }
func (cl *call) dangerAndYesOK(prot string, why ...string) bool {
	return cl.gate().dangerAndYesOK(prot, why...)
}
func (cl *call) revealOK() bool { return cl.gate().revealOK() }

// approvalMaxLen is the longest command line the window shows. A longer one
// is not cut (the hidden part could be the one that matters): the agent is
// told to have the person run it.
const approvalMaxLen = 500

// personAllows: a person or a script used the flag themselves; for an AI
// agent a person must allow it on the screen. One answer covers the whole
// command, so a command that passes two checks asks once.
//
// Under --dry-run nothing the flag lets through runs, so no window opens and
// the preview goes on. The callers that act under --dry-run (output masking,
// see revealOK) must not count on this.
func (g *gate) personAllows(flag string, why ...string) bool {
	return g.personAllowsFlags([]string{flag}, "", why...)
}

// personAllowsFor is personAllows that names in the window what the flag
// lets through (a program that runs on this computer), when the command
// line alone does not show it. A yes given in a window that did not name
// it does not cover it: the person is asked again, with it named.
func (g *gate) personAllowsFor(flag, what string, why ...string) bool {
	return g.personAllowsFlags([]string{flag}, what, why...)
}

func (cl *call) personAllows(flag string, why ...string) bool {
	return cl.gate().personAllows(flag, why...)
}
func (cl *call) personAllowsFor(flag, what string, why ...string) bool {
	return cl.gate().personAllowsFor(flag, what, why...)
}

// personAllowsFlags is personAllowsFor for a window that names several
// flags. A yes covers the kind of flag its window named (flagKind): a
// window opened for --reveal does not answer a later --yes check, nor the
// other way round. A gate without hooks has no window: an agent is refused.
func (g *gate) personAllowsFlags(flags []string, what string, why ...string) bool {
	if !g.who.IsAgent() {
		return true
	}
	if g.dryRun { // no window in a dry run: the plan shows, and no target data (dryRunHeld)
		if g.hooks != nil {
			g.hooks.skippedAsk()
		}
		return true
	}
	if g.hooks == nil {
		return false
	}
	sess := g.hooks.approvals()
	sess.Lock()
	defer sess.Unlock()
	// a yes covers what its window showed: what the flag lets through, the
	// file the command sends, and the reasons komando gave. A check that
	// brings one of these new (a script noted after the --reveal window, a
	// protected server named after it) asks again, with it in the window.
	// A no stands for the whole command.
	need := g.hooks.windowKeys(what, why)
	for _, f := range flags {
		need = append(need, flagKind(f))
	}
	if w := sess.Window(); w.Asked && (!w.Allowed || !slices.ContainsFunc(need, func(k string) bool { return !sess.Shown(k) })) {
		return w.Allowed
	}
	sess.SetAsked(false)
	for _, k := range need {
		sess.MarkShown(k)
	}
	text, bad, tooLong, done := g.hooks.window(flags, what, why)
	if bad != "" {
		sess.SetWhy("unshowable")
		if tooLong {
			sess.SetWhy("too-long")
		}
		sess.SetUnshown(bad)
		return false
	}
	defer done()
	sess.SetGaveUp(false)
	allowed, shown := g.hooks.askPerson(text)
	gaveUp := tookGaveUp(text)
	sess.SetGaveUp(gaveUp)
	switch {
	case allowed:
		sess.SetAllowed(true)
	case shown && gaveUp:
		sess.SetWhy("no-answer") // the window closed itself: nobody clicked Deny
	case shown && sess.Window().Why == "":
		sess.SetWhy("denied")
	case shown:
	default:
		sess.SetWhy("no-screen")
	}
	return sess.Window().Allowed
}

// approvals, windowKeys, window, askPerson and wouldBlock are the call's
// side of the gate's decisions (gateIO).
func (cl *call) approvals() *engine.Session { return cl.sess }

func (cl *call) windowKeys(what string, why []string) []string { return shownKeys(cl, what, why) }

func (cl *call) window(flags []string, what string, why []string) (text, unshown string, tooLong bool, done func()) {
	line := windowLine(cl)
	bad := hiddenArgs(cl.args[1:])
	if bad == "" {
		bad = unshowable(line)
	}
	body := ""
	if bad == "" && cl.body != nil {
		body, bad = cl.body.shown(cl)
	}
	if bad != "" {
		return "", bad, cl.body != nil && cl.body.overLimit, func() {}
	}
	// what and where first, the question next, komando's rule details last
	v := newApprovalView(cl, flags, what, why, line, body)
	cl.view = &v
	return v.text(), "", false, func() { cl.view = nil }
}

// flagKind is the key of what a flag's yes covers: --reveal shows or
// sends secrets; --yes and --allow-dangerous both let a change through,
// and one window answers both (it names the reasons of each).
func flagKind(flag string) string {
	if flag == "--reveal" {
		return "flag --reveal"
	}
	return "flag change"
}

// shownKeys names what a window for this check shows besides the command
// line: what, the body the command sends (by its SHA-256) and each reason.
func shownKeys(cl *call, what string, why []string) []string {
	var keys []string
	if what != "" {
		keys = append(keys, what)
	}
	if cl.body != nil {
		keys = append(keys, "body "+cl.body.label+" "+hex.EncodeToString(cl.body.sum[:]))
	}
	for _, w := range why {
		if w = strings.TrimSpace(w); w != "" {
			keys = append(keys, "why "+w)
		}
	}
	return keys
}

// askPerson opens the window: on Linux, BSD and Windows with a field for
// the code when the approval code is on; on macOS "Allow once" is followed
// by the device-owner check (Touch ID, an Apple Watch or the login
// password). It never opens a window that another program could answer
// (clickForgeable): a Linux or BSD desktop without the code (why
// "needs-code"), or a Mac terminal with Accessibility permission where the
// device-owner check cannot run (why "ax-trusted").
func (cl *call) askPerson(text string) (allowed, shown bool) {
	noteAsk(cl, "approval window")
	if secret := approvalCodeSecret(); secret != nil && desktopOS != "darwin" {
		// a second factor: the code from the person's authenticator app
		code, pressed, ok := askCodeOnScreen(cl, text)
		used := false
		if pressed && len(secret) > 0 {
			allowed, used = codeAccepted(secret, code, time.Now())
		}
		switch {
		case used:
			cl.sess.SetWhy("code-used")
		case pressed && !allowed:
			cl.sess.SetWhy("wrong-code")
		}
		return allowed, ok
	}
	if cl.ask != nil {
		return cl.ask(text)
	}
	if clickForgeable(cl) {
		if desktopOS == "darwin" {
			cl.sess.SetWhy("ax-trusted")
		} else {
			cl.sess.SetWhy("needs-code")
		}
		return false, true
	}
	return askOnScreen(cl, text)
}

// desktopOS is runtime.GOOS; tests set another.
var desktopOS = runtime.GOOS

// clickForgeable reports whether the click-only window would open on a
// Linux or BSD desktop. On X11 any program of the user can press its
// buttons (xdotool). On Wayland the window opens on the compositor that
// WAYLAND_DISPLAY names, and the agent sets komando's environment: it can
// start a compositor of its own, point WAYLAND_DISPLAY at it and press
// "Allow once" there through that compositor's virtual pointer. So
// neither gets a window a click alone allows: the person needs the
// approval code, which no program can read off the screen. On macOS the
// same holds when the app that started komando has Accessibility
// permission (an agent there can press the button through System Events),
// unless the device-owner check can run: a click cannot answer Touch ID,
// an Apple Watch or the login password.
func clickForgeable(cl *call) bool {
	if cl.getenv("KOMANDO_NO_DIALOG") != "" || cl.getenv("SSH_CONNECTION") != "" || cl.getenv("SSH_TTY") != "" {
		return false // no window at all (askOnScreen)
	}
	switch desktopOS {
	case "linux", "freebsd", "openbsd", "netbsd", "dragonfly":
		return cl.getenv("DISPLAY") != "" || cl.getenv("WAYLAND_DISPLAY") != ""
	case "darwin":
		return accessibilityTrusted() && !ownerCheckAvailable()
	}
	return false
}

var flagMeaning = map[string]string{
	"--yes":             "a change to a protected server or conn, to a safety setting, or to where a secret goes",
	"--allow-dangerous": "an action that can delete or break things",
	"--reveal":          "show or send passwords, keys and tokens that komando keeps from AI agents",
}

// unshowable says why a text cannot be shown in the approval window as it
// is, or "". The person must see every character that runs: a long line
// would be cut, and line breaks, control characters, invisible Unicode
// (bidi overrides, zero-width marks), letters that draw as blank (U+3164
// HANGUL FILLER) and combining marks can hide, fake or overdraw parts of
// it. commandLine writes such characters of an argument as escapes, so for
// the command line itself only its length, invalid text and invisible
// characters are left (see hiddenArgs).
func unshowable(s string) string {
	if !utf8.ValidString(s) {
		return "it is not valid text"
	}
	if n := utf8.RuneCountInString(s); n > approvalMaxLen {
		return fmt.Sprintf("it is %d characters long, more than the %d the window shows", n, approvalMaxLen)
	}
	spaces := 0
	for _, r := range s {
		switch {
		case r == ' ':
			if spaces++; spaces > maxSpaces {
				return "it has a long run of spaces, which can push a part of it out of view"
			}
			continue
		case r == '\n' || r == '\r':
			return "it has a line break"
		case unicode.IsControl(r):
			return fmt.Sprintf("it has the control character %U", r)
		case unicode.Is(unicode.Cf, r):
			return fmt.Sprintf("it has the invisible character %U", r)
		case !plainRune(r):
			return fmt.Sprintf("it has the character %U, which may not show as it runs", r)
		}
		spaces = 0
	}
	return ""
}

// maxSpaces is the longest run of spaces the window shows as spaces.
const maxSpaces = 16

// plainRune reports whether r shows as itself in the window: printable
// ASCII, or a letter, digit, punctuation or symbol that draws something.
// Spaces other than ' ', combining marks and the fillers that draw blank
// are not.
func plainRune(r rune) bool {
	if r >= 0x20 && r < 0x7f {
		return true
	}
	switch r {
	case 0x115f, 0x1160, 0x17b4, 0x17b5, 0x2800, 0x3164, 0xffa0:
		return false // fillers and blank patterns: letters that draw nothing
	}
	if unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) || unicode.IsSpace(r) || unicode.IsControl(r) {
		return false
	}
	return unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S, unicode.Mc)
}

// hiddenArgs says why the arguments as given cannot be put before a person,
// or "": invalid text cannot be written back exactly, and bidi overrides
// and zero-width marks are refused outright, even escaped.
func hiddenArgs(args []string) string {
	for _, a := range args {
		if !utf8.ValidString(a) {
			return "it is not valid text"
		}
		for _, r := range a {
			if unicode.Is(unicode.Cf, r) {
				return fmt.Sprintf("it has the invisible character %U", r)
			}
		}
	}
	return ""
}

// policyStop is how every safety stop returns. Under --dry-run it does not
// stop: the command goes on to show its plan, and meta.would_be_blocked
// says the real run would stop here. A preview of a change on a protected
// server is exactly when people need one.
func (g *gate) policyStop(e *out.Error) error {
	if g.dryRun && g.hooks != nil {
		g.hooks.wouldBlock(e)
		return nil
	}
	return e
}
func (cl *call) policyStop(e *out.Error) error { return cl.gate().policyStop(e) }

// wouldBlock records, in a dry run, the stop e the real run would make.
func (cl *call) wouldBlock(e *out.Error) {
	if cl.isAgent() { // a person's dry run keeps its preview from the server
		cl.heldInDryRun.Store(true)
	}
	stdApprovalHint(cl, e)
	cl.out.WouldBlock(e)
}

func (cl *call) skippedAsk() { cl.heldInDryRun.Store(true) }

// dryRunHeld says this command is an AI agent's dry run that passed a
// check the real run stops at or asks a person for: it shows its plan and
// reaches no target, so a dry run never returns data that the same call
// without --dry-run would have needed a person for.
func (cl *call) dryRunHeld() bool { return cl.dryRun() && cl.heldInDryRun.Load() }

// heldPlan is what a held dry run prints for a command on conn c of risk
// (dryRunHeld): the plan, and that nothing was sent.
func heldPlan(c *store.Conn, risk driver.Risk) map[string]any {
	return map[string]any{"conn": c.Name, "risk": risk.String(), "dry_run": true, "note": "nothing sent: the real run needs a person's yes first"}
}

// approvalHint rewrites the hint of a safety stop for an AI agent: it tells
// it how a person allows the command, or that the person said no.
func approvalHint(cl *call, e *out.Error) {
	if e == nil || e.Exit != out.ExitPolicy {
		return
	}
	if cl.sess.Window().Why == "window-failed" {
		// the window broke; nobody said no
		e.Code = "APPROVAL_WINDOW_FAILED"
		e.Hint = "komando's approval window failed before anyone answered it (nobody clicked Deny). Do not ask the user again; update komando and run the command again, or ask the user to run it in their own terminal: " + hintLine(cl)
		return
	}
	if !cl.isAgent() {
		stdApprovalHint(cl, e)
		return
	}
	// "run it in a terminal, or add --yes in a script" is for a person; an
	// agent reading -o text gets the same advice as in JSON
	e.PlainHint()
	switch cl.sess.Window().Why {
	case "denied":
		e.Hint = "the user clicked Deny in komando's window; do not retry. Ask the user what they want instead"
		e.Details = map[string]string{"denied_by": "click"}
	case "denied-key":
		e.Hint = "the user closed komando's window with Esc or Cmd-W instead of clicking Deny; it may have been a slip. Do not retry on your own: ask the user whether to try again"
		e.Details = map[string]string{"denied_by": "key"}
	case "no-answer":
		e.Hint = "nobody answered komando's window within 2 minutes (the user may be away); ask the user whether to try again, and do not retry before they say so"
	case "wrong-code":
		e.Hint = "the code typed in komando's window was wrong or missing; ask the user whether to try again"
	case "code-used":
		e.Hint = "the code typed in komando's window was already used for another approval; a code works once. Ask the user whether to try again with the next code their app shows"
	case "needs-code":
		e.Hint = "komando did not open its window: on a Linux or BSD desktop another program could click Allow once, so it asks for the approval code here. Ask the user to turn it on in their own terminal (`komando config approval-code`), or to run this exact command there: " + hintLine(cl)
	case "ax-trusted":
		e.Hint = "komando did not open its window: the terminal that started it has Accessibility permission on this Mac and the Touch ID, Apple Watch or password check cannot run, so another program could click Allow once. Ask the user to run this exact command in their own terminal: " + hintLine(cl)
	case "owner-failed":
		e.Hint = "the user clicked Allow once but did not confirm with Touch ID, an Apple Watch or their Mac password; do not retry. Ask the user whether to try again"
	case "owner-timeout":
		e.Hint = "the user clicked Allow once but nobody confirmed with Touch ID, an Apple Watch or their Mac password within 50 seconds; ask the user whether to try again, and do not retry before they say so"
	case "no-screen":
		e.Hint = "komando could not show the user an approval window (no screen). Ask the user to run this exact command in their own terminal: " + hintLine(cl)
	case "too-long":
		e.Code = "SHORTER_SCRIPT_REQUIRED"
		kind := bodyInput
		if cl.body != nil {
			kind = cl.body.kind
		}
		e.Hint = "komando did not ask the user in its window, because " + cl.sess.Window().Unshown + ". " + tooLongAdvice(kind)
	case "unshowable":
		e.Hint = "komando did not ask the user in its window, because " + cl.sess.Window().Unshown +
			". Make the command shorter (put a long script in a file for `komando host ssh exec --script`, change a big file in a few smaller steps) and without invisible characters, or ask the user to run it in their own terminal"
	default:
		switch {
		case e.Final, e.Code == "REVEAL_NEEDS_TERMINAL", e.Code == "NEEDS_PERSON":
			return // no flag allows these: adding one asks nobody
		case e.Code == "WRITE_REQUIRES_FLAG", e.Code == "READ_ONLY_VIOLATION", e.Code == "DB_BYTES_LIMIT":
			// --write, leaving out --read-only and raising --max-bytes open no window
			e.Hint += ". komando does not ask the user about this, so ask them first and go on only when they agree"
			return
		case stdApprovalHint(cl, e):
			return // the one approval hint (S-8.6)
		case strings.Contains(e.Hint, "komando asks the user in a window"):
			return // the hint says so already
		}
		e.Hint += ". Tell the user what you want to do and why; when you add the flag, komando asks the user in a window on their screen"
	}
}

// zenityTimedOut: zenity ends with exit code 5 when its --timeout runs out.
func zenityTimedOut(err error) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee) && ee.ExitCode() == 5
}

// askOnScreen shows a native window with Deny and "Allow once" on macOS
// and Windows. shown is false when no window could be shown (no screen, a
// remote session, KOMANDO_NO_DIALOG=1, or a Linux or BSD desktop, where
// askPerson asks for the approval code instead: clickForgeable).
var askOnScreen = func(cl *call, text string) (allowed, shown bool) {
	if cl.getenv("KOMANDO_NO_DIALOG") != "" || cl.getenv("SSH_CONNECTION") != "" || cl.getenv("SSH_TTY") != "" {
		return false, false
	}
	switch runtime.GOOS {
	case "darwin":
		return askMacWindow(cl, text)
	case "windows":
		_, allowed, gaveUp, shown := approvalWindow(viewFor(cl, text), false)
		noteGaveUp(text, gaveUp)
		return allowed, shown
	}
	return false, false
}

// askMacWindow shows the macOS window and reads its outcome: allowed only
// when the person clicked "Allow once" and then passed the device-owner
// check.
func askMacWindow(cl *call, text string) (allowed, shown bool) {
	dbg := openApprovalDebug(cl)
	if dbg != nil {
		defer dbg.Close()
	}
	ans, shown := askMac(viewFor(cl, text), dbg)
	noteGaveUp(text, ans == macGaveUp)
	switch ans {
	case macOwnerFailed:
		cl.sess.SetWhy("owner-failed")
	case macOwnerTimeout:
		cl.sess.SetWhy("owner-timeout")
	case macFailed:
		cl.sess.SetWhy("window-failed")
	case macDeniedKey:
		cl.sess.SetWhy("denied-key")
	}
	return ans == macAllowed, shown
}

func systemTool(name string) string {
	for _, d := range []string{"/usr/bin", "/bin", "/usr/local/bin"} {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

// hintLine is this command as a hint names it: in a copy (an AI agent's
// output, JSON: copiesMasked) as the audit stores it (storedLine, its
// remote command from its record), in a person's text output as typed
// (commandLine).
func hintLine(cl *call) string {
	if cl.copiesMasked() {
		return storedLine(cl.args[1:])
	}
	return commandLine(cl)
}

// commandLine is this command as typed, quoted where needed. An argument
// with a line break, a tab, a control character, a long run of spaces or a
// character that does not show as itself (plainRune) is written as $'...'
// with escapes (\n, \x1b, \u3164), which shells read back as the same
// text, so a person sees every character and can run it as it is.
func commandLine(cl *call) string { return commandLineOf(cl.args[1:]) }

// windowArg is an argument the window shows in another form: the SQL of
// database KIND query with some literals hidden (noteWindowSQL).
type windowArg struct{ typed, shown string }

// noteWindowArg tells the window of this command to show the argument
// typed as shown.
func noteWindowArg(cl *call, typed, shown string) {
	cl.windowArg = windowArg{typed: typed, shown: shown}
}

// windowLine is the command line as the window shows it: each argument
// equal to the one noted by noteWindowArg in its other form. Without that
// argument, the command line shows as typed.
func windowLine(cl *call) string {
	a, args := cl.windowArg, cl.args[1:]
	if a.typed != a.shown {
		args = slices.Clone(args)
		for i, arg := range args {
			if arg == a.typed {
				args[i] = a.shown
			}
		}
	}
	return commandLineOf(args)
}

// approvalLine is every command line of komando a person reads before a
// run: the protected question, the menu's line and its review, and a
// form's "$ komando" lines (TestApprovalLinesHaveOneBuilder). It shows
// the line as it runs: only the values of komando's own secret flags
// (ownSecretsHidden) are hidden, the remote command after -- is shown
// whole, and a word with a tab, a line break or another character that
// does not show is written as $'...' (shownQuoted). What komando stores
// or sends away (the audit log, JSON) is masked to hide first instead.
func approvalLine(words []string, quote func([]string) string) string {
	return shownQuoted(ownSecretsHidden(words), quote)
}

// remoteLineShown is approvalLine for the words of a remote command only
// (the review's "This runs"): nothing in them is hidden.
func remoteLineShown(words []string, quote func([]string) string) string {
	return shownQuoted(words, quote)
}

// shownQuoted is quote(words), with each word that needsEscapes written as
// $'...' (ansiQuote), whatever quote does: a tab or a line break is never
// dropped, and words never run together. Nothing changes the line after.
func shownQuoted(words []string, quote func([]string) string) string {
	tag := "KOMANDOWORD"
	for slices.ContainsFunc(words, func(w string) bool { return strings.Contains(w, tag) }) {
		tag += "Q"
	}
	ws, pairs := slices.Clone(words), []string{}
	for i, w := range ws {
		if needsEscapes(w) {
			ws[i] = fmt.Sprintf("%s%dZ", tag, i) // a bare word in every quoting
			pairs = append(pairs, ws[i], ansiQuote(w))
		}
	}
	return strings.NewReplacer(pairs...).Replace(quote(ws))
}

// commandLineOf is commandLine for args.
func commandLineOf(args []string) string {
	parts := []string{"komando"}
	for _, a := range args {
		switch {
		case needsEscapes(a):
			a = ansiQuote(a)
		case a == "" || strings.ContainsAny(a, " \t\n'\"$`\\|&;<>()*?![]{}#~"):
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

func needsEscapes(a string) bool {
	return strings.Contains(a, strings.Repeat(" ", maxSpaces+1)) || strings.IndexFunc(a, func(r rune) bool { return r != ' ' && !plainRune(r) }) >= 0
}

// ansiQuote writes a as $'...': \n, \t and \r by name, other characters
// that do not show as themselves and the spaces of a long run as \xNN or
// \uXXXX.
func ansiQuote(a string) string {
	var b strings.Builder
	b.WriteString("$'")
	run := 0
	for i, r := range a {
		if r == ' ' {
			if run == 0 {
				run = len(a[i:]) - len(strings.TrimLeft(a[i:], " "))
			}
			if run > maxSpaces {
				b.WriteString(`\x20`)
			} else {
				b.WriteByte(' ')
			}
			continue
		}
		run = 0
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\\' || r == '\'':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == utf8.RuneError:
			b.WriteString(`\uFFFD`)
		case plainRune(r):
			b.WriteRune(r)
		case r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r <= 0xffff:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			fmt.Fprintf(&b, `\U%08X`, r)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

// windowGaveUp holds, by the window's text, whether a window closed itself
// (nobody clicked Deny): the window code notes it, and the call that showed
// the window takes it into its own session, so two calls in one process
// never see each other's.
var windowGaveUp sync.Map

func noteGaveUp(text string, gaveUp bool) { windowGaveUp.Store(text, gaveUp) }

func tookGaveUp(text string) bool {
	v, _ := windowGaveUp.LoadAndDelete(text)
	g, _ := v.(bool)
	return g
}
