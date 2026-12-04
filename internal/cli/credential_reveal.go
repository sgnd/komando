package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/sgnd/komando/internal/out"
)

// Showing a secret value again (`credential password show --reveal`, `credential key show
// --reveal`) is for a person only (docs/design/principles.md):
//   - komando never shows the value to an AI agent, or a key through
//     ssh-gate, not even with the person's yes: it references
//     credential:NAME instead;
//   - a person at a terminal gets it, as they typed the command;
//   - any other caller (the Komando Mac app, which runs komando without a
//     terminal) gets it only after the person says yes in komando's own
//     window, with the approval code when that is on. Where no window can
//     ask, it stops with REVEAL_NEEDS_TERMINAL.
//
// Every reveal is in the audit log (how the person allowed it, and the
// programs that started komando), and so is every refusal, with the name
// of what was asked for. The value itself never is.

// revealNever are the commands whose --reveal komando never grants an AI
// agent: the root's masking does not ask the person for them.
var revealNever = map[string]bool{"credential.password.show": true, "credential.token.show": true, "credential.key.show": true,
	"database.postgres.backup": true, "database.mysql.backup": true, "database.sqlite.backup": true}

// valueShow are the commands that show a saved password or token.
var valueShow = map[string]bool{"credential.password.show": true, "credential.token.show": true}

// revealGate says how the person allowed showing what (for example
// credential:db-pass): "terminal" or "window". It is "" in a dry run, which
// shows no value and asks nobody. cmdName and field name the audit line
// of a refusal (credential.password.show, "secret": NAME); a leaf that runs the body
// names it by its own ID.
func revealGate(cl *call, cmdName, field, name, what string) (string, error) {
	if cl.out.As != "" {
		cmdName = cl.out.As
	}
	refuse := func(e *out.Error) (string, error) {
		audit(cl, nil, cmdName, nil, "", false, map[string]any{field: name, "blocked": e.Code, "message": e.Message})
		return "", e
	}
	if cl.isAgent() {
		return refuse(needsHuman(cmdName, name, false))
	}
	if cl.dryRun() {
		return "", nil
	}
	if cl.interactive() {
		return "terminal", nil
	}
	allowed, shown := askReveal(cl, what)
	switch {
	case allowed:
		return "window", nil
	case shown && cl.sess.Window().Why == "owner-failed":
		return refuse(out.Errf(out.ExitPolicy, "DECLINED", "run it again to be asked again",
			"not run: Allow once was clicked, but Touch ID, the Apple Watch or the Mac password did not confirm it; nothing was changed").NoFlag())
	case shown && cl.sess.Window().Why == "owner-timeout":
		return refuse(out.Errf(out.ExitPolicy, "DECLINED", "run it again to be asked again",
			"not run: nobody confirmed with Touch ID, the Apple Watch or the Mac password within 50 seconds; nothing was changed").NoFlag())
	case shown && cl.sess.Window().Why == "no-answer":
		return refuse(out.Errf(out.ExitPolicy, "DECLINED", "run it again to be asked again",
			"not run: nobody answered komando's window within 2 minutes; nothing was changed").NoFlag())
	case shown:
		return refuse(out.Errf(out.ExitPolicy, "DECLINED", "run it again to be asked again",
			"not run: the person said no; nothing was changed").NoFlag())
	}
	e := needsHuman(cmdName, name, true)
	if cl.sess.Window().Why == "ax-trusted" {
		e.Hint = "komando opened no window: the terminal that started it has Accessibility permission on this Mac and the Touch ID, Apple Watch or password check cannot run, so another program could click Allow once; run `komando " +
			strings.ReplaceAll(cmdName, ".", " ") + " " + name + " --reveal` in a terminal"
	}
	return refuse(e)
}

// needsHuman is REVEAL_NEEDS_TERMINAL for cmdName (credential.password.show,
// credential.key.show) and name: for an AI agent, or where no window could
// ask (noScreen).
func needsHuman(cmdName, name string, noScreen bool) *out.Error {
	path := strings.ReplaceAll(cmdName, ".", " ")
	run := "`komando " + path + " " + name + " --reveal`"
	e := out.Errf(out.ExitPolicy, "REVEAL_NEEDS_TERMINAL",
		"ask a person to run `komando "+path+" "+name+" --reveal` in a terminal; to use the secret in a command, reference it (credential:"+name+") instead",
		"--reveal only works for a person at a terminal")
	switch {
	case noScreen:
		e.Hint = "komando could not ask in a window here (no screen, or a Linux or BSD desktop without the approval code); run " + run + " in a terminal"
	case !valueShow[cmdName]:
		e.Hint = "ask a person to run " + run + " in a terminal; komando never gives an AI agent a private key"
	}
	return e
}

// askReveal asks the person in komando's window whether to show what. A
// Linux or BSD desktop gets no click-only window (clickForgeable): there
// another program could press "Allow once", so it needs the approval code.
// A Mac terminal with Accessibility permission gets no window at all when
// the device-owner check cannot run.
func askReveal(cl *call, what string) (allowed, shown bool) {
	if cl.ask == nil && clickForgeable(cl) && (desktopOS == "darwin" || approvalCodeSecret() == nil) {
		if desktopOS == "darwin" {
			cl.sess.Lock()
			cl.sess.SetWhy("ax-trusted")
			cl.sess.Unlock()
		}
		return false, false
	}
	line := commandLine(cl)
	if unshowable(line) != "" {
		line = strconv.QuoteToASCII(line)
	}
	text := "A program wants komando to show the value of " + what + ":\n\n" + line + "\n\n"
	if from := startedFrom(cl); from != "" {
		text += "Started from: " + from + "\n\n"
	}
	text += "Show it once? Allow this only if you asked for it just now: the value goes to the program that asked."
	sess := cl.sess
	sess.Lock()
	defer sess.Unlock()
	sess.SetAsked(false)
	sess.SetGaveUp(false)
	owner := what
	if unshowable(owner) != "" || len(owner) > 120 {
		owner = strconv.QuoteToASCII(owner)
		if len(owner) > 120 {
			owner = "a secret"
		}
	}
	cl.view = &approvalView{raw: text, Owner: "komando: show " + owner}
	defer func() { cl.view = nil }()
	allowed, shown = cl.askPerson(text)
	gaveUp := tookGaveUp(text)
	switch {
	case shown && gaveUp:
		sess.SetWhy("no-answer")
	case shown && !allowed && sess.Window().Why == "":
		sess.SetWhy("denied")
	}
	return allowed, shown
}

// startedFrom names the programs that started komando, nearest first
// ("zsh ← iTerm2", "Komando"), so the window and the audit log say who
// asked. A program names itself, so this is a hint for the person, not
// proof. It is "" where it cannot be read (Windows). A test seam: tests
// set another.
var startedFrom = func(cl *call) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	ps := systemTool("ps")
	if ps == "" {
		return ""
	}
	var names []string
	pid := os.Getppid()
	for i := 0; i < 4 && pid > 1; i++ {
		c := exec.Command(ps, "-o", "ppid=", "-o", "comm=", "-p", strconv.Itoa(pid))
		c.Env = cl.environ() // the call's, unlock values out; never nil (nil inherits the process's)
		b, err := c.Output()
		if err != nil {
			break
		}
		f := strings.Fields(strings.TrimSpace(string(b)))
		if len(f) < 2 {
			break
		}
		name := strings.TrimPrefix(filepath.Base(strings.Join(f[1:], " ")), "-") // -zsh: a login shell
		if unshowable(name) != "" {
			name = strconv.QuoteToASCII(name)
		}
		names = append(names, name)
		if pid, err = strconv.Atoi(f[0]); err != nil {
			break
		}
	}
	return strings.Join(names, " ← ")
}

// revealAudit records a value shown to a person: what, how they allowed
// it, and who started komando. Never the value.
func revealAudit(cl *call, cmdName, field, name, via string) {
	if as := cl.out.As; as != "" { // a leaf runs the body: credential.password.show records credential.password.reveal
		cl.out.As = strings.TrimSuffix(as, ".show") + ".reveal"
		defer func() { cl.out.As = as }()
	}
	rec := map[string]any{field: name, "via": via}
	if from := startedFrom(cl); from != "" {
		rec["started_from"] = from
	}
	audit(cl, nil, cmdName, nil, "", true, rec)
}
