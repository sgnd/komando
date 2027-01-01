package cli

import (
	"context"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/policy"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// scriptOpts are exec's --script flags.
type scriptOpts struct {
	file, interpreter string
	args              []string
}

func (so *scriptOpts) bind(c *cobra.Command) {
	c.Flags().StringVar(&so.interpreter, "interpreter", "", "with --script: the interpreter on the server (default: from the #! line, else sh)")
	c.Flags().StringArrayVar(&so.args, "arg", nil, "with --script: an argument for the script, $1 ... (repeatable)")
}

// shellLine joins argv for a shell, quoting what needs it.
func shellLine(parts []string) string {
	line := make([]string, len(parts))
	for i, p := range parts {
		line[i] = p
		if p == "" || strings.ContainsAny(p, " '\"$\\|&;<>()*?[]{}!`~#") {
			line[i] = sshx.Q(p)
		}
	}
	return strings.Join(line, " ")
}

// runScript runs a script from this computer on every server target picks:
// the file goes to the interpreter as stdin, so nothing is left on disk.
func runScript(cl *call, ctx context.Context, target string, so scriptOpts, o execOpts, readOnly bool) error {
	if o.stdinFile != "" || o.pty {
		return out.Usage("--script sends the file as the script's input, so --stdin-file and --pty do not go with it; read other files inside the script")
	}
	body, err := readFileOrStdin(cl, so.file)
	if err != nil {
		return localFileErr("FILE_NOT_FOUND", err, "")
	}
	if err := hiddenInInput(cl, so.file, body); err != nil {
		return err
	}
	noteApprovalScript(cl, scriptLabel("the script", so.file), body)
	argsList, interpreter := so.args, so.interpreter
	if win, err := targetWindows(cl, target); err != nil || win {
		if err != nil {
			return err
		}
		return windowsScript(cl, ctx, target, so.file, body, interpreter, argsList, o, readOnly)
	}
	if interpreter == "" {
		interpreter = shebangInterpreter(string(body))
	}
	command := scriptCommand(interpreter, argsList)
	if so.file != "-" { // stdin is gone by then: no line to copy
		js := []string{"--script", so.file}
		if so.interpreter != "" {
			js = append(js, "--interpreter", so.interpreter)
		}
		o.scriptFlags = append(js, scriptArgsShown(argsList)...)
	}
	if err := guardBody(cl, target, string(body), command); err != nil {
		return err
	}
	mutating := !readOnly
	if readOnly {
		if mutating, err = scriptReadOnly(cl, string(body), interpreter, argsList, o.env); err != nil {
			return err
		}
	}
	return runFleet(cl, ctx, "exec", target, command, body, o, mutating)
}

// scriptReadOnly is --read-only for a script (exec --script
// --script): a script that changes something is refused, and mutating says
// whether a protected target still needs --yes.
func scriptReadOnly(cl *call, body, interpreter string, args, env []string) (mutating bool, err error) {
	// only a shell script can be checked: the interpreter must be a plain
	// shell (python, or tee /etc/passwd, is not), and its arguments ($1
	// ...) are not seen by the check
	if len(args) > 0 {
		if err := readOnlyStop(cl, "--arg values fill in $1 ... when the script runs; put them in the script instead"); err != nil {
			return true, err
		}
	} else if !stdinShell(scriptCommand(interpreter, nil)) {
		if err := readOnlyStop(cl, "the interpreter "+interpreter+" is not a shell; only shell scripts can be --read-only"); err != nil {
			return true, err
		}
	}
	if err := checkReadOnlyEnv(cl, body, env); err != nil {
		return true, err
	}
	// komando knows every command in the script only reads
	return false, nil
}

// scriptArgsShown are --arg values as they show in a session's command.
func scriptArgsShown(args []string) []string {
	var shown []string
	for _, a := range args {
		shown = append(shown, "--arg", a)
	}
	return shown
}

// scriptCommand is how an interpreter reads a script from stdin, with
// arguments: POSIX shells take "-s -- ARGS", the others "- ARGS" (perl,
// python, ruby, node and php all read "-" as stdin).
func scriptCommand(interpreter string, args []string) string {
	base := interpreter
	if f := strings.Fields(interpreter); len(f) > 0 {
		base = path.Base(f[0])
		if i := envProgram(f); i > 0 {
			base = path.Base(f[i])
		}
	}
	shell := false
	for _, sh := range []string{"sh", "bash", "zsh", "dash", "ash", "ksh", "mksh", "busybox"} {
		if base == sh {
			shell = true
		}
	}
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = sshx.Q(a)
	}
	if shell {
		if len(q) == 0 {
			return interpreter + " -s"
		}
		return interpreter + " -s -- " + strings.Join(q, " ")
	}
	return strings.TrimSpace(interpreter + " - " + strings.Join(q, " "))
}

// guardBody applies the destructive-command policy to every line of a
// script. A person at the terminal confirms it as they confirm a command: by
// typing the name of the server target picks, or how many it picks. command is
// what reads the body there, or "": one answer covers both, so the question
// holds the command's reasons too.
func guardBody(cl *call, target, body, command string) error {
	st, err := loadState()
	if err != nil {
		return err
	}
	if hosts, err := resolveTargets(cl, st, target); err == nil { // else runFleet reports it
		saved := cl.typed
		askTypes(cl, hostNames(hosts), "the number of targets")
		if hits := withoutRulesOff(st, hosts, policy.Check(command, st.Settings.ExtraDenyPattern)); len(hits) > 0 {
			why := make([]string, len(hits))
			for i, h := range hits {
				why[i] = h.Reason
			}
			cl.typed.also = "the command itself " + strings.Join(why, "; ")
		}
		defer func() { cl.typed = saved }()
	}
	return Guard(cl, st, nil, body, false)
}

// maxRuleLine is the longest text ruleLine looks through.
const maxRuleLine = 64 << 10

// ruleLine is " (line N)" for a text of several lines: the line that ends
// the first part of it the rule id matches, so a person finds the command in
// a script. The text itself is not repeated: it may hold a secret. It is ""
// for one line, and for a text too long to look through. A part cut inside a
// quote or a here-document can read differently, so there the number can be
// off; it is a help to the reader, and never decides whether komando stops.
func ruleLine(text, id string, extra []string) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) < 2 || len(text) > maxRuleLine {
		return ""
	}
	n := sort.Search(len(lines), func(i int) bool {
		return slices.ContainsFunc(policy.Check(strings.Join(lines[:i+1], "\n"), extra), func(r policy.Rule) bool { return r.ID == id })
	})
	if n == len(lines) {
		return ""
	}
	return fmt.Sprintf(" (line %d)", n+1)
}

// execLine is the exec that runs what exec ran on host again, as a session
// on the server that survives a drop, with the same --sudo, --sudo-user,
// --dir, --env and --stdin-file, and --script for a script. Input from
// komando's own stdin cannot be sent again, and a session has no pty, so a
// run with one of those gets "", and so does any command but exec: module
// commands build their own scripts. In a copy (cl.copiesMasked) the line
// is the record's text (rec) and every word of komando's is masked as in
// a record (--env NAME=VALUE, --arg VALUE); a person's text output gets
// the command as typed.
func execLine(cl *call, name string, h *store.Host, command string, rec out.StoredRun, stdin []byte, o execOpts) string {
	piped := stdin != nil && o.scriptFlags == nil && (o.stdinFile == "" || o.stdinFile == "-")
	if name != "exec" || piped || o.pty || o.display != "" || h.Windows() {
		return ""
	}
	parts := []string{"komando", "host", "ssh", "exec", h.Name}
	if o.sudo {
		parts = append(parts, "--sudo")
	}
	if o.sudoUser != "" {
		parts = append(parts, "--sudo-user", o.sudoUser)
	}
	if o.dir != "" {
		parts = append(parts, "--dir", o.dir)
	}
	for _, e := range o.env {
		parts = append(parts, "--env", e)
	}
	switch {
	case o.scriptFlags != nil:
		parts = append(parts, o.scriptFlags...)
	case o.stdinFile != "":
		parts = append(parts, "--stdin-file", o.stdinFile)
	}
	if cl.copiesMasked() {
		parts, command = out.StoreRun(parts, out.RunArgv).Words(), rec.Through(cl.out.Stored).Text()
	}
	if o.scriptFlags != nil {
		return shellLine(parts)
	}
	return shellLine(parts) + " -- " + sshx.Q(command)
}

// execTimeoutErr is a server's TIMEOUT. A run in a session ends there at
// --timeout; for a run without one, line, when exec can name it, is the
// exec that runs the same thing in a session.
func execTimeoutErr(line string, after time.Duration) *out.Error {
	e := out.Errf(out.ExitTimeout, "TIMEOUT", "raise --timeout", "command timed out after %s", after)
	if line != "" {
		e.Hint = "raise --timeout, or run it in a session that outlives the connection and goes on after --wait: `" + line + "`"
	}
	return e
}

// lostHint adds the way on to a CONNECTION_LOST hint: a run in a session
// is read on with --attach; for a run without one, line is the exec that
// starts one, which survives the next drop.
func lostHint(e *out.Error, sess *sessionRun, host, line string) {
	if e == nil || e.Code != "CONNECTION_LOST" {
		return
	}
	switch {
	case sess != nil && sess.id != "":
		at := ""
		if sess.nextFrom != nil {
			at = " --offset " + strconv.FormatInt(*sess.nextFrom, 10)
		}
		e.Hint += "; the run goes on in session " + sess.id + ": `komando host ssh exec " + host + " --attach " + sess.id + at + "` reads on"
	case line != "":
		e.Hint += "; over a shaky link run it in a session, which survives a drop: `" + line + "`"
	}
}
