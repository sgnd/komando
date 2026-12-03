package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/out"
)

// What a person answers at the terminal: never in CI, and every yes noted
// for the audit (confirm: tty).

// ciRun: CI is set (and not false or 0). A CI job is never a person, even
// on a terminal, so nothing is asked there and no answer counts as a yes.
func ciRun(cl *call) bool {
	ci := cl.getenv("CI")
	return ci != "" && ci != "false" && ci != "0"
}

// ttyYes notes a yes a person typed at the terminal for this command: the
// audit records it as confirm: tty, with what was asked.
func ttyYes(cl *call, what string) {
	c := cl
	c.ttyYes = append(c.ttyYes, what)
}

// policyAsk asks a person at the terminal whether a command the safety
// policy blocks runs anyway, this once, by typing the name of the conn or
// server it is about (names): a hit is a T3, so a [y/N] is not enough (S-7.2). A right
// answer counts as --allow-dangerous for this check of this command only.
// Never under --dry-run, for an AI agent, a script or CI.
func policyAsk(cl *call, rule string, names ...string) bool {
	if cl.dryRun() || !cl.interactive() {
		return false
	}
	fmt.Fprintf(cl.out.Err, "Blocked by policy: %s.\n", rule)
	want, shown := typedAnswer(names, "the number of targets")
	ok := want != "" && ask(cl, "Type "+shown+" to run it anyway, this once: ") == want
	cl.sess.SaidNo(!ok)
	if ok {
		ttyYes(cl, "typed "+want+": blocked by policy: "+rule)
	}
	return ok
}

// confirmProtected asks a person at the terminal to confirm a change to
// protected targets. A yes counts as --yes for the rest of this command.
// Targets a typed answer covered already (confirmDangerousOn) are not
// asked about again.
func confirmProtected(cl *call, names []string) bool {
	if len(names) > 0 && !slices.ContainsFunc(names, func(n string) bool { return !slices.Contains(cl.typedProt, n) }) {
		return true
	}
	cl.askedAbout = names
	// exactly what will run, masked as the review masks it, and why it asks
	it := map[bool]string{true: "it", false: "them"}[len(names) == 1]
	shown, stored := protectedQuestions(cl.args[1:], names, it, cl.wordsNote)
	storeYesAs(cl, shown, stored)
	return confirmYes(cl, shown)
}

// protectedQuestions is the protected question as the person reads it
// (protectedLine: the command as it runs) and as the audit stores it,
// masked to hide first. note is exec's note on its words (wordsNote, masked
// already), said as the menu's review and the approval window say it.
func protectedQuestions(args, names []string, it, note string) (shown, stored string) {
	q := "%s (protected): about to run `%s`, which can change %s.%s Continue?"
	if note != "" {
		note = " Note: " + note + "."
	}
	return fmt.Sprintf(q, strings.Join(names, ", "), protectedLine(args), it, note),
		fmt.Sprintf(q, strings.Join(names, ", "), storedLine(args), it, note)
}

// storedLine is a komando command line as the audit stores it: the values
// komando's parser gave its own secret flags hidden (ownSecretsHidden, so
// -e NAME=value and a value that starts with a dash too), then every word
// masked as its kind asks (out.MaskArgs: exec's own scripts, ownScripts,
// by the shell's grammar), then the line.
func storedLine(args []string) string {
	c, _, pos := lineWords(args)
	hidden := args
	if c != nil && c.Flags().Parsed() {
		hidden = hideOwnSecrets(c, args)
	}
	scripts := ownScripts(c, args)
	if len(scripts) > 0 && len(pos) > 0 && lineWindows(quietCall(), pos[0]) {
		// a PowerShell line: komando has no reader for it (storedRemoteLine)
		hidden = slices.Clone(hidden)
		for i := range scripts {
			hidden[i] = out.HideScript(hidden[i])
		}
		scripts = nil
	}
	return out.MaskSecrets(commandLineOf(out.MaskArgs(hidden, scripts)))
}

// ownScripts are the words of a komando command line that host ssh exec
// and host winrm exec run as a script: the value of -c (--cmd), and the
// one word after -- (remoteLine). Read from the flags komando's parser
// gave the line (c, from lineWords). Two or more words after -- are
// arguments.
func ownScripts(c *cobra.Command, args []string) map[int]bool {
	if c == nil || c.Name() != "exec" || !strings.HasPrefix(c.CommandPath(), "komando host ") {
		return nil
	}
	found := map[int]bool{}
	if d := c.Flags().ArgsLenAtDash(); d >= 0 && len(c.Flags().Args())-d == 1 {
		found[len(args)-1] = true // the words after -- run to the end
	}
	if f := c.Flags().Lookup("cmd"); f != nil && f.Changed {
		v := f.Value.String()
		for i, w := range args {
			if w == "--" {
				break
			}
			if w == v && i > 0 && (args[i-1] == "-c" || args[i-1] == "--cmd") || w == "--cmd="+v || w == "-c"+v {
				found[i] = true
			}
		}
	}
	return found
}

// protectedLine is the command line the protected question shows.
func protectedLine(args []string) string {
	return approvalLine(args, commandLineOf)
}

// storeYesAs has the audit store a yes to the question shown as stored:
// the shown question is compared with earlier yeses of this command, in
// memory only, and is never written.
func storeYesAs(cl *call, shown, stored string) {
	if cl.ttyStored == nil {
		cl.ttyStored = map[string]string{}
	}
	cl.ttyStored[shown] = stored
}

// confirmedForAudit is what the audit's confirmed field holds, masked to
// hide first: each yes as storeYesAs said to store it, any other question
// as Printer.Stored stores it (a line it holds that StoreAs named, such as
// a login program's words, as built from the masked words).
func confirmedForAudit(cl *call) []string {
	stored := make([]string, 0, len(cl.ttyYes)+1)
	for _, q := range cl.ttyYes {
		if s, ok := cl.ttyStored[q]; ok {
			q = s
		}
		stored = append(stored, cl.out.Stored(q))
	}
	if cl.promptConfirmed != "" {
		stored = append(stored, cl.out.Stored(cl.promptConfirmed))
	}
	return stored
}
