package cli

import (
	"maps"
	"slices"

	"github.com/sgnd/komando/internal/policy"
)

// checkHandedText checks the text the shell line raw hands to a shell, or
// to a program that runs it in one, each as a line one level deeper: the
// input of a shell (a here-string, a here-document, what echo, printf or
// cat print into a pipe), a <( ) file a shell or source runs, env -S, at,
// cmd /c and PowerShell's text. komando's policy reads it
// (policy.HandedText), so both see the same text. Text the policy cannot
// read with confidence is refused. The rest is read with cwd and vars
// (handedContext), but for text the guard's own readers already read on
// the line in that same folder and with those same variables (own: bash
// -c, eval, trap ...): reading it again would give the same answer.
func checkHandedText(cl *call, raw, home, cwd string, depth int, vars lineVars, own ownTexts) guardDecision {
	texts, ok := policy.HandedText(raw)
	if !ok {
		return deny("komando's guard cannot read the text this line hands to a shell to run (a lone carriage return, a here-document whose end is unclear, or text that grows past what it reads); write the commands on the line itself")
	}
	texts = append(texts, ranBodies(raw)...)
	for _, t := range texts {
		if own[t] {
			continue
		}
		if depth >= guardDepth {
			return tooDeep()
		}
		if d := checkShellIn(cl, t, home, cwd, depth+1, vars); d.Deny {
			return d
		}
	}
	return allow()
}

// handedContext is the working folder and the variables a text handed on
// by a line runs with. The guard does not know which command of the line
// hands the text on, so each variable holds every value it has anywhere
// on the line: the one before the line (start) and each one the line sets
// (end; lineVars.set adds a value to those a variable had). The folder is
// lostDir when the line's commands change it (moved), where a relative
// name is read as after a cd the guard cannot follow.
func handedContext(cl *call, start, end lineVars, home, cwd string, moved bool) (string, lineVars) {
	vars := maps.Clone(start)
	for k, vals := range end {
		if !varName.MatchString(k) {
			vars[k] = vals // the guard's own marks first: set reads them
		}
	}
	for k, vals := range end {
		if varName.MatchString(k) {
			vars.set(cl, k, vals, vals != nil, false, home, cwd)
		}
	}
	if moved {
		cwd = lostDir
	}
	return cwd, vars
}

// ownTexts are the texts the guard's own readers read as lines of a line
// (checkProgram) where the line is.
type ownTexts map[string]bool

func (o ownTexts) add(text string) {
	if o != nil {
		o[text] = true
	}
}

// sameVars says the line left its variables as they were: the same names,
// each with the same values, or unknown in both.
func sameVars(a, b lineVars) bool {
	return maps.EqualFunc(a, b, func(x, y []string) bool { return (x == nil) == (y == nil) && slices.Equal(x, y) })
}
