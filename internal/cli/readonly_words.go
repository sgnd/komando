package cli

import (
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
)

// cluster exec runs a command's words as given, with no shell added. Its
// --read-only is held to the same promise as exec's
// (readonly.go): a command komando does not know only reads is refused
// (READ_ONLY_VIOLATION), on every target.

// readOnlyWords checks the words of a --read-only command (words, as run
// without a shell); mutating is false for one that passed.
func readOnlyWords(cl *call, words []string) (mutating bool, err error) {
	if err := checkReadOnly(cl, out.ArgvLine(words)); err != nil {
		return true, err
	}
	return false, nil
}

// clusterExecRisk is how cluster exec rates its command (words): a change,
// unless it is declared --read-only and known to only read.
func clusterExecRisk(cl *call, words []string, readOnly bool) (driver.Risk, error) {
	if !readOnly {
		return driver.RiskWrite, nil
	}
	mutating, err := readOnlyWords(cl, words)
	if err != nil || mutating {
		return driver.RiskWrite, err
	}
	return driver.RiskRead, nil
}

// argWord is w as one argument for the shell: bare when the shell reads it
// as it is, else single-quoted.
func argWord(w string) string { return out.ShellWord(w) }
