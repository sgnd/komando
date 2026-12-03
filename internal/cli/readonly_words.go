package cli

import (
	"regexp"
	"strings"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/sshx"
)

// cluster exec runs a command's words as given, with no shell added. Its
// --read-only is held to the same promise as exec's
// (readonly.go): a command komando does not know only reads is refused
// (READ_ONLY_VIOLATION), on every target.

// readOnlyWords checks the words of a --read-only command (words, as run
// without a shell); mutating is false for one that passed.
func readOnlyWords(cl *call, words []string) (mutating bool, err error) {
	if err := checkReadOnly(cl, argvLine(words)); err != nil {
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

// argvLine is a command that runs as an argument vector (a pod's exec, a
// kubeconfig login program, a kubectl or docker command line), written as
// the shell line that reads back into the same words. The policy reads
// this line, so it judges the words the program gets: a script given to
// sh -c as one word is read as that script, and a word that only holds
// text (grep 'rm -rf /') stays one argument. A first word with = in it
// is quoted too: the shell would read it as a variable setting.
func argvLine(words []string) string {
	q := make([]string, len(words))
	for i, w := range words {
		if q[i] = argWord(w); i == 0 && q[i] == w && strings.Contains(w, "=") {
			q[i] = sshx.Q(w)
		}
	}
	return strings.Join(q, " ")
}

// argWord is w as one argument for the shell: bare when the shell reads it
// as it is, else single-quoted.
func argWord(w string) string {
	if w != "" && plainArgWord.MatchString(w) {
		return w
	}
	return sshx.Q(w)
}

// plainArgWord is a word the shell reads as it is: no quote, blank,
// operator, expansion, glob, brace or leading ~.
var plainArgWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)
