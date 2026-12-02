package cli

import (
	"regexp"
	"strings"

	"github.com/sgnd/komando/internal/sshx"
)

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
