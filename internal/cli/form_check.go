package cli

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// formRunSpec runs the commands the form built for sp, with the spec's own
// step for what an import returned (protecting a cluster it added).
func formRunSpec(cl *call, self string, st *store.State, sp formSpec, a formAnswers, cmds [][]string) (formRan, error) {
	return formRunAll(cl, self, cmds, func(imported []string) [][]string { return formAfter(st, sp, a, imported) })
}

// formRan is what formRunAll did: the exit code of the line that stopped it
// (0 when every line ran), whether that line is the check after an add
// (test, login, vpn KIND start), and the lines that ran with exit 0, in
// order: what they made is kept even when a later line failed.
type formRan struct {
	code  int
	check bool
	ok    [][]string
}

// formRunAll runs the commands here, each shown first as the review showed
// it (screenShown), until one fails (formRan). Each runs on the person's terminal, stdin
// and stderr both, as a typed line does: a command that asks a person (a
// password with --ask-password, a key to trust, a yes) asks there, hidden
// where it is a secret. An import runs with its result read, not shown as
// JSON: its text is printed as the import prints it, and after returns the
// commands to run next for the names it returned (nil: none).
func formRunAll(cl *call, self string, cmds [][]string, after func(imported []string) [][]string) (formRan, error) {
	var r formRan
	for i := 0; i < len(cmds); i++ {
		c := cmds[i]
		fmt.Fprintf(cl.out.Err, "$ komando %s\n", screenShown(c))
		var got bytes.Buffer
		imp := c[0] == "import" && after != nil
		x := pickCommand(cl, self, c)
		if imp {
			x = pickCommand(cl, self, append(slices.Clone(c), "-o", "json"))
			x.Stdout = &got
		}
		x.Env = append(x.Env, screenChildEnv(cl)...) // the audit rows of an add from the screen say so
		code, err := formExitCode(pickRun(x))
		if imp {
			res, e, ok := formImportResult(got.Bytes())
			switch {
			case ok && e != nil:
				fmt.Fprintf(cl.out.Err, "%s\n", cmp.Or(strings.TrimSpace(e.Message+" "+e.Hint), e.Code))
				formSayImportUnread(cl, after)
				if err == nil && code == 0 {
					r.code, r.ok = out.ExitError, append(r.ok, c) // it ran: what it brought in stays
					return r, nil
				}
			case ok && res.Action == "added":
				fmt.Fprint(cl.out.W, res.Text())
				cmds = slices.Insert(cmds, i+1, after(res.Conns)...)
			default:
				// fail closed: without the names the protect step cannot run
				_, _ = cl.out.W.Write(got.Bytes())
				if err == nil && code == 0 {
					formSayImportUnread(cl, after)
					r.code, r.ok = out.ExitError, append(r.ok, c)
					return r, nil
				}
			}
		}
		if err != nil {
			return r, err
		}
		if code == 0 {
			r.ok = append(r.ok, c)
			continue
		}
		if left := formUnprotected(cmds[i:]); left != "" {
			fmt.Fprintln(cl.out.Err, left)
		}
		r.code, r.check = code, i == len(cmds)-1 && i > 0 && formIsCheck(c)
		return r, nil
	}
	return r, nil
}

// formImportUnread is what the form says when it cannot read what an import
// added: no result, a result that did not add, or an error.
const formImportUnread = "komando could not read what the import added, so the form stops here: it did not protect or test what came in. See what came in with `komando list`."

// formSayImportUnread says formImportUnread and, when the form has a protect
// step, the command that protects each entry the import added.
func formSayImportUnread(cl *call, after func(imported []string) [][]string) {
	fmt.Fprintln(cl.out.Err, formImportUnread)
	if steps := after([]string{"NAME"}); len(steps) > 0 {
		fmt.Fprintf(cl.out.Err, "Protect each one it added with `komando %s`.\n", strings.Join(steps[0], " "))
	}
}

func formExitCode(err error) (int, error) {
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee):
		return ee.ExitCode(), nil
	}
	return 0, err
}

// formIsCheck: the command shows that what was just added works.
func formIsCheck(c []string) bool {
	switch {
	case len(c) >= 1 && c[0] == "test":
		return true
	case len(c) >= 3 && c[0] == "vpn" && c[2] == "start":
		return true
	}
	return false
}

// connTypes are the types whose entries are conns, each with the seven
// inventory verbs per provider.
var connTypes = []string{"database", "cache", "queue", "storage", "cluster", "registry", "site"}

// formRemoveCmd takes out again what the add in cmds added (TYPE PROVIDER
// remove NAME), or nil when it is not one add of one name.
func formRemoveCmd(cmds [][]string) []string {
	for _, c := range cmds {
		if len(c) >= 4 && c[2] == "add" && (c[0] == "host" || c[0] == "vpn" || slices.Contains(connTypes, c[0])) {
			return []string{c[0], c[1], "remove", c[3]}
		}
	}
	return nil
}

// formUnprotected names the clusters the protect step has not protected, from
// the commands that were still to run when one stopped, and the command that
// protects each. "" when none of them is a protect edit.
func formUnprotected(cmds [][]string) string {
	var names []string
	for _, c := range cmds {
		if len(c) == 5 && c[0] == "cluster" && c[1] == "kubernetes" && c[2] == "edit" && c[4] == "--protected" {
			names = append(names, c[3])
		}
	}
	if len(names) == 0 {
		return ""
	}
	return "not protected yet: run `komando cluster kubernetes edit NAME --protected` for each of: " + strings.Join(names, ", ")
}

// The checks a line built on the interactive screen passes before the
// review draws it and a child process gets it: no approval flag, no value
// read as a flag, no password (design note 3.1 and 3.3).

// screenFlagProblem checks the words before --: none is an approval flag
// (a decision a screen never makes, S-7.6), and each that starts with - is
// --name=value or --name, one flag. A value read from a server (a database
// named --allow-dangerous) is never a word of its own.
func screenFlagProblem(words []string) string {
	head := screenHead(words)
	if carriesApproval(head) {
		return "komando never adds --yes, --allow-dangerous or --reveal here: the command asks you itself"
	}
	for _, w := range head {
		if strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") {
			return w + " would be read as a flag"
		}
	}
	return ""
}

// screenJoinFlags writes each flag value of an add form's line inside its
// flag's word (--via=jump1, not --via jump1), as the command forms do, and
// says why the line cannot be shown when a word before -- that starts with
// - is not a flag of its command. A value typed or picked on the form
// (notes that read --yes, a saved name that starts with -) is then never a
// word of its own, so it can never be read as a flag (Audit I-1).
func screenJoinFlags(cl *call, words []string) ([]string, string) {
	root := newRootFor(cl, words)
	cmd, _, err := root.Find(words)
	if err != nil || cmd == root {
		return nil, "these answers make no command"
	}
	head := screenHead(words)
	joined := make([]string, 0, len(words))
	for i := 0; i < len(head); i++ {
		w := head[i]
		if !strings.HasPrefix(w, "-") {
			joined = append(joined, w)
			continue
		}
		f, value, hasValue := screenFlagOf(cmd, w)
		if f == nil {
			return nil, w + " would be read as a flag"
		}
		w = "--" + f.Name
		switch {
		case hasValue:
			w += "=" + value
		case f.NoOptDefVal == "": // a flag that takes a value: the next word is it
			if i+1 >= len(head) {
				return nil, w + " has no value"
			}
			i++
			w += "=" + head[i]
		}
		joined = append(joined, w)
	}
	return append(joined, words[len(head):]...), ""
}

// screenFlagOf is the flag of cmd that the word w names (--name,
// --name=value, or the one letter -n), with the value written in the word.
// nil: w is no flag of cmd.
func screenFlagOf(cmd *cobra.Command, w string) (f *pflag.Flag, value string, hasValue bool) {
	lookup := func(long string, short bool) *pflag.Flag {
		for _, fs := range []*pflag.FlagSet{cmd.Flags(), cmd.InheritedFlags()} {
			if short {
				if f := fs.ShorthandLookup(long); f != nil {
					return f
				}
			} else if f := fs.Lookup(long); f != nil {
				return f
			}
		}
		return nil
	}
	if long, ok := strings.CutPrefix(w, "--"); ok {
		name, value, hasValue := strings.Cut(long, "=")
		return lookup(name, false), value, hasValue
	}
	short := strings.TrimPrefix(w, "-")
	if len(short) != 1 { // -abc: letters run together, never written by a form
		return nil, "", false
	}
	return lookup(short, true), "", false
}

// loginFields are the kinds of field whose value is an address or a
// login, by the field's key in the form source (an add form's own key, a
// flag's name, an argument's Use word): the only ones a password could be
// pasted into, so the only ones the password check reads (confirm read,
// N10). An address question marked addr in its form is one too.
// The VPN edit forms' --server, --portal and --proxy-address are addresses too.
var loginFields = []string{"user", "address", "url", "host", "endpoint", "server", "portal", "proxy-address"}

// loginField says whether the field with this key holds an address or a
// login.
func loginField(key string, addr bool) bool {
	name := key
	if _, rest, ok := strings.Cut(key, ":"); ok { // flag:url, k2:address
		name = rest
	}
	return addr || slices.Contains(loginFields, strings.ToLower(name))
}

// pastedSecret takes the password out of user:password@host or
// scheme://user:password@host, as people paste them from a hosting email.
func pastedSecret(s string) (string, bool) {
	at := strings.LastIndex(s, "@")
	if at < 0 {
		return s, false
	}
	start := 0
	if i := strings.Index(s[:at], "://"); i >= 0 {
		start = i + 3
	}
	user := s[start:at]
	c := strings.Index(user, ":")
	if c < 0 {
		return s, false
	}
	return s[:start] + user[:c] + s[at:], true
}

// credentialShaped says whether v, the whole value, holds a password: what
// pastedSecret says, and nothing else. pastedSecret is main's function as it
// is (the same bytes as origin/main: TestPastedSecretIsMains); the form's clean-up
// (screenField), this check, the review and the address questions of the
// line questions (prompter_add.go) all call it, and no rule is written beside
// it.
func credentialShaped(v string) bool {
	_, found := pastedSecret(v)
	return found
}

// secretProblem is why a login or address answer, or the word of the line
// it went into, cannot be shown or run, or "".
func secretProblem(label, v string, words []string) string {
	const why = " holds a password: komando asks for it itself, hidden, and never puts it on a line"
	if v == "" {
		return ""
	}
	if credentialShaped(v) {
		return label + why
	}
	for _, w := range screenHead(words) {
		if !strings.Contains(w, v) {
			continue
		}
		if name, val, ok := strings.Cut(w, "="); ok && strings.HasPrefix(name, "--") {
			w = val
		}
		if credentialShaped(w) {
			return label + why
		}
	}
	return ""
}

// dashProblem is why a value that starts with - cannot go on the line, or
// "": it would stand as a word of its own (a positional word, or the name
// part of a word), where it is read as a flag. Inside --name=value it is
// the person's text (notes "-- moved", confirm read N11).
func dashProblem(label, v string, words []string) string {
	if !strings.HasPrefix(strings.TrimSpace(v), "-") {
		return ""
	}
	for _, w := range screenHead(words) {
		if !strings.Contains(w, v) {
			continue
		}
		if name, val, ok := strings.Cut(w, "="); ok && strings.HasPrefix(name, "--") && strings.Contains(val, v) && !strings.Contains(name, v) {
			continue
		}
		return label + " cannot start with -: it would be read as a flag"
	}
	return ""
}

// screenHead is the words before --: the rest is another program's.
func screenHead(words []string) []string {
	if i := slices.Index(words, "--"); i >= 0 {
		return words[:i]
	}
	return words
}
