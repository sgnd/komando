package cli

import (
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
)

// Suggestions for a word komando does not know (S-5.17, S-8.8): the word
// komando thinks was meant goes in the additive error.suggestion, and the
// hint is the whole command line with that word in place, so an agent
// that reads only the hint can run it. A person reads the "did you mean"
// in the message.

// suggest records right as the suggestion for wrong: error.suggestion, and
// a hint with the command line it gives.
func suggest(cl *call, e *out.Error, wrong, right string) *out.Error {
	e.Suggestion = right
	if line, ok := swappedLine(cl.args[1:], wrong, right); ok {
		e.Hint = "run it again with " + right + ": `" + line + "`"
	} else if e.Hint != "" {
		e.Hint = "use " + right + "; " + e.Hint
	} else {
		e.Hint = "use " + right
	}
	return e
}

// swappedLine is the command line args with the word wrong replaced by
// right, also as one part of a list (--via a,wrong) or of --flag=wrong.
// Without a command tree no line is given: a secret's value could not be
// told apart.
func swappedLine(args []string, wrong, right string) (string, bool) {
	if wrong == "" || commandTree == nil {
		return "", false
	}
	found := false
	w := slices.Clone(args)
	for i, a := range w {
		if found {
			break
		}
		if a == wrong {
			w[i], found = right, true
			continue
		}
		if a == "--" { // a remote command's words are its own
			break
		}
		parts := strings.FieldsFunc(a, func(r rune) bool { return r == ',' || r == '=' })
		if slices.Contains(parts, wrong) {
			var b strings.Builder
			tok := ""
			flush := func() {
				if tok == wrong && !found {
					tok, found = right, true
				}
				b.WriteString(tok)
				tok = ""
			}
			for _, r := range a {
				if r == ',' || r == '=' {
					flush()
					b.WriteRune(r)
					continue
				}
				tok += string(r)
			}
			flush()
			w[i] = b.String()
		}
	}
	if !found {
		return "", false
	}
	// the remote command's words may hold a password: the line ends at --
	if i := slices.Index(w, "--"); i >= 0 {
		w = append(w[:i:i], "--", "…")
	}
	// an argument that holds a login name with a password, or a URL with a login
	// name or a query (inventory.Shown), gives no line: the hint would repeat it
	if slices.ContainsFunc(w, argHoldsPair) || slices.ContainsFunc(w, argNotRepeated) {
		return "", false
	}
	w, ok := withoutSecretArgs(w)
	if !ok {
		return "", false
	}
	return commandLineOf(w), true
}

// pairWords are the words of args that hold a login name with a password, and
// the pieces of the password: an error, a hint or a warning that repeats one
// of them, whole or in part, shows [hidden] in its place. They are the words
// as the shell gave them (a quoted word with a space is one), not the text
// cut again.
// urlWords are the URLs of args, whole or after a flag's =, up to --: an error,
// a hint, a warning or an audit record that repeats one shows it by its scheme
// and hosts (out.ShowInErrors), as a URL may hold a login name and a token.
func urlWords(args []string) []string {
	var words []string
	for _, a := range args {
		if a == "--" {
			break // the words after it are the remote command's own
		}
		for _, w := range []string{a, a[strings.Index(a, "=")+1:]} {
			if out.SchemeOf(w) != "" && !slices.Contains(words, w) {
				words = append(words, w)
			}
		}
	}
	return words
}

func pairWords(args []string) []string {
	var words []string
	for _, a := range args {
		if a == "--" {
			break // the words after it are the remote command's own
		}
		for _, w := range []string{a, a[strings.Index(a, "=")+1:]} {
			if !inventory.HoldsPairAt(w) {
				continue
			}
			words = append(words, w)
			rest := w[len(out.SchemeOf(w)):]
			at := strings.LastIndex(rest, "@")
			if at < 0 {
				continue
			}
			if _, pw, ok := strings.Cut(rest[:at], ":"); ok {
				if len(pw) >= 3 { // a shorter one would hide every copy of its letters; the pair pattern hides it
					words = append(words, pw)
				}
				for _, piece := range strings.FieldsFunc(pw, func(r rune) bool { return strings.ContainsRune(" @/?#&:", r) }) {
					if len(piece) >= 3 {
						words = append(words, piece)
					}
				}
			}
		}
	}
	return words
}

// argNotRepeated: a (or a part of it, in a list or after =) is a word an error
// shows otherwise (inventory.Shown): a URL with a login name, a path or a query.
func argNotRepeated(a string) bool {
	return slices.ContainsFunc(append(strings.FieldsFunc(a, func(r rune) bool { return r == ',' || r == '=' }), a),
		func(p string) bool { return inventory.Shown(p) != p })
}

// argHoldsPair: a (or a part of it, in a list or after =) holds or may hold a
// login name with a password.
func argHoldsPair(a string) bool {
	if inventory.HoldsSecretPair(a) {
		return true
	}
	return slices.ContainsFunc(strings.FieldsFunc(a, func(r rune) bool { return r == ',' || r == '=' }), inventory.HoldsSecretPair)
}

// withoutSecretArgs ends the line w of a secretValueLeaves command at its
// last command word and NAME: any argument may be the secret's value. The
// command is found in the tree (commandTree) by its id, so an alias (vault,
// secrets) and a flag between the words (-o json) count too. A walk that
// stops above such a command (a word it cannot place) gives no line: false.
func withoutSecretArgs(w []string) ([]string, bool) {
	c := commandTree(w)
	for i := 0; i < len(w); i++ {
		a := w[i]
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if flagTakesNext(c, a) {
				i++
			}
			continue
		}
		sub := subCommand(c, a)
		if sub == nil {
			break
		}
		if c = sub; secretValueLeaves[cmdID(c)] {
			return append(w[:i+1:i+1], "NAME"), true
		}
	}
	return w, !readsASecretBelow(c)
}

// readsASecretBelow reports whether c or a command below it is one of
// secretValueLeaves.
func readsASecretBelow(c *cobra.Command) bool {
	if secretValueLeaves[cmdID(c)] {
		return true
	}
	for _, s := range c.Commands() {
		if readsASecretBelow(s) {
			return true
		}
	}
	return false
}

// subCommand is c's sub-command named word, by its name or an alias, or nil.
func subCommand(c *cobra.Command, word string) *cobra.Command {
	for _, s := range c.Commands() {
		if s.Name() == word || s.HasAlias(word) {
			return s
		}
	}
	return nil
}

// flagTakesNext reports whether cobra reads the word after the flag a
// (--name or -x, typed under c) as its value: unless a holds the value
// (=), or the flag is known to need none.
func flagTakesNext(c *cobra.Command, a string) bool {
	if strings.Contains(a, "=") {
		return false
	}
	name, long := strings.CutPrefix(a, "--")
	if !long && len(a) != 2 {
		return false // -abc: a group of short flags
	}
	find := func(fs *pflag.FlagSet) *pflag.Flag {
		if long {
			return fs.Lookup(name)
		}
		return fs.ShorthandLookup(a[1:])
	}
	f := find(c.Flags())
	if f == nil {
		f = find(c.InheritedFlags())
	}
	if f == nil {
		f = find(c.Root().PersistentFlags())
	}
	return f == nil || f.NoOptDefVal == ""
}

// nearWords are the names within reach of word (S-5.17): an edit distance
// of 1 for a word of 4 letters or fewer, 2 for a longer one; the closest
// first, at most two.
func nearWords(word string, names []string) []string {
	limit := 2
	if len([]rune(word)) <= 4 {
		limit = 1
	}
	type cand struct {
		name string
		d    int
	}
	var cs []cand
	for _, n := range names {
		if d := editDistance(strings.ToLower(word), strings.ToLower(n)); d <= limit && !slices.ContainsFunc(cs, func(c cand) bool { return c.name == n }) {
			cs = append(cs, cand{n, d})
		}
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].d < cs[j].d || cs[i].d == cs[j].d && cs[i].name < cs[j].name })
	var res []string
	for _, c := range cs {
		if len(res) == 2 {
			break
		}
		res = append(res, c.name)
	}
	return res
}

// commandNames are the names a person may type for cmd's sub-commands:
// each visible one's name.
func commandNames(cmd *cobra.Command) []string {
	var names []string
	for _, c := range cmd.Commands() {
		if c.IsAvailableCommand() {
			names = append(names, c.Name())
		}
	}
	return names
}

// foreignWords is the one table of words a person or an agent types at
// komando's top level that are no command, and the komando command that
// does that job (S-5.17): words from other tools (kubectl, apt) and the
// names of commands komando had before v0.18.0 or never had (upload, db,
// postgres). A word here is a hint only: it runs nothing, and the answer
// stays USAGE with exit 2. TestUnknownWordTable walks the table.
var foreignWords = map[string]string{
	"get":        "list",
	"ps":         "host ssh exec SERVER --read-only -- docker ps",
	"docker":     "host ssh exec SERVER -- docker ...",
	"kubectl":    "cluster kubernetes raw NAME -- ...",
	"psql":       "database postgres query NAME",
	"mysql":      "database mysql query NAME",
	"redis-cli":  "cache redis raw NAME -- ...",
	"apt":        "host ssh exec SERVER -- apt",
	"apt-get":    "host ssh exec SERVER -- apt-get",
	"yum":        "host ssh exec SERVER -- yum",
	"dnf":        "host ssh exec SERVER -- dnf",
	"systemctl":  "host ssh exec SERVER -- systemctl",
	"exec":       "host ssh exec SERVER -- ...",
	"journalctl": "host ssh exec SERVER -- journalctl",
	"ssh":        "host ssh shell SERVER",
	"scp":        "copy",
	"rsync":      "copy --sync",
	"crontab":    "host ssh exec SERVER -- crontab -l",
	"aws":        "login aws",
	"rm":         "host ssh remove NAME",
	"delete":     "host ssh remove NAME",
	"remove":     "host ssh remove NAME",
	"del":        "host ssh remove NAME",

	// names komando had before v0.18.0 (the cuts moved their jobs), and
	// the words of kinds that people and agents type first
	"upload":   "copy FILE SERVER:PATH",
	"download": "copy SERVER:PATH FILE",
	"cp":       "copy SOURCE DESTINATION",
	"sync":     "copy SOURCE DESTINATION --sync",
	"fs":       "host ssh exec SERVER --read-only -- cat PATH",
	"job":      "host ssh exec SERVER -- COMMAND",
	"shell":    "host ssh shell SERVER",
	"cron":     "host ssh exec SERVER --read-only -- crontab -l",
	"user":     "host ssh exec SERVER --read-only -- getent passwd",
	"net":      "host ssh exec SERVER --read-only -- ss -tln",
	"reboot":   "host ssh exec SERVER -- systemctl reboot",
	"svc":      "snippet exec svc-status TARGET --var unit=NAME",
	"pkg":      "snippet exec pkg-security TARGET",
	"logs":     "snippet exec logs TARGET --var unit=NAME",
	"facts":    "snippet exec facts TARGET",
	"recipe":   "snippet",
	"rename":   "host ssh rename OLD NEW",
	"secret":   "credential",
	"key":      "credential key",
	"conn":     "list",
	"db":       "database KIND query NAME",
	"postgres": "database postgres query NAME",
	"k8s":      "cluster kubernetes raw NAME -- ...",
	"swarm":    "cluster swarm raw NAME -- ...",
	"s3":       "storage s3 object list NAME",
	"sftp":     "storage sftp object list NAME",
	"kafka":    "queue kafka topic list NAME",
	"rabbitmq": "queue rabbitmq topic list NAME",
}

// foreignCommand is the komando command for a foreign word at the top
// level, given the words after it. A delete word followed by a komando
// noun means that noun's rm (`komando delete NOUN x` is `NOUN rm x`), and
// followed by the name of a saved entry, that entry's own remove.
func foreignCommand(root *cobra.Command, word string, rest []string) (string, bool) {
	cmd, ok := foreignWords[strings.ToLower(word)]
	if !ok {
		return "", false
	}
	if strings.HasSuffix(cmd, " remove NAME") && len(rest) > 0 {
		if c, _, err := root.Find(rest[:1]); err == nil && c != root && c.HasSubCommands() {
			if rm, _, err := c.Find([]string{"rm"}); err == nil && rm != c {
				return strings.TrimSpace(c.Name() + " rm " + strings.Join(rest[1:], " ")), true
			}
		}
		if len(rest) == 1 {
			// the entry's own remove when the name is one a person saved
			if st, err := loadState(); err == nil {
				if kind, have, found := st.FindName(rest[0]); found {
					if path := sameVerbPath(root, st, kind, have, "remove"); path != nil {
						return strings.Join(path, " ") + " " + have, true
					}
				}
			}
			return "host ssh remove " + rest[0], true
		}
	}
	return cmd, true
}

// providerPath is the command of a type's provider that a word left out:
// `komando redis raw` reads redis as the type (an alias of cache), and raw
// is a command of cache redis. It is the path when the typed word before
// word names one provider that has the command, or when only one provider
// of cmd has it; "" when no provider has it or it is not clear which.
func providerPath(cl *call, cmd *cobra.Command, word string) string {
	var have []*cobra.Command
	for _, p := range cmd.Commands() {
		if !p.IsAvailableCommand() || !p.HasSubCommands() {
			continue
		}
		for _, c := range p.Commands() {
			if c.IsAvailableCommand() && c.Name() == word {
				have = append(have, p)
			}
		}
	}
	if i := slices.Index(cl.args, word); i > 1 {
		for _, p := range have {
			if cl.args[i-1] == p.Name() {
				return strings.TrimPrefix(p.CommandPath(), "komando ") + " " + word
			}
		}
	}
	if len(have) == 1 {
		return strings.TrimPrefix(have[0].CommandPath(), "komando ") + " " + word
	}
	return ""
}

// unknownCommandErr is the usage error for a word that names no command
// of cmd (S-5.17): a foreign word's komando command first, then the
// nearest names; the hint names a command only when there is exactly one.
func unknownCommandErr(cl *call, cmd *cobra.Command, word string, rest []string) *out.Error {
	e := out.Usage("unknown command %q", word)
	if cmd.HasParent() {
		e = out.Usage("unknown command %q for %q", word, cmd.CommandPath())
		if path := providerPath(cl, cmd, word); path != "" {
			e.Message += "; komando does this with `komando " + path + "`"
			e.Suggestion = path
			e.Hint = "run `komando " + path + "` instead"
			return e
		}
	} else if fc, ok := foreignCommand(cmd, word, rest); ok {
		e.Message += "; komando does this with `komando " + fc + "`"
		e.Suggestion = fc
		e.Hint = "run `komando " + fc + "` instead"
		return e
	}
	near := nearWords(word, commandNames(cmd))
	switch len(near) {
	case 0:
		e.Hint = "see `" + cmd.CommandPath() + " --help` for the list of commands"
	case 1:
		e.Message += "; did you mean " + near[0] + "?"
		suggest(cl, e, word, near[0])
	default:
		e.Message += "; did you mean " + strings.Join(near, " or ") + "?"
		e.Hint = "see `" + cmd.CommandPath() + " --help` for the list of commands"
	}
	return e
}
