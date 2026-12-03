package cli

import (
	"net/url"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/out"
)

// One helper words every approval hint (S-8.6, C-C10): a stop that a flag
// lifts (--allow-dangerous, --yes) gets one fixed sentence that names every
// flag the real run needs, in two variants. An AI agent is told to ask the
// user first; a script or a person gets the whole command line to run.
// The hints the stops are built with stay as a fallback for the few paths
// that do not end here (a result per server).

// stdApprovalHint sets e's hint to the approval hint when a flag lifts e,
// and says whether it did. --reveal keeps its own hint: it never counts in
// a dry run.
func stdApprovalHint(cl *call, e *out.Error) bool {
	if e == nil || e.Exit != out.ExitPolicy || e.Final {
		return false
	}
	flags := e.Flags()
	if len(flags) == 0 || slices.Contains(flags, "--reveal") {
		return false
	}
	e.Hint = approvalText(cl, flags, cl.isAgent(), cl.dryRun())
	return true
}

// approvalText is the hint for flags: for an AI agent or not, in a dry
// run or not.
func approvalText(cl *call, flags []string, agent, dry bool) string {
	f := term.JoinAnd(flags)
	const window = " (komando then asks them in a window on their screen)"
	args := cl.args[1:]
	switch {
	case agent && dry:
		return "ask the user; once they agree, run it again without --dry-run and with " + f + window
	case agent:
		return "check with --dry-run, ask the user; once they agree, run it again with " + f + window
	case dry && plainLine(args):
		return "run it again without --dry-run and with " + f + ": `" + lineWith(args, flags, true) + "`"
	case dry:
		return "run it again without --dry-run and with " + f + beforeDash(args)
	case plainLine(args):
		return "check with --dry-run, then run it again with " + f + ": `" + lineWith(args, flags, false) + "`"
	}
	return "check with --dry-run, then run it again with " + f + beforeDash(args)
}

// beforeDash says where the flags go when args hold a --.
func beforeDash(args []string) string {
	if slices.Contains(args, "--") {
		return " (before the --)"
	}
	return ""
}

// secretFlag reports whether the value of the flag name may be a secret:
// the hint never repeats a line with one of them.
// It is the one list of komando's own secret flags: approvalLine hides
// their values too. A NAME-ref flag holds a reference, not a secret.
func secretFlag(name string) bool {
	if strings.HasSuffix(name, "-ref") {
		return false
	}
	return strings.Contains(name, "pass") || strings.Contains(name, "token") || strings.Contains(name, "secret") ||
		slices.Contains([]string{"content", "value", "env", "old", "new", "header", "data", "body"}, name)
}

// plainLine reports whether the hint may repeat args: no words for another
// program (after --), no free text (a word with a space or a quote), no
// value the mask would hide and no flag whose value may be a secret. A
// line with any of them could put a password into error.hint, which lands
// in CI logs.
func plainLine(args []string) bool {
	for _, a := range args {
		if a == "--" || strings.ContainsAny(a, " \t\n'\"`") || out.MaskSecrets(a) != a {
			return false
		}
		if name, ok := strings.CutPrefix(a, "--"); ok {
			name, _, _ = strings.Cut(name, "=")
			if secretFlag(name) {
				return false
			}
		}
	}
	return out.MaskSecrets(strings.Join(args, " ")) == strings.Join(args, " ")
}

// lineWith is the command line args with flags added before a `--` (when
// not there already), and without --dry-run when dropDry.
func lineWith(args, flags []string, dropDry bool) string {
	end := slices.Index(args, "--")
	if end < 0 {
		end = len(args)
	}
	var w []string
	for _, a := range args[:end] {
		if dropDry && (a == "--dry-run" || a == "--dry-run=true") {
			continue
		}
		w = append(w, a)
	}
	for _, f := range flags {
		if !slices.Contains(args[:end], f) {
			w = append(w, f)
		}
	}
	return commandLineOf(append(w, args[end:]...))
}

// protNeed: on protected targets the real run needs --yes too.
func protNeed(prot []string) []string {
	if len(prot) > 0 {
		return []string{"--yes"}
	}
	return nil
}

// approvalErr is a stop a flag lifts (C-C10): POLICY_BLOCKED
// (--allow-dangerous), or PROTECTED_TARGET, SAFETY_SETTING,
// SECRET_DESTINATION, OPEN_BIND and CONFIRM_REQUIRED (--yes). why says what
// would happen; need adds the other flags the real run needs (--yes on a
// protected target). The hint is the one approval hint for every one of
// those flags, for an agent or a script, as approvalHint gives at exit.
func approvalErr(cl *call, code, why string, need ...string) *out.Error {
	e := out.Errf(out.ExitPolicy, code, "", "%s", why).Need(need...)
	e.Hint = approvalText(cl, e.Flags(), cl.isAgent(), cl.dryRun())
	return e
}

// ownSecretsHidden is the words of a komando command line with komando's
// own secrets hidden (hideOwnSecrets), after its parser read the flags.
func ownSecretsHidden(words []string) []string {
	c, _, _ := lineWords(words)
	if c == nil || !c.Flags().Parsed() {
		return words
	}
	return hideOwnSecrets(c, words)
}

// hideOwnSecrets is words with the values that c's parser (pflag) gave a
// flag secretFlag names hidden, and the password of the positional
// argument c's Use names URL (or [URL]). The words are walked by pflag's own rule (a
// flag without NoOptDefVal takes the next word, a short group is read one
// letter at a time, -xVALUE and --name=VALUE hold the value), and a word is
// hidden only when it is exactly a value pflag gave that flag: anything
// that does not match is shown. Words after -- are the remote command.
func hideOwnSecrets(c *cobra.Command, words []string) []string {
	shown := slices.Clone(words)
	fs := c.Flags()
	hide := func(i, at int, f *pflag.Flag) {
		v := shown[i][at:]
		vals := []string{f.Value.String()}
		if sv, ok := f.Value.(pflag.SliceValue); ok {
			vals = sv.GetSlice()
		}
		if f.Changed && secretFlag(f.Name) && slices.Contains(vals, v) {
			shown[i] = shown[i][:at] + secretValueHidden(f.Name, v)
		}
	}
	var pos []int
	for i := 0; i < len(shown); i++ {
		w := shown[i]
		switch {
		case w == "--":
			i = len(shown)
		case !strings.HasPrefix(w, "-") || w == "-":
			pos = append(pos, i)
		case strings.HasPrefix(w, "--"):
			name, _, has := strings.Cut(w[2:], "=")
			f := fs.Lookup(name)
			switch {
			case f == nil:
				return words // the parser would have refused it: show it as typed
			case has:
				hide(i, len(name)+3, f)
			case f.NoOptDefVal == "" && i+1 < len(shown):
				i++
				hide(i, 0, f)
			}
		default:
			for j := 1; j < len(w); j++ {
				f := fs.ShorthandLookup(w[j : j+1])
				if f == nil {
					return words
				}
				if f.NoOptDefVal != "" && (j+1 == len(w) || w[j+1] != '=') {
					continue
				}
				switch {
				case j+1 < len(w) && w[j+1] == '=':
					hide(i, j+2, f)
				case j+1 < len(w):
					hide(i, j+1, f)
				case i+1 < len(shown):
					i++
					hide(i, 0, f)
				}
				break
			}
		}
	}
	if k := slices.IndexFunc(strings.Fields(c.Use)[1:], func(p string) bool { return strings.Trim(p, "[]") == "URL" }); k >= 0 {
		args := fs.Args()
		if d := fs.ArgsLenAtDash(); d >= 0 {
			args = args[:d]
		}
		if p := len(pos) - len(args) + k; k < len(args) && p >= 0 && p < len(pos) && shown[pos[p]] == args[k] {
			shown[pos[p]] = urlPasswordHidden(args[k])
		}
	}
	return shown
}

// secretValueHidden is the value v of komando's secret flag name as a line
// shows it: a credential: reference as it is; for --env the name kept, and
// the value too when the name decides what runs (decidesWhatRuns: BASH_ENV,
// LD_PRELOAD, PATH, HOME ...); for --header the header's name kept.
func secretValueHidden(name, v string) string {
	ref := func(x string) bool { return strings.HasPrefix(x, "credential:") }
	switch k, val, ok := strings.Cut(v, "="); {
	case ref(v):
		return v
	case name == "env" && ok:
		if ref(val) || decidesWhatRuns(k) {
			return v
		}
		return k + "=" + out.Hidden
	case name == "env":
		return v // --env NAME passes this computer's value on
	}
	if k, _, ok := strings.Cut(v, ":"); name == "header" && ok {
		return k + ": " + out.Hidden
	}
	return out.Hidden
}

// urlPasswordHidden is w with the password of a URL hidden, read with the
// URL parser: a word that is no URL with a password is shown as typed.
func urlPasswordHidden(w string) string {
	u, err := url.Parse(w)
	if err != nil || u.User == nil || u.Host == "" {
		return w
	}
	if _, ok := u.User.Password(); !ok {
		return w
	}
	s := strings.Index(w, "://")
	if s < 0 {
		return w
	}
	rest := w[s+3:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	at := strings.LastIndex(rest[:end], "@")
	colon := strings.Index(rest[:max(at, 0)], ":")
	if at < 0 || colon < 0 {
		return w
	}
	return w[:s+3] + rest[:colon+1] + out.Hidden + rest[at:]
}
