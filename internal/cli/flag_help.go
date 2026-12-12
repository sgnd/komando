package cli

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/out"
)

// Help for a mistyped flag: the closest long flag, a did-you-mean for an
// unknown short letter, and the example that shows a flag in use.

// closestFlag is the flag of cmd (its own or inherited) nearest to a
// mistyped name, or "" when none is near enough to be a typo.
func closestFlag(cmd *cobra.Command, typed string) string {
	best, bestD := "", 3 // more than 2 typos is not a typo
	var prefixed []string
	visit := func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		if d := editDistance(typed, f.Name); d < bestD {
			best, bestD = f.Name, d
		}
		if len(typed) >= 3 && strings.HasPrefix(f.Name, typed) {
			prefixed = append(prefixed, f.Name)
		}
	}
	cmd.Flags().VisitAll(visit)
	cmd.InheritedFlags().VisitAll(visit)
	if best == "" && len(prefixed) == 1 {
		best = prefixed[0] // --conn for --connect-timeout
	}
	return best
}

// shorthandSuggest is the did-you-mean for an unknown short letter typed in
// word (S-5.16): first the habits of other tools (-it, -n, -L, -w), then
// the long flags of cmd that start with the same letter, at most two.
func shorthandSuggest(cmd *cobra.Command, letter, word string) string {
	has := func(name string) bool { f := cmd.Flags().Lookup(name); return f != nil && !f.Hidden }
	switch {
	case word == "-it" || word == "-ti":
		if strings.HasPrefix(cmd.CommandPath(), "komando cluster") {
			return "komando runs one command and returns; for a shell in a pod: `komando cluster kubernetes shell NAME POD`"
		}
		return "komando runs one command and returns; for a shell on a server: `komando host ssh shell TARGET`"
	case letter == "n" && has("limit"):
		return "did you mean --limit?"
	case letter == "L" || letter == "R" || letter == "D":
		return "port forwarding is `komando host ssh tunnel start TARGET -" + letter + " SPEC`"
	case letter == "w" && has("wait"):
		return "did you mean --wait?"
	}
	var near []string
	visit := func(f *pflag.Flag) {
		// never an approval flag: a typo is no reason to hand one out
		if !f.Hidden && strings.HasPrefix(f.Name, strings.ToLower(letter)) && !approvalFlag.MatchString("--"+f.Name) && !slices.Contains(near, "--"+f.Name) {
			near = append(near, "--"+f.Name)
		}
	}
	cmd.Flags().VisitAll(visit)
	if len(near) == 0 || len(near) > 2 {
		return ""
	}
	return "did you mean " + strings.Join(near, " or ") + "?"
}

// flagValueErr is e for a flag given a value it does not take (pflag's
// "invalid argument "VALUE" for "--flag" flag: OWN"): the flag's own message
// and hint (flagHint), without pflag's words around it. The value is never
// repeated: a password given to a flag that takes none (--ask-password=SECRET)
// would come back. The standard library's parse errors become what the flag
// takes; a flag's own message names "the value" where it said the value.
func flagValueErr(cmd *cobra.Command, e *out.Error, m string) (*out.Error, bool) {
	head, own, ok := strings.Cut(m, " flag: ")
	if !ok {
		return nil, false
	}
	value := ""
	if q, _, ok := strings.Cut(strings.TrimPrefix(head, "invalid argument "), " for "); ok {
		if v, err := strconv.Unquote(q); err == nil {
			value = v
		}
	}
	name := head[strings.LastIndex(head, " ")+1:] // "--warn" or "-n, --namespace"
	name = strings.Trim(name, `"`)
	if len(name) == 3 { // a one-letter flag (cluster -n): its short spelling
		name = name[1:]
	}
	msg, hint, hinted := strings.Cut(own, flagHintSep)
	if strings.HasPrefix(msg, "strconv.") {
		msg = flagTakes(cmd, name)
	}
	e.Message = name + ": " + withoutValue(msg, value)
	switch {
	case hinted:
		e.Hint = withoutValue(hint, value)
	case exampleWith(cmd, name) != "":
		e.Hint = "for example: " + exampleWith(cmd, name)
	}
	return e, true
}

// flagTakes says what the flag called name (--x or x) takes, by its type.
func flagTakes(cmd *cobra.Command, name string) string {
	n := strings.TrimLeft(name, "-")
	f := cmd.Flags().Lookup(n)
	if f == nil && len(n) == 1 {
		f = cmd.Flags().ShorthandLookup(n)
	}
	t := ""
	if f != nil {
		t = f.Value.Type()
	}
	switch {
	case t == "bool":
		return "takes no value: give it alone, or as =true or =false"
	case strings.HasPrefix(t, "int") || strings.HasPrefix(t, "uint") || t == "count":
		return "takes a whole number"
	case strings.HasPrefix(t, "float"):
		return "takes a number"
	case t == "duration":
		return "takes a time like 30s, 10m or 2h"
	}
	return "does not take that value"
}

// withoutValue is s with the value a flag was given taken out: a "(got "v")"
// goes, and the value as a word of its own becomes "the value". A value of
// digits only stays: it is a count or a number (cluster -n 50 reads as a
// --limit), and the hint that names it is the one to run.
func withoutValue(s, value string) string {
	if value == "" || strings.Trim(value, "0123456789") == "" {
		return s
	}
	s = strings.ReplaceAll(s, " (got "+strconv.Quote(value)+")", "")
	s = strings.ReplaceAll(s, strconv.Quote(value), "the value")
	re := regexp.MustCompile(`(^|[^\w])` + regexp.QuoteMeta(value) + `($|[^\w])`)
	return re.ReplaceAllString(s, "${1}the value${2}")
}

// noShorthand is e for a one-letter flag cmd does not have (pflag's text after
// "unknown shorthand flag: '": "p' in -pSECRET"). It names the letter only: the
// word may be a password glued to it (-pSECRET, the mysql habit).
func noShorthand(cmd *cobra.Command, e *out.Error, rest string) *out.Error {
	_, word, _ := strings.Cut(rest, " in ")
	e.Message = fmt.Sprintf("%s has no -%s flag", cmd.CommandPath(), rest[:1])
	if s := shorthandSuggest(cmd, rest[:1], strings.TrimSpace(word)); s != "" {
		e.Message += "; " + s
	}
	return e
}

// exampleWith is the first example of cmd that uses flag, or "".
func exampleWith(cmd *cobra.Command, flag string) string {
	for _, l := range strings.Split(cmd.Example, "\n") {
		l = strings.TrimSpace(l)
		if i := strings.Index(l, "  #"); i > 0 {
			l = strings.TrimSpace(l[:i])
		}
		if slices.Contains(strings.Fields(l), flag) && !approvalFlag.MatchString(l) {
			return l
		}
	}
	return ""
}

func firstExample(cmd *cobra.Command) string {
	for _, l := range strings.Split(cmd.Example, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			if i := strings.Index(l, "  #"); i > 0 {
				l = strings.TrimSpace(l[:i])
			}
			// a typo is no reason to hand an AI agent a flag that skips a
			// safety stop: the first example without one
			if approvalFlag.MatchString(l) {
				continue
			}
			return l
		}
	}
	return ""
}

// approvalFlag: --yes, -y, --allow-dangerous or --reveal on a command line.
var approvalFlag = regexp.MustCompile(`(^|\s)(--yes|-y|--allow-dangerous|--reveal)(\s|=|$)`)
