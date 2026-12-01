package cli

import (
	"regexp"
	"slices"
	"strings"
)

// assignExpansion is ${NAME:=VALUE}, ${NAME=VALUE} or zsh's ${NAME::=VALUE}:
// it sets NAME wherever it stands. zsh's flags, as in ${(A)NAME::=...}, and
// an element NAME[i] leave the value unknown.
var assignExpansion = regexp.MustCompile(`\$\{(\([^)]*\))?([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?:{0,2}=([^}]*)`)

// posixKeeps are the special builtins after which sh (POSIX mode) keeps the
// assignments in front of them; bash and zsh do not.
var posixKeeps = map[string]bool{":": true, ".": true, "eval": true, "exec": true, "export": true, "readonly": true, "set": true,
	"shift": true, "trap": true, "unset": true, "return": true, "exit": true, "break": true, "continue": true, "times": true}

// learn notes what the command seg of line sets for the commands after it,
// by the model in guard_child_vars.go. seg ends at line[end:]; words are
// its words. In NAME=$(mktemp) the shell line is cut where the command
// output starts: seg ends at NAME=.
func (v lineVars) learn(cl *call, line, seg string, end int, home, cwd string, words []string) {
	r := readWrappers(words, nil)
	prog, args := program(words)
	after := line[min(end, len(line)):]
	cut := strings.HasPrefix(after, "$(") || strings.HasPrefix(after, "`")
	sure := surelyRuns(line, end-len(seg), end)
	for _, m := range assignExpansion.FindAllStringSubmatch(seg, -1) {
		vals, known := v.expand(cl, m[4], home, cwd)
		v.set(cl, m[2], vals, known && m[1] == "" && m[3] == "", false, home, cwd)
	}
	assign := func(w string, last bool) {
		name, val, _ := strings.Cut(w, "=")
		if !varName.MatchString(name) {
			if i := strings.IndexAny(name, "+["); i > 0 {
				v.set(cl, name[:i], nil, false, false, home, cwd) // NAME+=value, NAME[i]=value
			}
			return
		}
		// NAME="$(...)" ends the segment at NAME=" as NAME=$(...) does at NAME=
		quoted := strings.HasSuffix(seg, `"`)
		if last && val == "" && strings.HasSuffix(strings.TrimSuffix(seg, `"`), "=") {
			switch {
			case strings.HasPrefix(after, "("): // NAME=(...): an array
				v.set(cl, name, nil, false, sure, home, cwd)
				return
			case cut:
				out, ok := "", false
				if o := commandOutputs(after); len(o) > 0 && o[0].start == 0 {
					out, ok = outputValue(cl, o[0].body, false, v)
					rest := after[o[0].end:]
					if quoted {
						ok = ok && strings.HasPrefix(rest, `"`)
						rest = strings.TrimPrefix(rest, `"`)
					}
					ok = ok && (rest == "" || strings.ContainsRune(" \t\n;&|)", rune(rest[0])))
				}
				v.set(cl, name, []string{out}, ok, sure, home, cwd)
				return
			}
		}
		vals, known := v.expand(cl, val, home, cwd)
		v.set(cl, name, vals, known && !(last && cut), sure, home, cwd)
	}
	// the shell's own assignments in front of no wrapper: alone they set
	// the variable (after the keyword time bash does, zsh does not); in
	// front of a special builtin or a function sh keeps them
	if r.wrapAt < 0 {
		keeps := prog != "" && (posixKeeps[prog] || hasNote(v, redefinedVar))
		for _, i := range r.assigns {
			switch {
			case prog == "" && (r.timeAt >= 0 || slices.Contains(r.unsure, i)):
				if n := setName(assignName(words[i])); n != "" {
					v.set(cl, n, nil, false, false, home, cwd)
				}
			case prog == "":
				assign(words[i], i == len(words)-1)
			case keeps:
				if n := setName(assignName(words[i])); n != "" {
					vals := prefixVars(cl, words, v, home, cwd)[n]
					v.set(cl, n, vals, vals != nil, false, home, cwd)
				}
			}
		}
	}
	switch {
	case prog == "":
	case prog == "export" || prog == "local" || prog == "declare" || prog == "readonly" || prog == "typeset" || prog == "nameref":
		if prog == "nameref" || (prog == "local" || prog == "declare" || prog == "typeset") && slices.ContainsFunc(args, nameRefFlag) {
			v.forget() // NAME is another variable's name: a value set through it is not followed
		}
		v.declare(cl, prog, args, sure, home, cwd, assign)
	case prog == "unset":
		v.unset(cl, args, sure, home, cwd)
	case (prog == "for" || prog == "select") && len(args) > 2 && args[1] == "in" && varName.MatchString(args[0]):
		var vals []string
		known, literal := !cut, true
		for _, a := range args[2:] {
			x, k := v.expand(cl, a, home, cwd)
			vals, known = append(vals, x...), known && k
			literal = literal && !strings.ContainsAny(a, "$`*?[")
		}
		// a list of plain words runs the loop: NAME holds one of them only
		v.set(cl, args[0], vals, known, sure && literal, home, cwd)
	case prog == "eval" || prog == "source" || prog == ".":
		v.forget()
		// an alias made in text the guard reads (eval 'alias c=cp') turns the
		// check of later commands on; code it does not read (a sourced file,
		// eval "$x") is outside the guard and can change files itself
		if prog == "eval" && slices.ContainsFunc(args, aliasInText.MatchString) {
			v.aliasAt(end)
		}
	case prog == "trap" && trapRunsAnyTime(args):
		v.forget()
	case prog == "alias" && slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, "=") }):
		v.aliasAt(end)
	case prog == "wait":
		for i, a := range args { // bash's wait -p NAME sets a process number or nothing
			if a == "-p" && i+1 < len(args) {
				v.set(cl, setName(args[i+1]), nil, false, false, home, cwd)
			}
		}
	default:
		for _, w := range setNames(prog, args) {
			if n := setName(w); n != "" {
				v.set(cl, n, nil, false, false, home, cwd)
			}
		}
	}
}

// hasNote says whether the line holds the guard's note key.
func hasNote(v lineVars, key string) bool {
	_, ok := v[key]
	return ok
}

// declare is learn for export, local, declare, readonly, typeset and
// nameref ARGS: each NAME=value is assigned; a NAME without a value is
// empty in a function after local, declare or typeset, and kept outside
// one (both); export and -x prove a name exported when the command surely
// runs, export -n and +x take that back.
func (v lineVars) declare(cl *call, prog string, args []string, sure bool, home, cwd string, assign func(string, bool)) {
	exports, unexports, prints := prog == "export", false, false
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "-") && a != "--":
			exports = exports && !strings.ContainsRune(a, 'n') || strings.ContainsRune(a, 'x')
			unexports = unexports || prog == "export" && strings.ContainsRune(a, 'n')
			prints = prints || strings.ContainsAny(a, "pfF")
		case strings.HasPrefix(a, "+"):
			unexports = unexports || strings.ContainsRune(a, 'x')
		}
	}
	for i, a := range args {
		if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+") {
			continue
		}
		if envAssign.MatchString(a) {
			assign(a, i == len(args)-1)
		} else if n := setName(a); n != "" && !prints && prog != "export" && prog != "readonly" {
			v.set(cl, n, []string{""}, true, false, home, cwd)
		}
		n := setName(assignName(a))
		switch {
		case n == "" || prints:
		case unexports:
			v[exportedVar] = slices.DeleteFunc(slices.Clone(v[exportedVar]), func(e string) bool { return e == n })
		case exports && sure && !slices.Contains(v[exportedVar], n):
			v[exportedVar] = append(slices.Clone(v[exportedVar]), n)
		}
	}
}

// unset is learn for unset ARGS: -v (the default) empties each NAME, -f
// names functions, and -n or any other flag (zsh's -m PATTERN) makes the
// names unknown. A word that is no name ("$N") may unset any variable.
func (v lineVars) unset(cl *call, args []string, sure bool, home, cwd string) {
	funcs, other := false, false
	for _, a := range args {
		switch {
		case a == "--":
		case strings.HasPrefix(a, "-"):
			for _, c := range a[1:] {
				switch c {
				case 'v':
				case 'f':
					funcs = true
				default:
					other = true
				}
			}
		case funcs:
		case setName(a) == "":
			v.forget()
			return
		case other:
			v.set(cl, setName(a), nil, false, false, home, cwd)
		default:
			v.set(cl, setName(a), []string{""}, true, sure, home, cwd)
		}
	}
}

// setName is the variable w sets where for, select, read and the like
// take a name: NAME, also of NAME[i] (element 0 of a plain variable is the
// variable itself), or "" for a word that is no name, which the shell
// refuses. The guard's own notes (redefinedVar and the like) are no name.
func setName(w string) string {
	name, _, _ := strings.Cut(w, "[")
	if !varName.MatchString(name) {
		return ""
	}
	return name
}

// aliasInText finds the word alias in code an eval runs.
var aliasInText = regexp.MustCompile(`(^|[^A-Za-z0-9_])alias(\s|$)`)

// nameRefFlag is declare's, typeset's or local's -n: NAME=OTHER makes NAME
// another name of OTHER.
func nameRefFlag(a string) bool {
	return len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a, 'n')
}
