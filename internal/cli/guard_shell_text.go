package cli

import (
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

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
// hands the text on, nor which quotes it had, so each variable holds every
// value it has anywhere on the line: the one before the line (start),
// each one the line sets (end; lineVars.set adds a value to those a
// variable had), the ones in front of a shell on the line (inFront), and
// empty for a name the line did not prove exported, which a shell started
// on the line does not get. The folder is lostDir when the line's
// commands change it (moved), where a relative name is read as after a cd
// the guard cannot follow.
func handedContext(cl *call, start, end, inFront lineVars, home, cwd string, moved bool) (string, lineVars) {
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
	for k, vals := range inFront {
		vars.set(cl, k, vals, vals != nil, false, home, cwd)
	}
	for k, vals := range vars {
		if varName.MatchString(k) && vals != nil && !slices.Contains(vals, "") && !vars.exported(cl, k) {
			vars[k] = append(slices.Clone(vals), "")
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

// ranBodies are the bodies of the quoted here-documents of the shell line
// raw that a command writes to a file which the line then runs: as a
// shell's script file, with source or ., as the program itself, or as a
// shell's input. The guard reads a quoted body as data
// (stripQuotedHeredocs), which it is until the line runs it; then it is a
// shell line one level deeper (checkHandedText). A file written by an
// earlier tool call is outside the guard, as its limits say.
func ranBodies(raw string) []string {
	var out []string
	for _, h := range heredocs(raw) {
		if !h.quoted || h.script || h.body < 1 {
			continue
		}
		// the command with the <<: from the start of its line to the body
		start := strings.LastIndexByte(raw[:h.body-1], '\n') + 1
		rest := dropHeredocs(raw[h.end:], false)
		for _, f := range bodyTargets(raw[start : h.body-1]) {
			if runsFile(rest, f) {
				out = append(out, raw[h.body:h.end])
				break
			}
		}
	}
	return out
}

// bodyTargets are the files the command cmd writes its here-document to:
// its redirects, and tee's files.
func bodyTargets(cmd string) []string {
	files, _ := redirectWrites(cmd)
	for _, seg := range splitShell(cmd) {
		prog, args := program(shellWords(dropRedirects(seg)))
		if filepath.Base(prog) != "tee" {
			continue
		}
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				files = append(files, a)
			}
		}
	}
	return files
}

// inputFile is the file of a < redirect (not << or <<<).
var inputFile = regexp.MustCompile(`(?:^|[^<])<\s*([^\s;&|<>()]+)`)

// runsFile says whether the shell line rest runs the file f: names it as
// the program, as a shell's, source's, .'s or eval's word, in a command
// output of the line with such a program (sh -c "$(cat f)"), or gives it
// to a shell that reads its input (sh < f, cat f | sh).
func runsFile(rest, f string) bool {
	same := func(w string) bool {
		w = strings.Trim(w, `"'`)
		return w != "" && filepath.Clean(w) == filepath.Clean(f)
	}
	inWord := func(w string) bool {
		return same(w) || slices.ContainsFunc(strings.FieldsFunc(w, func(r rune) bool { return strings.ContainsRune(" \t$()`\"'", r) }), same)
	}
	// a command output that names f, handed to a shell, eval, source or .
	// (sh -c "$(cat f)", eval `cat f`): splitShell cuts the output away
	// from the program, so the line is read whole for it
	inOutput := slices.ContainsFunc(bodyOutputs(rest), func(o string) bool {
		return slices.ContainsFunc(strings.FieldsFunc(o, func(r rune) bool { return strings.ContainsRune(" \t$()`\"'<", r) }), same)
	})
	named := false // an earlier command of rest names f (cat f | sh)
	for _, seg := range splitShell(rest) {
		words := shellWords(dropRedirects(seg))
		prog, args := program(words)
		base := filepath.Base(prog)
		switch {
		case prog == "":
		case same(prog):
			return true
		case isShell(base) || base == "source" || base == "." || base == "eval":
			if inOutput || slices.ContainsFunc(args, inWord) {
				return true
			}
			if isShell(base) && shellScript(args) == "" && !slices.ContainsFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") }) {
				for _, m := range inputFile.FindAllStringSubmatch(seg, -1) {
					if same(m[1]) {
						return true
					}
				}
				if named {
					return true
				}
			}
		}
		named = named || slices.ContainsFunc(words, inWord)
	}
	return false
}

// The guard follows one model of a line's variables (checked in bash,
// bash as sh and zsh):
//
//   - A word NAME=value is an assignment only in front of a simple
//     command's program (after the reserved words that open a command and
//     after the keyword time), and among env's and sudo's own words; never
//     as an option's value or the word a wrapper runs (readWrappers).
//     After zsh's nocorrect, noglob or coproc shells differ: unknown.
//   - Assignments with no program set the shell's variables for the rest
//     of the line; after the keyword time bash sets them and zsh does not.
//     In front of a program they set its environment only; sh keeps them
//     after a special builtin or a function (learn).
//   - The shell expands every word of a command with the values from
//     before it, the assignments in front from left to right. $NAME
//     outside quotes or in double quotes is this shell's; in single quotes
//     or as \$ it reaches the program as text, and a shell the program runs
//     with it expands it with its own values (commandView).
//   - A child process has the assignments in front of it, the line's
//     exported variables and the environment; a variable the line set
//     without export is empty in it. sudo, doas, su, runuser, env -i, env
//     -u and exec -c leave the values in front of them unknown.
//   - unset empties a variable; local, declare and typeset without a value
//     may (learn). Text a shell reads on its input is read with every value
//     a variable has anywhere on the line (handedContext).
//   - What the model does not cover is unknown.

// outerName starts the name the guard gives a $NAME that this shell
// expands where a script the command runs has another NAME: both views
// hold this shell's values under it. No line may use the name itself
// (checkShell).
const outerName = "__komando_guard_outer_"

// exportedVar holds the names the line surely exported (export NAME,
// declare -x NAME and the like).
const exportedVar = "\x00exported"

// prefixVars are the variables the NAME=value words of words give the
// program (wrapperRead.assigns), by name, as lineVars holds them: nil when
// the guard cannot know the value the program gets: a wrapper after the
// word starts it with the variables reset, shells differ on the word's
// place, the word adds to the value or sets an element (NAME+=value,
// NAME[i]=value), or its value is unknown. The shell's own assignments are
// expanded from left to right in bash and zsh (X=1 Y=$X prog gives Y=1)
// and may not be in sh: both; env's and sudo's words are expanded with the
// values before the command.
func prefixVars(cl *call, words []string, vars lineVars, home, cwd string) map[string][]string {
	r := readWrappers(words, nil)
	out := map[string][]string{}
	work, cloned := vars, false
	for _, i := range r.assigns {
		name, val, _ := strings.Cut(words[i], "=")
		if !varName.MatchString(name) {
			if n := setName(assignName(words[i])); n != "" {
				out[n] = nil
			}
			continue
		}
		shell := r.wrapAt < 0 || i < r.wrapAt
		vals, known := vars.expand(cl, val, home, cwd)
		if shell && cloned { // bash and zsh read an earlier one in front, sh may not: both
			more, k := work.expand(cl, val, home, cwd)
			for _, m := range more {
				if !slices.Contains(vals, m) {
					vals = append(vals, m)
				}
			}
			known = known && k
		}
		switch {
		case !known || slices.Contains(r.unsure, i) || slices.ContainsFunc(r.resets, func(k int) bool { return k > i }):
			vals = nil
		case vals == nil:
			vals = []string{""}
		}
		out[name] = vals
		if shell {
			if !cloned {
				work, cloned = maps.Clone(vars), true
				if work == nil {
					work = lineVars{}
				}
			}
			work[name] = vals
		}
	}
	return out
}

// addShellPrefix adds to v (handedContext's inFront) the values the
// NAME=value words of words give a shell they stand in front of.
func (v lineVars) addShellPrefix(cl *call, words []string, vars lineVars, home, cwd string) {
	if prog, _ := program(words); !isShell(filepath.Base(prog)) {
		return
	}
	for name, vals := range prefixVars(cl, words, vars, home, cwd) {
		if old, ok := v[name]; ok && (old == nil || vals == nil) {
			v[name] = nil
		} else {
			v[name] = append(old, vals...)
		}
	}
}

// programVars are the variables checkProgram reads base's own words with:
// vars, with CDPATH unknown when a NAME=value word in front sets it
// (CDPATH=DIR cd NAME looks for NAME in DIR), and the HOME in front as
// cdHomeVar: HOME=DIR cd goes to DIR. A ~ in the command's own words was
// read with the HOME before.
func programVars(pre map[string][]string, vars lineVars) lineVars {
	_, cdpath := pre["CDPATH"]
	h, home := pre["HOME"]
	if !cdpath && !home {
		return vars
	}
	pvars := maps.Clone(vars)
	if cdpath {
		pvars["CDPATH"] = nil
	}
	if home {
		pvars[cdHomeVar] = h
	}
	return pvars
}

// withoutCdHome is vars for code that runs later in this shell (trap,
// alias), without the HOME in front of the command that sets it.
func withoutCdHome(vars lineVars) lineVars {
	if _, ok := vars[cdHomeVar]; !ok {
		return vars
	}
	v := maps.Clone(vars)
	delete(v, cdHomeVar)
	return v
}

// runsScript says whether base runs a script now with the variables in
// front of it: a shell, eval, find (-exec), watch, and the programs with a
// -c text (scriptOption); child says it runs it in another process.
func runsScript(base string) (runs, child bool) {
	switch {
	case base == "eval":
		return true, false
	case isShell(base) || base == "find" || base == "watch" || scriptOption[base]:
		return true, true
	}
	return false, false
}

// exported says whether the child of a command gets name's line value as
// it is: the line surely exported it, or it was in the environment before
// (the shell exports such a name itself).
func (v lineVars) exported(cl *call, name string) bool {
	return slices.Contains(v[exportedVar], name) || cl.getenv(name) != ""
}

// commandView is the view of the simple command seg whose program runs a
// script now (runsScript): seg with each $NAME this shell expands renamed
// to outerName+NAME where the script's NAME may differ (the assignments in
// front of the program; in a child process also a line variable not
// proven exported), the line's variables with those outer names (outer),
// and the script's variables (child): a child's are the exported ones and
// the ones in front, the others both their value and empty; eval's are the
// line's and the ones in front. For any other command child is nil and seg
// and vars stay.
func commandView(cl *call, seg string, vars lineVars, home, cwd string) (string, lineVars, lineVars) {
	words := shellWords(dropRedirects(seg))
	prog, _ := program(words)
	base := filepath.Base(prog)
	runs, isChild := runsScript(base)
	if !runs {
		return seg, vars, nil
	}
	pre := prefixVars(cl, words, vars, home, cwd)
	child := maps.Clone(vars)
	if child == nil {
		child = lineVars{}
	}
	delete(child, cdHomeVar)
	differ := map[string]bool{}
	if isChild {
		for k, vals := range vars {
			if varName.MatchString(k) && vals != nil && !vars.exported(cl, k) && !slices.Contains(vals, "") {
				child[k] = append(slices.Clone(vals), "")
				differ[k] = true
			}
		}
	}
	for name, vals := range pre {
		if base == "su" || base == "runuser" { // they set the account's own HOME and more
			vals = nil
		}
		child[name] = vals
		differ[name] = true
		if !slices.Contains(child[exportedVar], name) { // in the child's environment: its children get it
			child[exportedVar] = append(slices.Clone(child[exportedVar]), name)
		}
	}
	if base == "su" || base == "runuser" {
		child["HOME"] = nil
	}
	if len(differ) == 0 {
		return seg, vars, child
	}
	renamed := renameOuterRefs(seg, differ)
	if renamed == seg {
		return seg, vars, child
	}
	outer := maps.Clone(vars)
	if outer == nil {
		outer = lineVars{}
	}
	for name := range differ {
		vals, known := vars.values(cl, name, home, cwd)
		if !known {
			vals = nil
		}
		outer[outerName+name], child[outerName+name] = vals, vals
	}
	return renamed, outer, child
}

// renameOuterRefs is seg with each $NAME and ${NAME} of a name in names
// that this shell expands (outside single quotes, not written \$) renamed
// to ${outerName+NAME}, except in the assignments in front of the program,
// which the shell expands from left to right itself (prefixVars).
func renameOuterRefs(seg string, names map[string]bool) string {
	var b strings.Builder
	var q byte
	front, start, assign := true, true, false
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if q == 0 && (c == ' ' || c == '\t' || c == '\n') {
			start = true
			b.WriteByte(c)
			continue
		}
		if start {
			start = false
			assign = front && envAssign.MatchString(seg[i:])
			if !assign && front && !opensCommand(seg[i:]) && c != '<' && c != '>' && (c < '0' || c > '9') {
				front = false
			}
		}
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
			}
		case c == '\\' && i+1 < len(seg):
			b.WriteByte(c)
			i++
			c = seg[i]
		case q == '"' && c == '"':
			q = 0
		case q == 0 && c == '$' && i+1 < len(seg) && seg[i+1] == '\'':
			b.WriteString("$'")
			i++
			q = '\''
			continue
		case q == 0 && (c == '\'' || c == '"'):
			q = c
		case c == '$' && !assign:
			if name, end := refAt(seg, i); names[name] {
				b.WriteString("${" + outerName + name + "}")
				i = end - 1
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// opensCommand says whether s starts with a word after which a command's
// assignments may still stand: a reserved word that opens a command, or
// the keyword time and its -p.
func opensCommand(s string) bool {
	w, _, _ := strings.Cut(s, " ")
	w, _, _ = strings.Cut(w, "\t")
	return w == "time" || w == "-p" || shellKeyword[w] && w != "builtin" && w != "noglob" && w != "nocorrect" && w != "coproc"
}

// refAt is the name of the $NAME or ${NAME} at s[i] and where it ends; ""
// for any other form ($1, ${NAME:-x}).
func refAt(s string, i int) (string, int) {
	j := i + 1
	brace := j < len(s) && s[j] == '{'
	if brace {
		j++
	}
	k := j
	for k < len(s) && (s[k] == '_' || s[k] >= 'a' && s[k] <= 'z' || s[k] >= 'A' && s[k] <= 'Z' || k > j && s[k] >= '0' && s[k] <= '9') {
		k++
	}
	if k == j {
		return "", i + 1
	}
	if brace {
		if k >= len(s) || s[k] != '}' {
			return "", i + 1
		}
		k++
		return s[j : k-1], k
	}
	return s[j:k], k
}

// assignExpansion is ${NAME:=VALUE}, ${NAME=VALUE} or zsh's ${NAME::=VALUE}:
// it sets NAME wherever it stands. zsh's flags, as in ${(A)NAME::=...}, and
// an element NAME[i] leave the value unknown.
var assignExpansion = regexp.MustCompile(`\$\{(\([^)]*\))?([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?:{0,2}=([^}]*)`)

// posixKeeps are the special builtins after which sh (POSIX mode) keeps the
// assignments in front of them; bash and zsh do not.
var posixKeeps = map[string]bool{":": true, ".": true, "eval": true, "exec": true, "export": true, "readonly": true, "set": true,
	"shift": true, "trap": true, "unset": true, "return": true, "exit": true, "break": true, "continue": true, "times": true}

// learn notes what the command seg of line sets for the commands after it,
// by the model written above outerName. seg ends at line[end:]; words are
// its words. In NAME=$(mktemp) the shell line is cut where the command
// output starts: seg ends at NAME=.
func (v lineVars) learn(cl *call, line, seg string, end int, home, cwd string, words []string) {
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
	v.learnOwn(cl, words, prog, home, cwd, assign)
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

// learnOwn is learn for the shell's own assignments in words, in front of
// no wrapper: alone they set the variable (after the keyword time bash
// does, zsh does not); in front of a special builtin or a function sh
// keeps them. assign sets one.
func (v lineVars) learnOwn(cl *call, words []string, prog, home, cwd string, assign func(string, bool)) {
	r := readWrappers(words, nil)
	if r.wrapAt >= 0 {
		return
	}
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
