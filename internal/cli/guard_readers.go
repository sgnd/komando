package cli

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// readsOnly says whether the program base, run with args, only reads the
// files it names: a reader (readOnlyPrograms), or a program that writes
// only in a form args do not use (readerArgs).
func readsOnly(base string, args []string) bool {
	if readOnlyPrograms[base] {
		return true
	}
	_, ok := readerArgs(base, args)
	return ok
}

// readerArgs says whether a program that reads in one form and writes in
// another (sort -o, uniq's output file, sed -i, awk -i inplace, a write or
// a command in a sed or awk program) is run in its read form, and which
// args are the files it reads. Its options are read as getopt reads them
// (optSpec); an option it does not know is taken as a write.
func readerArgs(base string, args []string) (files []int, ok bool) {
	spec, known := readerSpecs[base]
	if !known {
		return nil, false
	}
	scripts, operands, ok := spec.parse(args)
	if !ok {
		return nil, false
	}
	switch base {
	case "sort":
		return operands, true
	case "uniq": // uniq [IN [OUT]]: a second file is written
		return operands, len(operands) <= 1
	case "go":
		if len(operands) == 0 || args[operands[0]] != "version" {
			return nil, false
		}
		return operands[1:], true
	case "sed", "gsed":
		if len(scripts) == 0 { // no -e: the first operand is the script
			if len(operands) == 0 {
				return nil, false
			}
			scripts, operands = []string{args[operands[0]]}, operands[1:]
		}
		for _, sc := range scripts {
			if !sedScriptReadsOnly(sc) {
				return nil, false
			}
		}
		return operands, true
	default: // awk: the first operand is the program
		if len(operands) == 0 || awkWrites.MatchString(args[operands[0]]) {
			return nil, false
		}
		var l []int
		for _, i := range operands[1:] {
			if !envAssign.MatchString(args[i]) { // var=value is no file
				l = append(l, i)
			}
		}
		return l, true
	}
}

// optSpec says how a program reads its options, as getopt does: short
// letters that stand alone (flags), that take a value (the rest of the
// word, or else the next word), that take a script (a value that is
// checked), and long names with their kind. A letter or name not listed
// is refused, and so is a long name shortened so that it could be two.
type optSpec struct {
	flags, values, scripts string
	long                   map[string]optKind
}

type optKind int

const (
	optRefuse optKind = iota
	optFlag
	optValue
	optScript
)

// parse gives the scripts the options carry and the indexes of the
// operands, or false when an option is refused or unknown.
func (o optSpec) parse(args []string) (scripts []string, operands []int, ok bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			for j := i + 1; j < len(args); j++ {
				operands = append(operands, j)
			}
			return scripts, operands, true
		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a[2:], "=")
			k := o.longKind(name)
			switch {
			case k == optRefuse:
				return nil, nil, false
			case k == optFlag:
			case hasVal:
				if k == optScript {
					scripts = append(scripts, val)
				}
			case i+1 < len(args):
				i++
				if k == optScript {
					scripts = append(scripts, args[i])
				}
			default:
				return nil, nil, false
			}
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				c := a[j]
				switch {
				case strings.IndexByte(o.flags, c) >= 0:
					continue
				case strings.IndexByte(o.values, c) >= 0 || strings.IndexByte(o.scripts, c) >= 0:
					v := a[j+1:]
					if v == "" {
						if i+1 == len(args) {
							return nil, nil, false
						}
						i++
						v = args[i]
					}
					if strings.IndexByte(o.scripts, c) >= 0 {
						scripts = append(scripts, v)
					}
				default:
					return nil, nil, false
				}
				break
			}
		default:
			operands = append(operands, i)
		}
	}
	return scripts, operands, true
}

// longKind is the kind of a long option name, which may be shortened to
// any prefix that fits one name only.
func (o optSpec) longKind(name string) optKind {
	if k, ok := o.long[name]; ok {
		return k
	}
	found, kind := 0, optRefuse
	for n, k := range o.long {
		if strings.HasPrefix(n, name) {
			found, kind = found+1, k
		}
	}
	if found != 1 {
		return optRefuse
	}
	return kind
}

// readerSpecs are the options of the programs readerArgs knows. A form
// that writes is left out, so it is refused: sort -o, -T and
// --compress-program, sed -i, -I and -f, awk's every option but -F and -v.
var readerSpecs = map[string]optSpec{
	"sort": {flags: "bdfgiMhnRrVcCmsuz", values: "ktS", long: map[string]optKind{
		"ignore-leading-blanks": optFlag, "dictionary-order": optFlag, "ignore-case": optFlag, "general-numeric-sort": optFlag,
		"ignore-nonprinting": optFlag, "month-sort": optFlag, "human-numeric-sort": optFlag, "numeric-sort": optFlag,
		"random-sort": optFlag, "reverse": optFlag, "version-sort": optFlag, "check": optFlag, "merge": optFlag,
		"stable": optFlag, "unique": optFlag, "zero-terminated": optFlag, "debug": optFlag,
		"key": optValue, "field-separator": optValue, "buffer-size": optValue, "parallel": optValue, "sort": optValue,
		"output": optRefuse, "compress-program": optRefuse, "temporary-directory": optRefuse}},
	"uniq": {flags: "cdDiuz", values: "fsw", long: map[string]optKind{
		"count": optFlag, "repeated": optFlag, "all-repeated": optFlag, "group": optFlag, "ignore-case": optFlag,
		"unique": optFlag, "zero-terminated": optFlag, "skip-fields": optValue, "skip-chars": optValue, "check-chars": optValue}},
	"go":  {flags: "mv"},
	"sed": sedSpec, "gsed": sedSpec,
	"awk": awkSpec, "gawk": awkSpec, "mawk": awkSpec, "nawk": awkSpec,
}

var sedSpec = optSpec{flags: "nErsuzba", values: "l", scripts: "e", long: map[string]optKind{
	"quiet": optFlag, "silent": optFlag, "regexp-extended": optFlag, "separate": optFlag, "unbuffered": optFlag,
	"null-data": optFlag, "zero-terminated": optFlag, "posix": optFlag, "debug": optFlag, "sandbox": optFlag,
	"follow-symlinks": optFlag, "binary": optFlag, "line-length": optValue, "expression": optScript,
	"file": optRefuse, "in-place": optRefuse}}

var awkSpec = optSpec{values: "Fv"}

// sedScriptReadsOnly says whether a sed script writes no file and runs no
// command: every command is p, d, q, =, a line move or a hold-space step,
// a substitution without the w or e flag, or y. Anything else (w, W, e, r,
// R, a, i, c, labels) does not pass.
func sedScriptReadsOnly(sc string) bool {
	i := 0
	skipDelimited := func(delim byte) bool { // past the next unescaped delim
		for i < len(sc) {
			switch c := sc[i]; {
			case c == '\\':
				i += 2
			case c == delim:
				i++
				return true
			default:
				i++
			}
		}
		return false
	}
	address := func() bool {
		switch {
		case i < len(sc) && sc[i] == '$':
			i++
		case i < len(sc) && sc[i] >= '0' && sc[i] <= '9':
			for i < len(sc) && (sc[i] >= '0' && sc[i] <= '9' || sc[i] == '~') {
				i++
			}
		case i < len(sc) && sc[i] == '/':
			i++
			if !skipDelimited('/') {
				return false
			}
			for i < len(sc) && (sc[i] == 'I' || sc[i] == 'M') {
				i++
			}
		}
		return true
	}
	for i < len(sc) {
		switch sc[i] {
		case ' ', '\t', '\n', ';', '{', '}':
			i++
			continue
		}
		if !address() {
			return false
		}
		if i < len(sc) && sc[i] == ',' {
			i++
			if !address() {
				return false
			}
		}
		for i < len(sc) && (sc[i] == ' ' || sc[i] == '!') {
			i++
		}
		if i == len(sc) {
			return false
		}
		c := sc[i]
		i++
		switch {
		case strings.IndexByte("pdDqQ=nNPgGhHxlz", c) >= 0:
			for i < len(sc) && sc[i] >= '0' && sc[i] <= '9' { // q EXIT
				i++
			}
		case c == '{' || c == '}':
		case c == 's' || c == 'y':
			if i == len(sc) {
				return false
			}
			d := sc[i]
			i++
			if d == '\\' || d == '\n' || !skipDelimited(d) || !skipDelimited(d) {
				return false
			}
			for i < len(sc) && strings.IndexByte("gpiImM0123456789", sc[i]) >= 0 {
				i++
			}
		default:
			return false
		}
	}
	return true
}

// scriptWords are the arguments of sed or awk, by index, that name no file
// the program writes: sed's script and, without -i, the files it reads;
// awk's options and program. Code in them is an interpreter's (row C534).
// It is nil for an option the guard does not read.
func scriptWords(base string, args []string) map[int]bool {
	text := map[int]bool{}
	switch base {
	case "sed", "gsed":
		scripts, inPlace, ok := sedScripts(args)
		if !ok {
			return nil
		}
		for i, a := range args {
			text[i] = !inPlace && !strings.HasPrefix(a, "-")
		}
		for _, i := range scripts {
			text[i] = true
		}
	case "awk", "gawk", "mawk", "nawk":
		_, operands, ok := awkSpec.parse(args)
		if !ok || len(operands) == 0 {
			return nil
		}
		for i := 0; i <= operands[0]; i++ {
			text[i] = true
		}
	}
	return text
}

// sedScripts gives, for sed ARGS, the indexes of the words that hold its
// script (-e SCRIPT, -eSCRIPT, --expression=SCRIPT, or else the first
// operand) and whether it edits its files in place (-i, -iSUFFIX, BSD's
// -i with an empty suffix, --in-place); ok is false for an option it does
// not know.
func sedScripts(args []string) (scripts []int, inPlace, ok bool) {
	given := false // a script came with -e or -f
	first := -1
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if !given && first < 0 && i+1 < len(args) {
				scripts = append(scripts, i+1)
			}
			return scripts, inPlace, true
		case a == "--expression" || a == "--file" || a == "--line-length":
			given = given || a != "--line-length"
			if a == "--expression" && i+1 < len(args) {
				scripts = append(scripts, i+1)
			}
			i++
		case strings.HasPrefix(a, "--expression="):
			scripts, given = append(scripts, i), true
		case strings.HasPrefix(a, "--file="):
			given = true
		case a == "--in-place" || strings.HasPrefix(a, "--in-place="):
			inPlace = true
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && a[0] == '-':
			for k := 1; k < len(a); k++ {
				c := a[k]
				if strings.IndexByte("nErsuzba", c) >= 0 {
					continue
				}
				switch c {
				case 'i':
					inPlace = true
					if k == len(a)-1 && i+1 < len(args) && args[i+1] == "" {
						i++ // BSD's -i '': no backup
					}
				case 'e', 'f', 'l':
					given = given || c != 'l'
					if k < len(a)-1 {
						if c == 'e' {
							scripts = append(scripts, i)
						}
					} else if i+1 < len(args) {
						if c == 'e' {
							scripts = append(scripts, i+1)
						}
						i++
					}
				default:
					return nil, false, false
				}
				break // the rest of the cluster is the letter's value
			}
		case !given && first < 0:
			first = i
			scripts = append(scripts, i)
		}
	}
	return scripts, inPlace, true
}

// awkWrites is awk code that writes a file or runs a command: print or
// printf into a file (> or >>), a pipe (| but not ||), system(), and
// gawk's @load and @include (an extension such as inplace or rwarray).
var awkWrites = regexp.MustCompile(`\bprintf?\b[^;{}]*>|(^|[^|])\|($|[^|])|\bsystem\s*\(|@(load|include)`)

// lineForOthers is line as its command seg sees it: without the commands
// that only print (printsOnly) and hand no word on through a pipe. Only a
// plain line (plainShellLine) is narrowed; any other is returned whole.
func lineForOthers(line, seg string) string {
	segs, ends, _ := shellCuts(line)
	if !plainShellLine(line, segs, ends) {
		return line
	}
	var kept []string
	for i, s := range segs {
		piped := ends[i] == '|' && !(i+1 < len(segs) && segs[i+1] == "" && ends[i+1] == '|')
		if s == seg || piped || !printsOnly(shellWords(s)) {
			kept = append(kept, s)
		}
	}
	return strings.Join(kept, " ; ")
}

// plainShellLine says whether every command of line is plain literal text, so
// that none hands another a word except through a pipe. A line is not
// plain with a $, a backtick or a ! anywhere, a parenthesis outside quotes
// (a subshell, <( and >(), a heredoc, a redirect to a file, a group, a
// compound command, a background job, BASH_COMMAND, a source (.) or a word
// of lineCarrier or a shell anywhere. A line that is not plain is checked
// whole: a false refusal is the safe side.
func plainShellLine(line string, segs []string, ends []byte) bool {
	if ends == nil || strings.ContainsAny(line, "$`!") || strings.Contains(line, "<<") ||
		strings.Contains(line, "BASH_COMMAND") || len(redirectFiles(line)) > 0 {
		return false
	}
	for i, e := range ends {
		if e == '(' || e == ')' || e == '&' && backgroundJob(segs, ends, i) {
			return false
		}
	}
	for _, s := range segs {
		words := shellWords(s)
		if prog, _ := program(words); prog == "." {
			return false
		}
		for _, w := range words {
			if b := filepath.Base(w); compoundWord[w] || lineCarrier[b] || isShell(b) {
				return false
			}
		}
	}
	return true
}

// backgroundJob says whether the & that ends segs[i] runs it in the
// background: it is not half of && and not the & of |&.
func backgroundJob(segs []string, ends []byte, i int) bool {
	first := i+1 < len(segs) && segs[i+1] == "" && ends[i+1] == '&'
	second := i > 0 && segs[i] == "" && (ends[i-1] == '&' || ends[i-1] == '|')
	return !first && !second
}

// compoundWord are the words of the shell's groups and compound commands,
// whose output goes on as a whole (`for ...; do ls X; done | xargs rm`).
var compoundWord = map[string]bool{"{": true, "}": true, "!": true, "if": true, "then": true, "else": true, "elif": true, "fi": true,
	"for": true, "select": true, "while": true, "until": true, "do": true, "done": true, "case": true, "esac": true,
	"function": true, "coproc": true}

// lineCarrier are the words of the shell's commands that run code in the
// shell, read the line back (history, a DEBUG trap), change the folder, or
// change what a program's name runs (hash -p, alias, enable).
var lineCarrier = map[string]bool{"eval": true, "trap": true, "source": true, "exec": true, "command": true, "builtin": true,
	"declare": true, "local": true, "typeset": true, "export": true, "readonly": true, "alias": true, "unalias": true,
	"hash": true, "enable": true, "disable": true, "autoload": true, "functions": true, "zmodload": true,
	"set": true, "setopt": true, "shopt": true, "emulate": true, "history": true, "fc": true, "r": true,
	"cd": true, "pushd": true, "popd": true, "chdir": true}

// printsOnly says whether the command words runs komando or a reader and
// sets no variable: what it does with the words it names stays its own.
func printsOnly(words []string) bool {
	for _, w := range words {
		if envAssign.MatchString(w) {
			return false
		}
	}
	prog, args := program(words)
	base := filepath.Base(prog)
	if len(setNames(base, args)) > 0 {
		return false // printf -v NAME: a later command reads the variable
	}
	return base == "komando" || prog != "" && readsOnly(base, args)
}

// lineWithoutReadFiles is line, its commands' words joined, without the
// files its readers read: every argument of a program in
// readOnlyPrograms, and the operands readerArgs gives for a program in its
// read form. Scripts, flag values, variables and every other command stay.
func lineWithoutReadFiles(line string) string {
	var out []string
	for _, seg := range splitShell(line) {
		words := shellWords(seg)
		prog, args := program(words)
		first := len(words) - len(args) // where the arguments start
		base := filepath.Base(prog)
		drop := map[int]bool{}
		if prog != "" && readOnlyPrograms[base] {
			for i := range args {
				drop[i] = true
			}
		} else if files, ok := readerArgs(base, args); prog != "" && ok {
			for _, i := range files {
				drop[i] = true
			}
		}
		var kept []string
		for j, w := range words {
			if j < first || !drop[j-first] {
				kept = append(kept, w)
			}
		}
		out = append(out, strings.Join(kept, " "))
	}
	return strings.Join(out, " ; ")
}

// find changes files three ways: -delete removes what it finds; -exec,
// -execdir, -ok and -okdir run a command with {} for each file it finds;
// and -fprint, -fprint0, -fprintf and -fls write the file they name.

// checkFind checks what find ARGS (globs are theirs) changes. The command
// of -exec and the others is checked as a shell line one level deeper. Its
// {} is a file under the start folders: known when every start folder is
// known and holds nothing an agent may not change (findStarts), unknown
// otherwise, and -delete is refused where it is unknown. -execdir and
// -okdir run in the found file's folder, so a relative name in their
// command is unknown too.
func checkFind(cl *call, args []string, globs []bool, vars lineVars, home, cwd string, depth int) guardDecision {
	i, follows := 0, false
	var starts []string
	var sglobs []bool
opts:
	for ; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-H" || a == "-L":
			follows = true // links lead out of the start folders
		case a == "-P" || a == "-E" || a == "-X" || a == "-d" || a == "-s" || a == "-x" || strings.HasPrefix(a, "-O"):
		case a == "-D" && i+1 < len(args):
			i++
		case a == "-f" && i+1 < len(args): // BSD: a start folder
			i++
			starts, sglobs = append(starts, args[i]), append(sglobs, globs[i])
		default:
			break opts
		}
	}
	for ; i < len(args) && !strings.HasPrefix(args[i], "-") && !strings.ContainsAny(args[i][:min(1, len(args[i]))], "()!,"); i++ {
		starts, sglobs = append(starts, args[i]), append(sglobs, globs[i])
	}
	if len(starts) == 0 {
		starts, sglobs = []string{"."}, []bool{false}
	}
	expr, eglobs := args[i:], globs[i:]
	first, safe := findStarts(cl, starts, sglobs, vars, home, cwd)
	safe = safe && !follows && !slices.ContainsFunc(expr, func(w string) bool { return w == "-follow" || w == "-files0-from" })
	name := unknownOutput
	if safe {
		name = filepath.Join(first, "{}")
	}
	for j := 0; j < len(expr); j++ {
		switch e := expr[j]; e {
		case "-delete":
			if !safe {
				return deny("find -delete removes files under %s, which komando's guard cannot tell apart from komando's data, keys or guard files; delete the files by name", strings.Join(starts, " "))
			}
		case "-fprint", "-fprint0", "-fprintf", "-fls":
			if j+1 < len(expr) {
				if d := checkWritten(cl, expr[j+1], eglobs[j+1], true, vars, home, cwd); d.Deny {
					return d
				}
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			k := j + 1
			for k < len(expr) && expr[k] != ";" && !(expr[k] == "+" && expr[k-1] == "{}") {
				k++
			}
			if k > j+1 && strings.Contains(expr[j+1], "{}") {
				return plainFormDeny(fmt.Sprintf("find runs each file it finds as the program (%s %s)", e, expr[j+1]), "name the program find runs on each file")
			}
			if k > j+1 {
				if depth >= guardDepth {
					return tooDeep()
				}
				icwd := cwd
				if e == "-execdir" || e == "-okdir" {
					icwd = lostDir
				}
				if d := checkShellIn(cl, findCommandLine(unmarked(expr[j+1:k]), name), home, icwd, depth+1, vars); d.Deny {
					return d
				}
			}
			j = k
		}
	}
	return allow()
}

// findCommandLine is the command of find's -exec WORDS as a shell line:
// each word in "...", where a $ is still read as a variable as the line had
// it, with name in place of each {}.
func findCommandLine(words []string, name string) string {
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`")
	var b strings.Builder
	for i, w := range words {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(`"` + esc.Replace(strings.ReplaceAll(w, "{}", name)) + `"`)
	}
	return b.String()
}

// checkWholeRead refuses base, which reads all of each folder it is given,
// the value v of its word w (read from cwd) when v is or holds a place the
// guard keeps, at each place v names (guardPathsAt), or as a glob can name
// one.
func checkWholeRead(cl *call, w, v, base string, glob bool, home, cwd string) guardDecision {
	if glob {
		if readsProtectedGlob(cl, v, home, cwd) {
			return keptReadDeny(w, base, true)
		}
		return allow()
	}
	for _, p := range guardPathsAt(cl, v, home, cwd) {
		switch {
		case isProtectedPlace(cl, p, home):
			return keptReadDeny(w, base, false)
		case holdsProtected(cl, p, home):
			return heldDeny(cl, w, p, home, base+" reads all of it", "work on a project folder instead")
		}
	}
	return allow()
}

// findStarts says whether every start folder of find is known and holds
// nothing an agent may not change: it is not in and does not hold a folder
// secretPath guards, an AI agent's settings folder or a komando program the
// guard hook runs. It gives the first as a full path.
func findStarts(cl *call, starts []string, globs []bool, vars lineVars, home, cwd string) (string, bool) {
	first := ""
	for i, s := range starts {
		vals, known := vars.expand(cl, s, home, cwd)
		if globs[i] || !known {
			return "", false
		}
		for _, v := range vals {
			p := guardPathAt(cl, v, home, cwd)
			if !filepath.IsAbs(p) {
				return "", false // the working folder is not known
			}
			if _, up := vars.unknownUpRaw(cl, v, home, cwd, false); up {
				return "", false
			}
			for _, q := range guardPathsAt(cl, v, home, cwd) {
				if touchesProtected(cl, q, home, vars) {
					return "", false
				}
			}
			if first == "" {
				first = p
			}
		}
	}
	return first, first != ""
}

// recursiveReader reports whether a command reads every file under the
// folders it is given (grep -r, rg, tar c, zip -r, cp -r, find -exec, ...):
// given the home folder, it reads komando's data and the private keys too.
func recursiveReader(base string, args []string) bool {
	cluster := func(letters string) bool {
		for _, a := range args {
			if len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a[1:], letters) {
				return true
			}
		}
		return false
	}
	has := func(long ...string) bool {
		for _, a := range args {
			for _, l := range long {
				if a == l || strings.HasPrefix(a, l+"=") {
					return true
				}
			}
		}
		return false
	}
	switch base {
	case "rg", "ag", "ack", "ack-grep", "rclone", "restic", "borg", "7z", "7za", "7zz":
		return true
	case "grep", "egrep", "fgrep", "zgrep", "ugrep":
		return cluster("rR") || has("--recursive", "--dereference-recursive", "--directories=recurse")
	case "zip", "diff":
		return cluster("rR") || has("--recurse-paths", "--recursive")
	case "cp", "rsync":
		return cluster("rRa") || has("--recursive", "--archive")
	case "tar", "bsdtar", "gtar":
		if has("--extract", "--list", "--get", "--diff", "--compare") || cluster("xtd") {
			return false
		}
		return len(args) == 0 || strings.HasPrefix(args[0], "-") || !strings.ContainsAny(args[0], "xtd")
	case "find":
		return has("-exec", "-execdir", "-ok", "-okdir")
	case "git":
		return has("--template") // init and clone copy all of the folder into .git
	}
	return false
}

// checkOutputPlaces refuses a word of line that a program may open as a
// file (openedArgs) and that holds a command output the guard cannot know
// before the line runs (outs are outputEdits), whole ($(cmd)) or as part
// of a place ($(cmd)/x, ~/$(cmd)): the output may name any file. Each
// unknown output is read bare, without the words its command names. A <
// file that holds one is refused too. A program's path the guard looks up
// ($(which x)) stays; a write's place is read by checkWritten.
func checkOutputPlaces(cl *call, line string, outs []textEdit, home, cwd string) guardDecision {
	bare := slices.Clone(outs)
	for i, e := range bare {
		if strings.Contains(e.with, unknownOutput) && !lookupOutput.MatchString(e.with) {
			bare[i].with = unknownOutput
		}
	}
	text := dropHeredocs(applyEdits(line, bare), true)
	inBody, funcs := bodyOpen.MatchString(text), lineFunctions(text) // where a trap may be set, what it may call
	var unpacked []string                                            // folders an extract or a clone on the line fills
	for _, seg := range splitShell(text) {
		plain := dropRedirects(seg)
		prog, args := program(beforeComment(plain, shellWords(plain), rawWordSpans(plain)))
		if d := checkTrapMoves(filepath.Base(prog), args, inBody, funcs); d.Deny {
			return d
		}
		opened := openedArgs(filepath.Base(prog), args)
		for k, a := range args {
			place := shellDirCommands[filepath.Base(prog)] && strings.ContainsAny(strings.ReplaceAll(a, unknownOutput, ""), "/~")
			moves := shellDirCommands[filepath.Base(prog)] && belowUnpacked(cl, a, unpacked, home, cwd, true)
			if (opened[k] || place) && (unknownIn(a) || belowUnpacked(cl, a, unpacked, home, cwd, false)) || moves {
				return outputPlaceDeny(a)
			}
		}
		for _, m := range readRedirect.FindAllStringSubmatch(seg, -1) {
			if unknownIn(m[1]) || belowUnpacked(cl, m[1], unpacked, home, cwd, false) {
				return outputPlaceDeny(m[1])
			}
		}
		if t, ok := unpackTarget(filepath.Base(prog), args); ok {
			unpacked = append(unpacked, t)
		}
	}
	return allow()
}

// openedArgs are the arguments the program base may open as a file to
// read: a reader's files (readerArgs), a copy's sources, and every
// argument of a program the guard has no reader for. Not those of
// outputArgsFree, eval, an assignment builtin, a remover or a program
// that moves or links a place (placeMovers; their own checks read them),
// not a reader in a form that writes, not an assignment, a -m message or
// a file an output option writes. The word reader drops a comment; a
// quoted or escaped # is a word like any other.
func openedArgs(base string, args []string) map[int]bool {
	opened := map[int]bool{}
	if base == "" || outputArgsFree[base] || declareFamily[base] || base == "eval" || base == "trap" || removingPrograms[base] || placeMovers[base] {
		return opened
	}
	if base == "gh" && ghNamesNoFile(args) {
		for k := 1; k < len(args); k++ {
			_, glued, next := ghFileValue(args[k])
			opened[k] = opened[k] || ghFileOption(args[k-1]) || glued != "" || strings.HasPrefix(args[k], "-") && ghFileOption(strings.SplitN(args[k], "=", 2)[0]) && strings.Contains(args[k], "=")
			if next && k+1 < len(args) {
				opened[k+1] = true
			}
		}
		return opened
	}
	files, ok := readerArgs(base, args)
	if _, spec := readerSpecs[base]; spec && !ok {
		return opened
	}
	for k, a := range args {
		opt, _, _ := strings.Cut(a, "=")
		message := k > 0 && (args[k-1] == "-m" || args[k-1] == "--message" || outputFileOptions[base][args[k-1]]) ||
			strings.HasPrefix(a, "--message=") || strings.HasPrefix(a, "--") && outputFileOptions[base][opt] // a write: checkWritten reads it
		name, val, assign := strings.Cut(a, "=")
		assign = assign && !strings.HasPrefix(val, "@") // field=@FILE reads FILE
		opened[k] = !message && !(assign && varName.MatchString(strings.TrimSuffix(name, "+"))) && (!ok || slices.Contains(files, k)) && !(copyPrograms[base] && k == len(args)-1)
	}
	return opened
}

// outputFileOptions are, for each program that has one, the options whose
// value is a file the program writes, never one it reads (grep's -o is a
// switch, so grep has none).
var outputFileOptions = map[string]map[string]bool{
	"curl": {"-o": true, "--output": true}, "wget": {"-O": true, "--output-document": true}, "sort": {"-o": true, "--output": true},
	"cc": {"-o": true}, "gcc": {"-o": true}, "clang": {"-o": true}, "go": {"-o": true}, "openssl": {"-out": true},
}

// placeMovers move or link the places they name without reading them.
var placeMovers = map[string]bool{"mv": true, "ln": true, "link": true}

// outputArgsFree are the programs whose arguments name no file the
// program opens: they print or test them, or name a folder, a process or
// a program.
var outputArgsFree = map[string]bool{"echo": true, "printf": true, "expr": true, "cd": true, "kill": true, "test": true, "[": true, "[[": true,
	"which": true, "type": true, "command": true}

// readRedirect is the file word of a < redirect, not of a here-document,
// a here-string or a process substitution.
var readRedirect = regexp.MustCompile(`(?:^|[^<])[0-9]*<\s*("[^"]*"|'[^']*'|[^\s;&|<>()]+)`)
