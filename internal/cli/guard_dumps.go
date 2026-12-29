package cli

import (
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/policy"
)

// dumpRefusal is the refusal of a command that prints every variable.
func dumpRefusal() guardDecision {
	return deny("listing every environment variable shows tokens and passwords; read only the variable you need (`echo \"$NAME\"`)")
}

// namedOperand is an operand that names one variable: NAME, NAME=VALUE,
// NAME+=VALUE or NAME[i]=VALUE, written out on the line.
var namedOperand = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*($|=|\+=|\[)`)

// listsVariables reports whether the program base with args prints the
// values of variables it was not given by name. The shells print every
// variable for many spellings (declare -xp, declare +x, export -n,
// readonly, zsh's typeset -m PATTERN and local -p, env -0, env -u NAME),
// so the variable programs are refused by default, and allowed only in
// the forms that cannot print a value they were not named:
//
//   - declare, typeset, export, local, readonly with at least one NAME or
//     NAME=VALUE written out, no -m (zsh: the names are patterns) and no
//     operand that expandsToNames (the words of NAME=(...) are values);
//   - set with arguments other than zsh's lone +, where -A or +A (zsh:
//     set an array) has a NAME after it;
//   - printenv with a NAME written out and no operand expandsToNames;
//   - env that runs a program (envListsAll).
//
// Lists of variable names count too: compgen's (compgenNamesVariables)
// and zsh's set +.
func listsVariables(base string, args []string) bool {
	switch base {
	case "compgen":
		return compgenNamesVariables(args)
	case "declare", "typeset", "export", "local", "readonly":
		named, list := false, false
		for _, a := range args {
			switch {
			case list || namedOperand.MatchString(a) && strings.Contains(a, "=("):
				list, named = !strings.HasSuffix(a, ")"), true
			case strings.ContainsAny(a[:min(1, len(a))], "-+") && strings.Contains(a, "m") || expandsToNames(a):
				return true
			default:
				named = named || namedOperand.MatchString(a)
			}
		}
		return !named
	case "set":
		if len(args) == 0 || len(args) == 1 && args[0] == "+" { // zsh's set + lists every variable's name
			return true
		}
		for i, a := range args {
			if a == "--" {
				break
			}
			if (strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+")) && strings.Contains(a, "A") &&
				(i+1 == len(args) || !namedOperand.MatchString(args[i+1])) {
				return true
			}
		}
		return false
	case "printenv":
		return slices.ContainsFunc(args, expandsToNames) ||
			!slices.ContainsFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") && namedOperand.MatchString(a) })
	case "env":
		return envListsAll(append([]string{"env"}, args...))
	case "ps":
		return psShowsEnvironment(args)
	}
	return false
}

// envListsAll reports whether words, a command whose first word is env,
// print the variables: env runs no program after its options and
// NAME=VALUE words (env -0, env -u NAME, env A=1), or runs a bare env.
// env -S TEXT runs the program in TEXT.
func envListsAll(words []string) bool {
	if slices.ContainsFunc(words, func(w string) bool {
		return w == "-S" || strings.HasPrefix(w, "--split-string") || strings.HasPrefix(w, "-S")
	}) {
		return false
	}
	prog, args := program(words)
	return prog == "" || filepath.Base(prog) == "env" && len(args) == 0
}

// envWithoutProgram reports whether words, a simple command that runs no
// program, have an env that would print the variables (sudo env -0).
func envWithoutProgram(words []string) bool {
	i := slices.IndexFunc(words, func(w string) bool { return filepath.Base(w) == "env" })
	return i >= 0 && envListsAll(words[i:])
}

// psValued are ps's options whose value is the next word: -o etime and
// -p 1 name a column and a process, not the environment flag.
var psValued = map[string]bool{"--sort": true, "--format": true, "--pid": true, "--ppid": true, "--user": true, "--User": true,
	"--group": true, "--Group": true, "--tty": true, "--sid": true, "--cols": true, "--columns": true, "--rows": true,
	"--lines": true, "--width": true, "--quick-pid": true}

// psShowsEnvironment reports whether ps args print the environment of the
// processes: a BSD-style word holding e (ps eww, ps auxe) or a dash word
// holding E (macOS ps -E). ps -e lists every process, not its environment.
func psShowsEnvironment(args []string) bool {
	letters := func(s string) bool {
		return s != "" && strings.IndexFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') }) < 0
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case psValued[a]:
			i++
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-") && letters(a[1:]):
			if strings.Contains(a, "E") {
				return true
			}
			if strings.ContainsAny(a[len(a)-1:], "oOpqCGgUutsk") {
				i++
			}
		case letters(a): // BSD style: ps aux, ps eww
			if strings.Contains(a, "e") {
				return true
			}
			if strings.ContainsAny(a[len(a)-1:], "oOpUtk") {
				i++
			}
		}
	}
	return false
}

// dirOption are the options after which a program reads the words that
// follow from another folder: tar -C DIR, git -C DIR, make -C DIR. Each
// name of a program (bsdtar, gtar, gmake) has the table of its kind.
var dirOption = func() map[string]map[string]bool {
	tar := map[string]bool{"-C": true, "--directory": true, "--cd": true}
	mk := map[string]bool{"-C": true, "--directory": true}
	return map[string]map[string]bool{"tar": tar, "bsdtar": tar, "gtar": tar, "git": {"-C": true}, "make": mk, "gmake": mk}
}()

// clusterValued are the short options of tar and make that take the rest
// of a cluster as their value: in tar -fC.tar the C is part of the file name.
// For tar only the letters that take a value in both bsdtar and GNU tar
// end the cluster (b, f, I, T, X); a letter that takes one in only one of
// them (bsdtar -s, GNU -L, -H, -K, -N, -V, -g) does not, so a cluster such
// as -cLCDIR is read as -C DIR. Worst case a rare cluster is refused that
// the other tar reads another way: the guard fails closed.
var clusterValued = map[string]string{"tar": tarValued, "bsdtar": tarValued, "gtar": tarValued,
	"make": "fIjlOoWE", "gmake": "fIjlOoWE"}

// tarValued are the letters that take a value in both bsdtar and GNU tar,
// -C aside (a dirOption); tarOneValued those that take one in only one of
// them. Every reader of tar's letters uses these two lists.
const (
	tarValued    = "bfITX"
	tarOneValued = "sLHKNVg"
)

// dirOptionAt reads the word w of base as a dirOption: whether it is one,
// and the folder it holds when attached (--directory=DIR; -CDIR and a
// cluster ending in C, -sCDIR, for tar and make; git takes neither). An
// empty folder means the next word is the folder.
func dirOptionAt(base, w string) (bool, string) {
	name, value, eq := strings.Cut(w, "=")
	if dirOption[base][name] {
		return true, value
	}
	if base == "git" || eq || !strings.HasPrefix(w, "-") || strings.HasPrefix(w, "--") {
		return false, ""
	}
	for k := 1; k < len(w); k++ {
		switch c := w[k]; {
		case c == 'C' && dirOption[base]["-C"]:
			return true, w[k+1:]
		case strings.IndexByte(clusterValued[base], c) >= 0 || (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9'):
			return false, "" // the rest is this option's value
		}
	}
	return false, ""
}

// optionDir is the folder that the word w of a dirOption names, run in
// cwd, read through the line's variables like any other word: lostDir when
// the guard cannot know it (a value it does not know, or more than one),
// and why when one of its values is a secret path.
func optionDir(cl *call, w string, vars lineVars, home, cwd string) (dir, why string) {
	values, known := vars.expand(cl, w, home, cwd)
	for i, v := range values {
		d := nextDir(cl, vars, []string{v}, home, cwd)
		if d != "" && d != lostDir {
			if why := secretPath(cl, d, home); why != "" {
				return d, why
			}
		}
		if i > 0 && d != dir {
			d = lostDir
		}
		dir = d
	}
	if !known {
		dir = lostDir
	}
	return dir, ""
}

// compgenNamesVariables reports whether compgen's args list the names of
// variables (-e, -v, -A variable, export or arrayvar): such a list is only
// of use to read each variable by its name, in more ways than the guard
// can name. Every option is read, also after a word or the value of an
// option the guard does not know (-o VALUE); only -- ends the options.
func compgenNamesVariables(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return false
		}
		if len(a) < 2 || a[0] != '-' {
			continue // the word to complete, or a value
		}
		for j := 1; j < len(a); j++ {
			switch c := a[j]; {
			case c == 'e' || c == 'v':
				return true
			case strings.IndexByte("AGWFCXPS", c) >= 0: // an option with a value
				val := a[j+1:]
				if val == "" && i+1 < len(args) {
					i++
					val = args[i]
				}
				if c == 'A' && (val == "variable" || val == "export" || val == "arrayvar") {
					return true
				}
				j = len(a)
			}
		}
	}
	return false
}

// indirectName starts a read of a variable whose name another value gives,
// bash's ${!NAME, with any operator after the name, and ${!1}, ${!#},
// ${!@} and ${!*}, whose names are the positional parameters; only
// ${!NAME[@]} and ${!NAME[*]}, an array's keys, read no value.
// indirectFlag is zsh's P flag. builtName is an escaped $ in front of a
// value (\$$v, \${$v}): the name of a variable built for eval or a shell
// to read. namerefBuilt is a nameref (declare -n) to a name the line
// builds: each read of the nameref reads that variable.
var (
	indirectName = regexp.MustCompile(`\$\{!([A-Za-z_][A-Za-z0-9_]*|[0-9#@*])`)
	namerefBuilt = regexp.MustCompile("(^|[\\s;&|({])(declare|typeset|local)\\s+(-[A-Za-z]*\\s+)*-[A-Za-z]*n[A-Za-z]*\\s+(-[A-Za-z]*\\s+)*[A-Za-z_][A-Za-z0-9_]*=[^\\s;&|]*[$`]")
	indirectFlag = regexp.MustCompile(`\$\{\([^)]*P[^)]*\)`)
	builtName    = regexp.MustCompile(`\\\$(\$|\{\$)`)
)

// checkIndirection refuses a segment that reads a variable by a name the
// line builds, outside single quotes; for eval or a shell (prog), also a
// variable's name built for it to read.
func checkIndirection(seg, prog string) guardDecision {
	text := outsideSingleQuotes(seg)
	for _, m := range indirectName.FindAllStringIndex(text, -1) {
		if rest := text[m[1]:]; !strings.HasPrefix(rest, "[@]}") && !strings.HasPrefix(rest, "[*]}") {
			return plainFormDeny(fmt.Sprintf("%s reads a variable whose name the line builds", text[m[0]:m[1]]), "write the variable's name")
		}
	}
	if m := indirectFlag.FindString(text); m != "" {
		return plainFormDeny(fmt.Sprintf("%s reads a variable whose name the line builds", m), "write the variable's name")
	}
	if m := namerefBuilt.FindString(text); m != "" {
		return plainFormDeny(fmt.Sprintf("%s makes a name that reads a variable whose name the line builds", strings.TrimLeft(m, " \t\n;&|({")), "write the variable's name")
	}
	if b := filepath.Base(prog); (b == "eval" || isShell(b)) && builtName.MatchString(withoutSingleQuoted(seg)) {
		return plainFormDeny(fmt.Sprintf("%s reads a variable whose name the line builds for it", b), "write the variable's name")
	}
	return allow()
}

// renamesCommand is an assignment to a shell table that changes what a
// command name runs: zsh's functions, aliases, galiases, saliases and
// commands, bash's BASH_ALIASES and BASH_CMDS.
var renamesCommand = regexp.MustCompile(`(^|[\s;&|({])(functions|dis_functions|aliases|dis_aliases|galiases|saliases|commands|BASH_ALIASES|BASH_CMDS)\[[^\]]*\]\+?=`)

// checkRenamedCommand refuses a segment that renames a command through a
// shell table, outside single quotes: the guard does not read the names it
// changes.
func checkRenamedCommand(seg string) guardDecision {
	if m := renamesCommand.FindString(outsideSingleQuotes(seg)); m != "" {
		return plainFormDeny(fmt.Sprintf("%s changes what a command name runs", strings.TrimLeft(m, " \t;&|({")), "write the command itself")
	}
	return allow()
}

// withoutSingleQuoted is s without its single-quoted text, escapes kept.
// The command of a command output has quotes of its own (lineScan).
func withoutSingleQuoted(s string) string {
	return singleQuotedOut(s, true)
}

// outsideSingleQuotes is s without its single-quoted text and its escaped
// bytes, which the shell does not expand. The command of a command output
// has quotes of its own (lineScan).
func outsideSingleQuotes(s string) string {
	return singleQuotedOut(s, false)
}

// singleQuotedOut is s without its single-quoted text, and, unless escapes
// is set, without its escaped bytes either.
func singleQuotedOut(s string, escapes bool) string {
	var b strings.Builder
	var sc lineScan
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case sc.q == '\'':
			if c == '\'' {
				sc.q = 0
			}
		case c == '\\':
			if i+1 < len(s) && s[i+1] == '"' && sc.inQuotedTick() {
				sc.q ^= '"'
			}
			if escapes {
				b.WriteString(s[i:min(i+2, len(s))])
			}
			i++
		case c == '`' || c == '$' && i+1 < len(s) && s[i+1] == '(':
			n := sc.output(s, i)
			b.WriteString(s[i : i+n])
			i += n - 1
		case c == '\'' && sc.q == 0:
			sc.q = c
		default:
			switch {
			case c == '"':
				sc.q ^= '"'
			case sc.q == 0:
				sc.code(s, i)
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

// environmentReads are, for each language, the forms of code that read
// the whole environment (whole), unless a read of one variable by name
// follows (named) or the code hands the environment on to a program it
// starts (handed, the text right before). Other uses of the whole
// (printed, copied, looped over) are dumps. This is a list of spellings:
// code that builds the name ("envi" + "ron") is not read.
var environmentReads = map[string]struct {
	whole, named, handed *regexp.Regexp
}{
	"python": {regexp.MustCompile(`\benvironb?\b`), regexp.MustCompile(`^\s*(\[|\.(get|setdefault|pop)\s*\()`),
		regexp.MustCompile(`\benv\s*=\s*(dict\(\s*)?(os\.)?$`)},
	"js": {regexp.MustCompile(`\b(process|Bun)\s*\.\s*env\b|\bprocess\s*\[\s*['"]env['"]\s*\]|\bDeno\s*\.\s*env\s*\.\s*toObject\b`),
		regexp.MustCompile(`^\s*(\[|\.\s*[A-Za-z_$][\w$]*\s*([^\w$(\s]|$))`), regexp.MustCompile(`\benv\s*:\s*$`)},
	"perl": {regexp.MustCompile(`%(main)?(::)?ENV\b|%\{\s*['"]?ENV['"]?\s*\}`), nil, nil},
	"ruby": {regexp.MustCompile(`\bENV\b`),
		regexp.MustCompile(`^\s*(\[|\.(fetch|key\?|has_key\?|include\?|member\?)[\s(]|\.(keys\.)?(size|length|count)\b)`), nil},
	"php":  {regexp.MustCompile(`\bgetenv\s*\(\s*\)|\$_(ENV|SERVER)\b`), regexp.MustCompile(`^\s*\[`), nil},
	"awk":  {regexp.MustCompile(`\bENVIRON\b`), regexp.MustCompile(`^\s*\[`), nil},
	"jq":   {regexp.MustCompile(`(^|[\s|(,;'"])env\s*($|[|),;'"])|\$ENV\b`), regexp.MustCompile(`^\s*[.\[]`), nil},
	"r":    {regexp.MustCompile(`\bSys\.getenv\s*\(\s*\)`), nil, nil},
	"pwsh": {regexp.MustCompile(`(?i)\benv:(\s|$|[|);}])|\bGetEnvironmentVariables\s*\(`), nil, nil},
	"tcl":  {regexp.MustCompile(`\b(parray\s+env|array\s+(get|names)\s+env)\b`), nil, nil},
}

// shellOuts are, for each language, the forms of code that hand a shell a
// line written out as a string (os.system("..."), system("..."), qx{...},
// do shell script "..."): the guard reads that line as it reads a line.
// A line the code builds is not read, nor backquotes, which in code that
// edits text are as often text.
var shellOuts = map[string][]*regexp.Regexp{
	"python":      append(literals(`\bos\.(system|popen)\s*\(\s*`), literals(`\bsubprocess\.\w+\s*\(\s*`, `[^)]*\bshell\s*=\s*True`)...),
	"js":          append(literals(`\b(execSync|exec)\s*\(\s*`), regexp.MustCompile("\\b(execSync|exec)\\s*\\(\\s*`([^`$]*)`")),
	"perl":        append(literals(`\bsystem\s*\(?\s*`), regexp.MustCompile(`\bqx\s*[{(]([^})]*)[})]`)),
	"ruby":        append(literals(`\bsystem\s*\(?\s*`), regexp.MustCompile(`%x\{([^}]*)\}`)),
	"php":         literals(`\b(system|shell_exec|passthru|exec|popen)\s*\(\s*`),
	"awk":         append(literals(`\bsystem\s*\(\s*`), literals(``, `\s*\|\s*getline\b`)...),
	"r":           literals(`\bsystem2?\s*\(\s*`),
	"applescript": literals(`\bdo shell script\s+`),
}

// literals are the patterns of a string in double or single quotes after
// the pattern before (and before the pattern after, if any), the string's
// text in their last group.
func literals(before string, after ...string) []*regexp.Regexp {
	tail := strings.Join(after, "")
	return []*regexp.Regexp{
		regexp.MustCompile(before + `"((?:[^"\\]|\\.)*)"` + tail),
		regexp.MustCompile(before + `'((?:[^'\\]|\\.)*)'` + tail),
	}
}

// codeLanguage is the language of environmentReads and shellOuts a program
// runs code in, or "".
func codeLanguage(base string) string {
	b := strings.TrimSuffix(strings.ToLower(filepath.Base(base)), ".exe")
	switch {
	case b == "python" || b == "python2" || strings.HasPrefix(b, "python3"):
		return "python"
	case b == "node" || b == "nodejs" || b == "deno" || b == "bun":
		return "js"
	case b == "perl" || b == "ruby" || b == "php" || b == "jq":
		return b
	case b == "awk" || b == "gawk" || b == "mawk" || b == "nawk":
		return "awk"
	case b == "rscript" || b == "r":
		return "r"
	case b == "osascript":
		return "applescript"
	case b == "pwsh" || b == "powershell":
		return "pwsh"
	case b == "tclsh":
		return "tcl"
	}
	return ""
}

// pythonImport is a Python import of environ, which reads nothing.
var pythonImport = regexp.MustCompile(`\bimport\s+[\w\s,]*$`)

// checkInterpreterCode refuses code that prog, an interpreter, awk or jq,
// is given (code: its command's text and the here-documents of its line)
// when it reads the whole environment, or hands a shell a line the guard
// refuses.
func checkInterpreterCode(cl *call, prog, code, home, cwd string, depth int, vars lineVars) guardDecision {
	lang := codeLanguage(prog)
	if lang == "" {
		return allow()
	}
	r, reads := environmentReads[lang]
	var whole [][]int
	if reads {
		whole = r.whole.FindAllStringIndex(code, -1)
	}
	for _, m := range whole {
		before := code[strings.LastIndexAny(code[:m[0]], "\n;")+1 : m[0]]
		if lang == "python" && pythonImport.MatchString(before) ||
			r.named != nil && r.named.MatchString(code[m[1]:]) || r.handed != nil && r.handed.MatchString(before) {
			continue
		}
		return plainFormDeny(fmt.Sprintf("the %s code on the line reads the whole environment (%s)", filepath.Base(prog), strings.TrimSpace(code[m[0]:m[1]])), "read the one variable you need by its name")
	}
	for _, p := range shellOuts[lang] {
		for _, m := range p.FindAllStringSubmatch(code, -1) {
			if depth >= guardDepth {
				return tooDeep()
			}
			text := strings.NewReplacer(`\"`, `"`, `\'`, `'`, `\\`, `\`).Replace(m[len(m)-1])
			if d := checkShellIn(cl, text, home, cwd, depth+1, vars); d.Deny {
				return d
			}
		}
	}
	return allow()
}

// Readings of a value the guard cannot know whole: what a variable may
// hold, read where the variable is used.

// partVar is the note that holds, for a variable whose value the guard
// cannot know whole, the readings of it that it can: a value with a part
// it cannot know, read with that part as itself and as empty, and the
// words a command output prints. A read of the variable checks them; the
// value stays unknown, so it is no known program.
func partVar(name string) string { return "\x00part " + name }

// addReadings adds vals to the readings of name's unknown value.
func (v lineVars) addReadings(name string, vals []string) {
	all := slices.Clone(v[partVar(name)])
	for _, x := range vals {
		if x != "" && !slices.Contains(all, x) && len(all) < maxValues {
			all = append(all, x)
		}
	}
	if len(all) > 0 {
		v[partVar(name)] = all
	}
}

// printedReadings are the texts a command output's body may print when it
// is one name printer (echo, printf, ls and the like) and nothing else: its
// named words, each read as a word of the line is (~ and variables),
// joined by blanks.
func (v lineVars) printedReadings(cl *call, body, home, cwd string) []string {
	words := strings.Fields(namedWords(body))
	if len(words) == 0 || strings.ContainsAny(body, "|;&<>`\n") || strings.Contains(body, "$(") {
		return nil
	}
	return v.wordReadings(cl, words, home, cwd)
}

// printfReadings are the texts printf -v NAME FORMAT ARGS, or zsh's
// print -v NAME ARGS, may set NAME to: the words after the format (all of
// print's, and printf's format when it has no %), read as printedReadings
// reads them.
func (v lineVars) printfReadings(cl *call, prog string, args []string, home, cwd string) []string {
	i := 0
	for ; i < len(args) && strings.HasPrefix(args[i], "-") && args[i] != "--"; i++ {
		if k := strings.IndexByte(args[i], 'v'); k > 0 && args[i][k+1:] == "" {
			i++ // -v NAME
		}
	}
	if i < len(args) && args[i] == "--" {
		i++
	}
	if i >= len(args) {
		return nil
	}
	words := args[i:]
	if prog == "printf" && strings.Contains(args[i], "%") {
		words = args[i+1:]
	}
	return v.wordReadings(cl, words, home, cwd)
}

// wordReadings are the texts words may print: each word read as a word of
// the line is (~ and variables), joined by blanks, at most maxValues.
func (v lineVars) wordReadings(cl *call, words []string, home, cwd string) []string {
	if len(words) == 0 {
		return nil
	}
	readings := []string{""}
	for _, w := range words {
		x, _ := v.expand(cl, w, home, cwd)
		var next []string
		for _, r := range readings {
			for _, y := range x {
				if len(next) < maxValues {
					next = append(next, strings.TrimSpace(r+" "+y))
				}
			}
		}
		readings = next
	}
	return readings
}

// printedBody is the body of a command output as namedWords reads it: the
// body of the function line defines, when the body is that function's
// name alone.
func printedBody(line, body string) string {
	name := strings.TrimSpace(body)
	if !varName.MatchString(name) {
		return body
	}
	def := regexp.MustCompile(`(?:^|[;&|\n(){}]\s*)(?:function\s+` + name + `(?:\s*\(\s*\))?|` + name + `\s*\(\s*\))\s*\{\s*([^{}]*?)\s*;?\s*\}`)
	if m := def.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return body
}

// valueSetters are the builtins that set a variable without an assignment
// whose value the guard can read from the line: printf -v, print -v, read,
// mapfile and readarray.
var valueSetters = map[string]bool{"printf": true, "print": true, "read": true, "mapfile": true, "readarray": true}

// checkWithOutputs reads the line again with its command outputs written
// in (outputEdits), so each word with a command output in it is checked
// whole: splitShell cuts it where the command starts. The copy is made in
// the raw line, so the bodies of its quoted here-documents go with it.
// There an assigned output is split into the words it prints, which stand
// where the shell sees no word, so the plain-form checks of the program
// word stay off (splitOutputsVar); when the line assigns an output the
// guard cannot compute, it is read once more with each assigned output one
// word (wholeAssigned), as the shell gives it to the variable, and every
// check runs.
func checkWithOutputs(cl *call, prep preparedLine, raw, home, cwd string, depth int, vars lineVars) guardDecision {
	line := prep.text
	outs := outputEdits(cl, line, withPwdOutput(cl, line, vars, cwd), 0)
	if d := checkOutputPlaces(cl, line, outs, vars, home, cwd); d.Deny || applyEdits(line, outs) == line {
		return d
	}
	if depth >= guardDepth {
		return tooDeep()
	}
	readings := []lineVars{vars}
	whole := wholeAssigned(line, outs)
	if applyEdits(line, whole) != applyEdits(line, outs) {
		readings = []lineVars{withSplitOutputs(vars), vars}
	}
	for i, v := range readings {
		edits := outs
		if i == 1 {
			edits = whole
		}
		if d := checkShellIn(cl, applyEdits(raw, prep.rawEdits(edits)), home, cwd, depth+1, v); d.Deny {
			if d.named && !strings.Contains(d.Reason, komandoValueHint) {
				d.Reason += komandoValueHint // the command output is an expansion the nested check cannot see
			}
			return d
		}
	}
	return allow()
}

// checkShellsReading reads the line raw once more as every shell reads
// the parts the guard's own reading takes for code (shellsText). The own
// reading stays, as a shell that takes a # for a word reads the line (zsh
// without interactive_comments). The text is read once: one that would
// change again (a command output left open in a body) is refused.
func checkShellsReading(cl *call, raw, home, cwd string, depth int, outer lineVars) guardDecision {
	text, d := shellsText(raw)
	if again, _ := shellsText(text); !d.Deny && again != text {
		d = plainFormDeny("a command output in the body of a here-document has no end the guard can read", "close the $( ) or the backquote, or quote the here-document's word (<<'EOF')")
	}
	if d.Deny || text == raw {
		return d
	}
	return checkShellIn(cl, text, home, cwd, depth, outer)
}

// heredocJoin is a < followed by one or more \ and a line break.
var heredocJoin = regexp.MustCompile(`<\\+\n`)

// shellsText is raw as every shell reads it: with its comments cut out,
// so a quote there opens nothing, and with the body of each here-document
// whose word is not quoted, and that no shell reads as its script,
// written as its command outputs alone: they run, and quotes there are
// text. A # the shells do not agree starts a comment, or not, is refused
// (scanHeredocs), and so are a here-document whose word is not plain or
// that they end in different places (heredoc.odd) and a body the line's
// shell expands before a shell reads it as code.
func shellsText(raw string) (string, guardDecision) {
	docs, _, edits, oddHash := scanHeredocs(raw)
	if oddHash || strings.Contains(raw, "\\\n#") {
		return raw, plainFormDeny("the shells agree that a # starts a comment only at the start of a line or after a blank, a tab, ;, & or |, and that it is part of a word only right after a letter, a digit or one of $_./:=@%+,~ (zsh starts a comment after its &! and after an array's ), macOS sh and bash after >&- and <&-), and every shell reads a # after a \\ and line break as written right after the line before",
			"put a blank before a # that starts a comment, or write the comment on a line of its own, and quote a # inside a word ('a#b')")
	}
	if heredocJoin.MatchString(raw) { // scanHeredocs finds a << only as two bytes
		return raw, plainFormDeny("macOS sh, bash and dash drop a \\ and line break before they read the operators (zsh refuses the line), and a backquote output turns \\\\ into \\ first, so a < before them can be the start of a << here-document or <<< here-string the guard does not read",
			"write << as two characters, without a \\ and line break between them, and the file after a < on the same line")
	}
	for _, h := range docs {
		body := raw[h.body:h.end]
		switch {
		case h.odd:
			return raw, plainFormDeny("the shells agree on a here-document's word, and so on where its body ends, only when the word is plain: letters, digits, _ and -, bare, in '...', in \"...\" or after one \\, with a blank, a line break or an operator but no ( right after it; and its end line must be the word without a \\ and line break joining it to the line before, and the body of a << (no -) must not hold the word with tabs in front of it, where v0.33.0 ended the body",
				"write the word plainly (<<'EOF') and its end line as the word alone")
		case h.quoted:
		case bodyExpands(body) && (h.script || handsText(raw)):
			return raw, plainFormDeny("the line's shell expands a here-document whose word is not quoted (a $ or a backquote in it) before the shell it is handed to reads it as code, so what the expansion gives becomes code",
				"quote the here-document's word (<<'EOF') so the shell reads the text as written, and set the values inside it")
		case !h.script:
			line := outputsLine(bodyOutputs(body))
			if outputEndsDiffer(line) { // the jump over the body skipped them
				return raw, checkOutputEnds(line)
			}
			edits = append(edits, textEdit{start: h.body, end: h.end, with: line})
		}
	}
	slices.SortFunc(edits, func(a, b textEdit) int { return a.start - b.start })
	return applyEdits(raw, edits), allow()
}

// outputsLine is the line ": OUTPUT ..." that runs the command outputs
// outs, or "" for none.
func outputsLine(outs []string) string {
	if len(outs) == 0 {
		return ""
	}
	return ": " + strings.Join(outs, " ") + "\n"
}

// handsText says whether the line raw hands text to a shell on its input
// (policy.HandedText): a pipe, a here-string or a here-document.
func handsText(raw string) bool {
	texts, _ := policy.HandedText(raw)
	return len(texts) > 0
}

// wholeAssigned is outs, the edits of outputEdits for line, with each
// output in an assignment the shell does not split (inAssignment) one
// word: its value when the guard knows it, else the mark of an output.
func wholeAssigned(line string, outs []textEdit) []textEdit {
	whole := slices.Clone(outs)
	for i, s := range commandOutputs(line) {
		if i >= len(whole) || s.quoted || !inAssignment(line, s.start) || strings.HasPrefix(whole[i].with, `"`) {
			continue
		}
		if strings.HasPrefix(whole[i].with, unknownOutput) {
			whole[i].with = `"` + unknownOutput + `"`
		} else {
			whole[i].with = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", "$", "\\$").Replace(whole[i].with) + `"`
		}
	}
	return whole
}

// splitOutputsVar marks the line read again with each assigned output
// split into the words it prints (checkWithOutputs): the plain-form checks
// of the program word stay off there.
const splitOutputsVar = "\x00split-outputs"

// withSplitOutputs is a copy of vars with splitOutputsVar set.
func withSplitOutputs(vars lineVars) lineVars {
	v := maps.Clone(vars)
	if v == nil {
		v = lineVars{}
	}
	v[splitOutputsVar] = nil
	return v
}

// inAssignment says whether the command output at line[at] stands in a
// word that assigns a variable where the shell splits nothing of the word,
// as the shell's grammar places such words: in front of a command's
// program, also after redirections (a redirection and its target are no
// word of the command) and other assignments, after a keyword (time with
// its options, coproc, zsh's nocorrect), or as an operand of a declaration
// builtin (export, local, declare, typeset, readonly). After a program such
// as sudo or env the word is an argument, which the shell splits. After
// zsh's noglob zsh splits it too (it is the program word there), but the
// word is taken as one: the line is then read both ways (fail closed).
// Both readings of checkWithOutputs decide by it.
func inAssignment(line string, at int) bool {
	outs := commandOutputs(line)
	start, ok, decl, target, opts := 0, true, false, false, false
	word := func(end int) {
		w, after := line[start:end], opts
		opts = false
		switch {
		case w == "":
			opts = after
		case decl:
		case target: // the file of the redirection before
			target = false
		case redirection.MatchString(w):
			target = redirection.FindStringSubmatch(w)[1] == ""
		case after && strings.HasPrefix(w, "-"): // time -p
			opts = true
		case assignKeyword[w]:
			ok, opts = true, w == "time"
		case ok && declarationBuiltin[w]:
			decl = true
		case ok && assignStart.MatchString(w):
		default:
			ok = false
		}
	}
	var q byte
	for i := 0; i < at; i++ {
		if k := slices.IndexFunc(outs, func(s span) bool { return s.start == i }); k >= 0 {
			i = outs[k].end - 1 // a command output is part of its word
			continue
		}
		switch c := line[i]; {
		case q == '\'':
			if c == '\'' {
				q = 0
			}
		case c == '\\':
			i++
		case c == '$' && i+1 < at && line[i+1] == '{':
			if k := strings.IndexByte(line[i:at], '}'); k > 0 {
				i += k // ${...} is part of its word
			}
		case q == '"':
			if c == '"' {
				q = 0
			}
		case c == '\'' || c == '"':
			q = c
		case c == ' ' || c == '\t':
			word(i)
			start = i + 1
		case (c == '&' || c == '|') && i > 0 && strings.IndexByte("<>", line[i-1]) >= 0,
			c == '&' && i+1 < at && line[i+1] == '>':
			// part of a redirection: 2>&1, >|, &>
		case strings.IndexByte("\n;&|(){}", c) >= 0:
			start, ok, decl, target, opts = i+1, true, false, false, false
		}
	}
	return (ok || decl) && assignStart.MatchString(line[start:at])
}

// assignKeyword are the keywords after which a word may still assign a
// variable in front of a command. redirection is a redirection word, with
// its file glued to it or not (then the next word is the file).
// assignStart starts a word that assigns a
// variable: NAME=, NAME[i]= or NAME+=. declarationBuiltin are the builtins
// whose operands are such words.
var (
	assignKeyword      = map[string]bool{"!": true, "{": true, "if": true, "then": true, "else": true, "elif": true, "do": true, "while": true, "until": true, "time": true, "coproc": true, "noglob": true, "nocorrect": true}
	redirection        = regexp.MustCompile(`^[0-9]*(?:<<<|<<-?|<>|>>|>&|<&|>\||&>>|&>|<|>)(.*)$`)
	assignStart        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=`)
	declarationBuiltin = map[string]bool{"export": true, "local": true, "declare": true, "typeset": true, "readonly": true}
)
