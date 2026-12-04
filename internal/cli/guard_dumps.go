package cli

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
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
//     NAME=VALUE written out, and no -m (zsh: the names are patterns);
//   - set with arguments, where -A or +A (zsh: set an array) has a NAME
//     after it;
//   - printenv with a NAME written out;
//   - env that runs a program (envListsAll).
func listsVariables(base string, args []string) bool {
	switch base {
	case "compgen":
		return compgenNamesVariables(args)
	case "declare", "typeset", "export", "local", "readonly":
		named := false
		for _, a := range args {
			if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+") {
				if strings.Contains(a, "m") {
					return true
				}
				continue
			}
			named = named || namedOperand.MatchString(a)
		}
		return !named
	case "set":
		if len(args) == 0 {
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
		return !slices.ContainsFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") && namedOperand.MatchString(a) })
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
		d := nextDir(cl, []string{v}, home, cwd)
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
// variables (-e, -v, -A variable, export or arrayvar): with them a line
// can read each variable by its name.
func compgenNamesVariables(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || len(a) < 2 || a[0] != '-' {
			return false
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
// bash's ${!NAME, with any operator after the name; only ${!NAME[@]} and
// ${!NAME[*]}, an array's keys, read no value. indirectFlag is zsh's P
// flag. builtName is an escaped $ in front of a value (\$$v, \${$v}): the
// name of a variable built for eval or a shell to read.
var (
	indirectName = regexp.MustCompile(`\$\{![A-Za-z_][A-Za-z0-9_]*`)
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
func withoutSingleQuoted(s string) string {
	var b strings.Builder
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
			}
			continue
		case c == '\\' && i+1 < len(s):
			b.WriteByte(c)
			i++
			c = s[i]
		case q == '"' && c == '"', q == 0 && c == '"':
			q ^= '"'
		case q == 0 && c == '\'':
			q = c
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// outsideSingleQuotes is s without its single-quoted text and its escaped
// bytes, which the shell does not expand.
func outsideSingleQuotes(s string) string {
	var b strings.Builder
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
			}
		case c == '\\':
			i++ // the escaped byte is text
		case q == '"':
			if c == '"' {
				q = 0
			}
			b.WriteByte(c)
		case c == '\'':
			q = c
		default:
			if c == '"' {
				q = c
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

// environmentReads are, for each language, the forms of code that read
// one variable by name and the forms that read the whole environment.
// A name read is followed by a subscript or a lookup; any other use of the
// whole (printed, copied, looped over) is a dump.
var environmentReads = map[string]struct {
	whole *regexp.Regexp // a use of the whole environment
	named *regexp.Regexp // ... unless this follows it
}{
	"python": {regexp.MustCompile(`\benvironb?\b`), regexp.MustCompile(`^\s*(\[|\.(get|setdefault|pop)\s*\()`)},
	"js":     {regexp.MustCompile(`\b(process|Bun)\.env\b|\bDeno\.env\.toObject\b`), regexp.MustCompile(`^\s*(\[|\.[A-Za-z_$])`)},
	"perl":   {regexp.MustCompile(`%ENV\b|%\{\s*ENV\s*\}`), nil},
	"ruby":   {regexp.MustCompile(`\bENV\b`), regexp.MustCompile(`^\s*(\[|\.(fetch|key\?|has_key\?|include\?|member\?)[\s(])`)},
	"php":    {regexp.MustCompile(`\bgetenv\s*\(\s*\)|\$_(ENV|SERVER)\b`), regexp.MustCompile(`^\s*\[`)},
	"awk":    {regexp.MustCompile(`\bENVIRON\b`), regexp.MustCompile(`^\s*\[`)},
	"pwsh":   {regexp.MustCompile(`(?i)\benv:(\s|$|[|);}])|\bGetEnvironmentVariables\s*\(`), nil},
	"tcl":    {regexp.MustCompile(`\b(parray\s+env|array\s+(get|names)\s+env)\b`), nil},
}

// codeLanguage is the language of environmentReads a program runs code
// in, or "".
func codeLanguage(base string) string {
	b := strings.TrimSuffix(strings.ToLower(filepath.Base(base)), ".exe")
	switch {
	case b == "python" || b == "python2" || strings.HasPrefix(b, "python3"):
		return "python"
	case b == "node" || b == "nodejs" || b == "deno" || b == "bun":
		return "js"
	case b == "perl" || b == "ruby" || b == "php":
		return b
	case b == "awk" || b == "gawk" || b == "mawk" || b == "nawk":
		return "awk"
	case b == "pwsh" || b == "powershell":
		return "pwsh"
	case b == "tclsh":
		return "tcl"
	}
	return ""
}

// pythonImport is a Python import of environ, which reads nothing.
var pythonImport = regexp.MustCompile(`\bimport\s+[\w\s,]*$`)

// checkEnvironmentCode refuses a line that runs prog, an interpreter or
// awk, when the line's text (its code on the line, in a here-document or
// a here-string) reads the whole environment.
func checkEnvironmentCode(prog, raw string) guardDecision {
	lang := codeLanguage(prog)
	if lang == "" {
		return allow()
	}
	r := environmentReads[lang]
	for _, m := range r.whole.FindAllStringIndex(raw, -1) {
		if lang == "python" && pythonImport.MatchString(raw[strings.LastIndexAny(raw[:m[0]], "\n;")+1:m[0]]) {
			continue
		}
		if r.named != nil && r.named.MatchString(raw[m[1]:]) {
			continue
		}
		return plainFormDeny(fmt.Sprintf("the %s code on the line reads the whole environment (%s)", filepath.Base(prog), raw[m[0]:m[1]]), "read the one variable you need by its name")
	}
	return allow()
}
