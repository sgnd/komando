package cli

import (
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
