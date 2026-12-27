package policy

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// simpleCommand is one command of a shell line as it runs: the program
// and its arguments with wrappers taken off (sudo, env, xargs, docker
// exec ...), where it runs, and what is piped into it.
type simpleCommand struct {
	args      []string
	at        folder
	upstream  [][]string // the commands piped into this one, in order
	container bool       // it runs in a container (docker exec, kubectl exec)
	stdin     bool       // its input is a redirect (< file, <<, <<<)
	// aptConfig: the line names apt's config (aptConfigNamed), so an apt
	// simulation on it is not trusted
	aptConfig bool
	// afterExpansion: an expansion-only word stood in the program's place
	// and was taken off ($CMD -rf /x, $(true) rm /x): args may be the
	// expansion's arguments (unknownProgram). expanded: the readers found
	// these words after an expansion, taken off or taken out of the program
	// word, so the text rules judge them as a line too (expandedLines).
	afterExpansion, expanded bool
}

// folder is where a command runs: the folder the cds before it on the
// line moved to ("" is the login folder), and whether komando can tell.
type folder struct {
	dir   string
	known bool
}

// cd is the folder after `cd ARGS` from f.
func (f folder) cd(args []string) folder {
	ops := operands(args)
	switch {
	case len(ops) == 0:
		return folder{known: f.known}
	case len(ops) > 1 || ops[0] == "-" || strings.ContainsAny(ops[0], "$~`*?["):
		return folder{}
	case path.IsAbs(ops[0]) || f.dir == "":
		return folder{dir: path.Clean(ops[0]), known: f.known}
	}
	return folder{dir: path.Join(f.dir, ops[0]), known: f.known}
}

// name is the program's base name in lower case (/bin/rm and RM are rm).
func (c simpleCommand) name() string { return strings.ToLower(path.Base(c.args[0])) }

// simpleCommands reads every command of cmd: those in command
// substitutions, and the text a line hands a shell (sh -c '...', eval,
// echo ... | sh), read the same way. whole is false when it stopped at a
// limit with text or wrappers still unread; Check refuses such a line.
func simpleCommands(cmd string) (cmds []simpleCommand, whole bool) {
	at := folder{known: !setsCompose(cmd)}
	whole = true
	budget := readBudget(len(cmd))
	cmds = commandsIn(cmd, 0, &at, &whole, &budget, nil)
	if aptConfigNamed.MatchString(cmd) {
		for i := range cmds {
			cmds[i].aptConfig = true
		}
	}
	return cmds, whole
}

// readingDepth is how many levels of text handed to a shell (sh -c, eval,
// echo ... | sh) the readers follow, and wrapperLimit how many wrappers
// (sudo, nice, docker exec ...) unwrap takes off one command. Plain stops
// at the same level as commandsIn, so the refusal of what commandsIn left
// unread covers both.
const (
	readingDepth = 8
	wrapperLimit = 16
)

// composeCleared is a compose setting cleared by its whole unquoted name:
// env -u NAME, -uNAME, --unset=NAME, --unset NAME, unset NAME ...
var composeCleared = regexp.MustCompile(`(?:(?:^|\s)(?:-u\s*|--unset[=\s]\s*)|\bunset(?:\s+COMPOSE_[A-Za-z0-9_]+)*\s+)COMPOSE_[A-Za-z0-9_]+(?:[\s;&|)]|$)`)

// setsCompose: cmd may give docker compose settings (COMPOSE_FILE ...),
// which move the files it reads, so the folder counts as unknown. Clearing
// one, as komando's own docker lines do, leaves docker on the files read.
// Clears still left after a few passes, or in text over 64 KiB, count as
// settings.
func setsCompose(cmd string) bool {
	if !strings.Contains(cmd, "COMPOSE_") {
		return false
	}
	if len(cmd) > 64<<10 {
		return true
	}
	for range 4 { // komando's own lines need 2
		next := composeCleared.ReplaceAllString(cmd, " ")
		if next == cmd {
			return strings.Contains(cmd, "COMPOSE_")
		}
		cmd = next
	}
	return true
}

// commandsIn reads the commands of cmd at depth. Text handed on that it
// cannot read (unreadableMark, past readingDepth, past the budget, a lone
// \r) makes the line not whole. names, when set, gets the program names
// of each command as it is read (programNames, for CommandNames).
func commandsIn(cmd string, depth int, at *folder, whole *bool, budget *int, names *[]string) []simpleCommand {
	if loneCR(cmd) {
		*whole = false
	}
	var out []simpleCommand
	for _, line := range Tokens(cmd) {
		var cur simpleCommand
		var reads []string  // cur.args as the expansion readers take them (Token.Read)
		var pipe [][]string // the commands of the pipeline so far
		flush := func() {
			if names != nil {
				*names = append(*names, programNames(cur.args, reads)...)
			}
			rs := readings(cur.args, reads)
			args, container, read, dropped := rs[0].args, rs[0].container, rs[0].whole, rs[0].dropped
			*whole = *whole && read
			// the two readings disagree about a cd: the folder is not known
			cdsDiffer := len(rs) > 1 && (len(args) > 0 && isCd(args[0])) != (len(rs[1].args) > 0 && isCd(rs[1].args[0]))
			switch {
			case len(args) == 0:
			case cdsDiffer:
				*at = folder{}
				if !isCd(args[0]) {
					out = append(out, simpleCommand{args: args, at: *at, upstream: slices.Clone(pipe), container: container, stdin: cur.stdin, afterExpansion: dropped, expanded: dropped})
				}
			case isCd(args[0]):
				*at = at.cd(args[1:])
			default:
				c := simpleCommand{args: args, at: *at, upstream: slices.Clone(pipe), container: container, stdin: cur.stdin, afterExpansion: dropped, expanded: dropped}
				out = append(out, c)
				if bare := withoutExpansions(readsOf(cur.args, reads, args)[0]); bare != "" {
					// $(x)rm, ${X}docker exec ...: read as rm, as docker exec,
					// too, keeping the word as written
					vargs, vcontainer, vread, vdropped := unwrapProgram(append([]string{bare}, args[1:]...))
					*whole = *whole && vread
					if len(vargs) > 0 {
						c.args, c.container, c.afterExpansion, c.expanded = vargs, container || vcontainer, vdropped, true
						out = append(out, c)
					}
				}
			}
			// main's reading of the command, when it differs: judged too
			if len(rs) > 1 && len(rs[1].args) > 0 && !isCd(rs[1].args[0]) {
				*whole = *whole && rs[1].whole
				out = append(out, simpleCommand{args: rs[1].args, at: *at, upstream: slices.Clone(pipe), container: rs[1].container, stdin: cur.stdin})
			}
			pipe = append(pipe, args)
			cur, reads = simpleCommand{}, nil
		}
		for i := 0; i < len(line); i++ {
			t := line[i]
			switch {
			case !t.Op:
				cur.args, reads = append(cur.args, t.Text), append(reads, t.read())
			case isRedirect(t.Text):
				cur.stdin = cur.stdin || t.Text[0] == '<'
				if t.Text == "<<" && i+1 < len(line) && line[i+1].Body == unreadableMark {
					*whole = false // the shell may end this here-document elsewhere
				}
				i++ // a redirect's file is not an argument
			default:
				flush()
				if t.Text != "|" {
					pipe = nil
				}
				if t.Text == "(" || t.Text == ")" {
					at.known = false // a cd in a subshell ends with it
				}
			}
		}
		flush()
		for _, s := range scripts(line) {
			switch {
			case strings.Contains(s, unreadableMark):
				*whole = false
			case depth < readingDepth && spend(budget, s):
				out = append(out, commandsIn(s, depth+1, at, whole, budget, names)...)
			case depth < readingDepth:
				*whole = false // past the budget of text read for this line
			case strings.TrimSpace(s) != "":
				*whole = false // text handed to a shell, past the level the readers follow
			}
		}
	}
	return out
}

// isCd: the word is cd or pushd, which the walk follows into a folder.
func isCd(w string) bool {
	return strings.EqualFold(path.Base(w), "cd") || strings.EqualFold(path.Base(w), "pushd")
}

func isRedirect(op string) bool {
	return op[0] == '>' || op[0] == '<' || len(op) > 1 && op[0] == '&' && op[1] == '>'
}

// wrapper says how a program that runs another one reads its own words:
// options that take the next word as a value, and how many plain words
// come before the command (timeout 30 CMD, chroot DIR CMD). xargs' -i, -e
// and -l and their long forms take a value only in the same word
// (-i{}, --replace={}). The guard's table of the same wrappers must agree
// (ValuedOptions, and the guard's test of it).
type wrapper struct {
	valued   string // short options with a value, as letters
	long     []string
	operands int
}

// newWrappers are the wrappers this table has that main's had not:
// mainReading does not read them (it is main's reading).
var newWrappers = map[string]bool{"chrt": true, "taskset": true, "caffeinate": true, "busybox": true, "toybox": true, "rtk": true, "wsl": true, "wsl.exe": true}

var wrappers = map[string]wrapper{
	"sudo":       {valued: "ugpCDhrtUTR", long: []string{"--user", "--group", "--prompt", "--close-from", "--chdir", "--host", "--role", "--type", "--other-user", "--command-timeout", "--chroot"}},
	"doas":       {valued: "uCa"},
	"env":        {valued: "uCSaPLU", long: []string{"--unset", "--chdir", "--split-string", "--argv0"}},
	"nice":       {valued: "n", long: []string{"--adjustment"}},
	"ionice":     {valued: "cnpPu", long: []string{"--class", "--classdata", "--pid", "--pgid", "--uid"}},
	"timeout":    {valued: "sk", long: []string{"--signal", "--kill-after"}, operands: 1},
	"stdbuf":     {valued: "ioe", long: []string{"--input", "--output", "--error"}},
	"xargs":      {valued: "IELnPsdaRJS", long: []string{"--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars", "--process-slot-var"}},
	"chroot":     {long: []string{"--userspec", "--groups"}, operands: 1},
	"flock":      {valued: "wE", long: []string{"--timeout", "--wait", "--conflict-exit-code"}, operands: 1},
	"nohup":      {},
	"setsid":     {},
	"time":       {valued: "fo", long: []string{"--format", "--output"}},
	"exec":       {valued: "a"},
	"builtin":    {},
	"unbuffer":   {},
	"chrt":       {valued: "TPD", long: []string{"--sched-runtime", "--sched-period", "--sched-deadline"}, operands: 1},
	"taskset":    {operands: 1},
	"caffeinate": {valued: "tw"},
	"busybox":    {},
	"toybox":     {},
	"rtk":        {},
	// macOS: arch -arch NAME, sandbox-exec's profile, xcrun's SDK
	"arch":         {valued: "ed", long: []string{"-arch"}},
	"sandbox-exec": {valued: "fnpD"},
	"xcrun":        {long: []string{"-sdk", "--sdk", "-toolchain", "--toolchain"}},
	// Windows: wsl.exe runs the command after its options inside WSL
	"wsl":     {valued: "du", long: []string{"--distribution", "--user", "--cd", "--shell-type"}},
	"wsl.exe": {valued: "du", long: []string{"--distribution", "--user", "--cd", "--shell-type"}},
	"then":    {}, "do": {}, "else": {}, "elif": {}, "if": {}, "while": {}, "until": {}, "!": {}, "{": {},
}

// xargsInput stands for the words xargs adds from its input.
const xargsInput = "{xargs input}"

// reading is one way to take a command's words: the program and its
// words with the wrappers taken off, whether they run in a container,
// whether the wrappers were read to the end, and whether an
// expansion-only word was taken off the program's place.
type reading struct {
	args                      []string
	container, whole, dropped bool
}

// readings are the ways every reader of the policy takes a command: the
// reading that takes expansions off (unwrapProgramReads, deciding on
// reads, the words as the expansion readers take them: Token.Read), and
// main's reading (mainReading), the second only when it differs. A
// reader that unwraps a command calls readings, so none judges the first
// reading alone: a reading adds hits to main's, never takes one away.
func readings(args, reads []string) []reading {
	b, bc, bw, bd := unwrapProgramReads(args, reads)
	rs := []reading{{b, bc, bw, bd}}
	if m, mc, mw := mainReading(args); !slices.Equal(m, b) {
		rs = append(rs, reading{m, mc, mw, false})
	}
	return rs
}

// unwrapProgram takes wrappers and variable settings off the front of a
// command, so the words start with the program that really runs. A word
// it cannot place is taken as the program: the rules then see more, not
// less. container says the words run in a container (docker or kubectl
// exec); whole is false when a wrapper is still in front after
// wrapperLimit of them (the program that runs is not known); dropped says
// whether the last word it took off was an expansion-only word in the
// program's place ($CMD -rf /x): the words left may be that program's
// arguments. Readers call readings, which also gives main's reading.
func unwrapProgram(args []string) (_ []string, container, whole, dropped bool) {
	return unwrapProgramReads(args, args)
}

// readsOf is reads for args, which is all or a tail of it: the words as the
// expansion readers take them (Token.Read). A wrapper that made new words
// gives them as they are. args is found in all by the address of its
// first word: the walk's readers give back tails of the words they get,
// or new words (asArgs maps those back).
func readsOf(all, reads, args []string) []string {
	if n := len(args); n > 0 && n <= len(all) && len(reads) == len(all) && &all[len(all)-n] == &args[0] {
		return reads[len(reads)-n:]
	}
	return args
}

// unwrapProgramReads is unwrapProgram with reads, args as the expansion
// readers take them: an expansion-only word, or a program variable, is
// found in reads ("$x"rm is ${x}rm there, one name xrm in args).
func unwrapProgramReads(args, reads []string) (_ []string, container, whole, dropped bool) {
	all := args
	for n := 0; ; n++ {
		if dropped && len(args) > 0 && isAssignment(args[0]) {
			// $X of=/dev/sda: the word after an empty one runs, and is no
			// variable setting (bash read those before it)
			return args, container, true, dropped
		}
		for len(args) > 0 && isAssignment(args[0]) {
			args = args[1:]
		}
		r := readsOf(all, reads, args)
		inner, inContainer, wrapped := unwrapOne(r)
		inner = asArgs(r, args, inner)
		if !wrapped {
			return inner, container, true, dropped
		}
		if n == wrapperLimit {
			return args, container, false, dropped
		}
		dropped = len(r) > 1 && expansionOnly(r[0])
		args, container = inner, container || inContainer
	}
}

// asArgs is inner, which unwrapOne gave back for r (the reads of args), in
// the shell's words: the same tail of args where inner is a tail of r, and
// where it is r's tail behind a program name unwrapOne put in front ($GIT
// is git, in a new slice).
func asArgs(r, args, inner []string) []string {
	tail := func(w []string) bool { return len(w) > 0 && len(w) <= len(r) && &w[0] == &r[len(r)-len(w)] }
	switch {
	case tail(inner):
		return args[len(args)-len(inner):]
	case len(inner) > 1 && len(inner)-1 <= len(r) && slices.Equal(inner[1:], r[len(r)-len(inner)+1:]):
		return append([]string{inner[0]}, args[len(args)-len(inner)+1:]...)
	case len(inner) > 1 && inner[len(inner)-1] == xargsInput && len(inner)-1 <= len(r) && slices.Equal(inner[:len(inner)-1], r[len(r)-len(inner)+1:]):
		return append(slices.Clone(args[len(args)-len(inner)+1:]), xargsInput) // xargs' words, and its input
	}
	return inner
}

// unwrapOne takes one wrapper and the variable settings before it off the
// front of a command. wrapped is false when args (settings taken off)
// start with the program that runs, or run nothing.
func unwrapOne(args []string) (_ []string, container, wrapped bool) {
	return unwrapOneAs(args, true)
}

// mainReading is unwrap as main reads a command: no expansion-only word
// taken off, no program variable read as its program. The walk judges
// this reading too, so a reading of the branch adds hits to main's and
// never takes one away.
func mainReading(args []string) (_ []string, container, whole bool) {
	for n := 0; ; n++ {
		inner, inContainer, wrapped := unwrapOneAs(args, false)
		if !wrapped {
			return inner, container, true
		}
		if n == wrapperLimit {
			return args, container, false
		}
		args, container = inner, container || inContainer
	}
}

// unwrapOneAs is unwrapOne; with expansions false it takes no expansion
// off and reads no program variable (mainReading).
func unwrapOneAs(args []string, expansions bool) (_ []string, container, wrapped bool) {
	for len(args) > 0 && isAssignment(args[0]) {
		args = args[1:]
	}
	if len(args) == 0 {
		return nil, false, false
	}
	if expansions && len(args) > 1 && expansionOnly(args[0]) {
		if p := programVariable(args[0]); p != "" {
			return append([]string{p}, args[1:]...), false, true // $GIT rm: git's rm, not rm
		}
		return args[1:], false, true // $(true) rm: bash drops an empty word, so the next one runs
	}
	name := strings.ToLower(path.Base(args[0]))
	switch {
	case name == "command":
		rest := args[1:]
		for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			if rest[0] == "-v" || rest[0] == "-V" {
				return nil, false, false // a lookup: command -v rm runs nothing
			}
			rest = rest[1:]
		}
		return rest, false, true
	case name == "cmd" || name == "cmd.exe":
		return cmdScript(args[1:]), false, true
	case name == "docker" || name == "podman":
		inner, ok := dockerExecCommand(args[1:])
		if !ok {
			return args, false, false
		}
		return inner, true, true
	case name == "docker-compose":
		inner, ok := composeExecCommand(args[1:])
		if !ok {
			return args, false, false
		}
		return inner, true, true
	case name == "kubectl" || name == "oc":
		inner, ok := kubectlExecCommand(args[1:])
		if !ok {
			return args, false, false
		}
		return inner, true, true
	case name == "k3s" || name == "microk8s":
		if len(args) < 2 || !strings.EqualFold(args[1], "kubectl") {
			return args, false, false
		}
		return args[1:], false, true
	}
	w, ok := wrappers[name]
	if !ok || !expansions && newWrappers[name] {
		return args, false, false // main's reading: main's table
	}
	args = skipOptions(args[1:], w)
	if name == "xargs" && len(args) > 0 {
		args = append(slices.Clip(args), xargsInput) // the words xargs reads are more arguments
	}
	return args, false, true
}

// skipOptions drops a wrapper's options and its plain words before the
// command it runs.
func skipOptions(args []string, w wrapper) []string {
	for len(args) > 0 {
		a := args[0]
		switch {
		case a == "--":
			args = args[1:]
			return skipOperands(args, w.operands)
		case strings.HasPrefix(a, "--") || slices.Contains(w.long, a): // arch -arch NAME is one word
			args = args[1:]
			for _, l := range w.long {
				if a == l && len(args) > 0 {
					args = args[1:]
				}
			}
		case len(a) > 1 && a[0] == '-':
			args = args[1:]
			// -u root, -Eu root: a valued letter at the end takes the next word
			if strings.ContainsRune(w.valued, rune(a[len(a)-1])) && !gluedValue(a, w.valued) && len(args) > 0 {
				args = args[1:]
			}
		case isAssignment(a):
			args = args[1:] // env NAME=VALUE
		default:
			return skipOperands(args, w.operands)
		}
	}
	return nil
}

// gluedValue: an earlier letter of a short group takes the rest as its
// value (-uroot, -n10), so the last letter is part of that value.
func gluedValue(group, valued string) bool {
	return strings.ContainsAny(group[1:len(group)-1], valued)
}

func skipOperands(args []string, n int) []string {
	if len(args) < n {
		return nil
	}
	return args[n:]
}

func isAssignment(w string) bool {
	k, _, ok := strings.Cut(w, "=")
	if !ok || k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// cmdScript: cmd /c DEL x runs the words after /c (or /k).
func cmdScript(args []string) []string {
	for i, a := range args {
		if strings.EqualFold(a, "/c") || strings.EqualFold(a, "/k") {
			return args[i+1:]
		}
	}
	return nil
}

// dockerExecCommand: docker [container] exec [OPTIONS] CONTAINER CMD, and
// docker compose exec, run the command in a container. ok is false for
// any other docker command.
func dockerExecCommand(args []string) ([]string, bool) {
	v := skipGlobal(args, dockerGlobalValued)
	if len(v) > 0 && v[0] == "container" {
		v = v[1:]
	}
	if len(v) > 0 && v[0] == "compose" {
		return composeExecCommand(v[1:])
	}
	if len(v) == 0 || v[0] != "exec" {
		return nil, false
	}
	return afterTarget(v[1:], "uwe", []string{"--user", "--workdir", "--env", "--env-file", "--detach-keys"}), true
}

func composeExecCommand(args []string) ([]string, bool) {
	s := skipGlobal(args, composeGlobalValued)
	if len(s) == 0 || s[0] != "exec" {
		return nil, false
	}
	return afterTarget(s[1:], "uwe", []string{"--user", "--workdir", "--env", "--index"}), true
}

// afterTarget drops options and the container (or service) name: what is
// left is the command run in it.
func afterTarget(args []string, valued string, long []string) []string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case strings.HasPrefix(a, "--"):
			if !strings.Contains(a, "=") && slices.Contains(long, a) {
				i++
			}
		case len(a) > 1 && a[0] == '-':
			if strings.ContainsRune(valued, rune(a[len(a)-1])) && !gluedValue(a, valued) {
				i++
			}
		default:
			return args[i+1:]
		}
	}
	return nil
}

// kubectlExecCommand: kubectl exec ... -- CMD runs CMD in a pod.
func kubectlExecCommand(args []string) ([]string, bool) {
	v := kubectlVerb(args)
	if len(v) == 0 || v[0] != "exec" {
		return nil, false
	}
	for i, a := range v {
		if a == "--" {
			return v[i+1:], true
		}
	}
	return afterTarget(v[1:], "nc", []string{"--namespace", "--container", "--context", "--kubeconfig", "--pod-running-timeout"}), true // the old form, without --
}

// kubectlGlobal are kubectl's options that take a value, also before the verb.
var kubectlGlobal = []string{"-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-s", "--server", "--as", "--token", "-l", "--selector", "-c", "--container"}

// kubectlVerb is kubectl's verb and the words after it.
func kubectlVerb(args []string) []string {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		valued := !strings.Contains(args[0], "=") && slices.Contains(kubectlGlobal, args[0])
		args = args[1:]
		if valued && len(args) > 0 {
			args = args[1:]
		}
	}
	return args
}

// DockerRun is a docker command a shell line runs.
type DockerRun struct {
	Args []string // the words after docker; docker-compose reads as compose
	Dir  string   // the folder a cd before it moved to; "" is the login folder
	// DirKnown is false when komando cannot tell the folder or the compose
	// files: a cd to a variable or ~user, a subshell, COMPOSE_ settings
	DirKnown bool
}

// DockerRuns are the docker commands in cmd, with the folder each runs
// in, so the compose files they start containers from can be read.
func DockerRuns(cmd string) []DockerRun {
	var runs []DockerRun
	cmds, _ := simpleCommands(cmd) // a line not read whole is refused by Check, which runs on the same text
	for _, c := range cmds {
		switch c.name() {
		case "docker", "podman":
			runs = append(runs, DockerRun{Args: c.args[1:], Dir: c.at.dir, DirKnown: c.at.known})
		case "docker-compose":
			runs = append(runs, DockerRun{Args: append([]string{"compose"}, c.args[1:]...), Dir: c.at.dir, DirKnown: c.at.known})
		}
	}
	return runs
}

// loneCR says cmd has a \r that no \n follows, before its end. The shell
// reads it as part of a word (a here-document's delimiter, a word before
// #) where the lexer sees a blank, so the line may mean something else to
// the shell. One at the very end only ends the last word.
func loneCR(cmd string) bool {
	return strings.Count(strings.TrimSuffix(cmd, "\r"), "\r") != strings.Count(cmd, "\r\n")
}

// WrapperOperands is how many plain words the wrapper name takes before
// the command it runs (timeout 30 CMD), for the guard's test of its own
// table.
func WrapperOperands(name string) int { return wrappers[name].operands }

// ValuedOptions are the options of the wrapper name that take the next
// word as a value, written as "-u" and "--unset"; nil for a program the
// policy does not read as a wrapper.
func ValuedOptions(name string) map[string]bool {
	w, ok := wrappers[name]
	if !ok {
		return nil
	}
	out := map[string]bool{}
	for _, c := range w.valued {
		out["-"+string(c)] = true
	}
	for _, l := range w.long {
		out[l] = true
	}
	return out
}
