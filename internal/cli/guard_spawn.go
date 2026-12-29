package cli

import (
	"bufio"
	"cmp"
	"crypto/hmac"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// komando's background commands (vpn serve, tunnel serve, login-holder)
// hold a VPN, a tunnel or a login for the command that started them,
// which already ran every check (a person for an --mfa VPN or a login, a
// protected server's yes) and wrote the audit record. Run by hand they
// would skip all of that: an AI agent would get a SOCKS port into a VPN
// `vpn up` refuses it, with no record. So each runs only with a ticket its
// parent sends first on its stdin: a random nonce, the time, and an HMAC
// of both and of the child's whole command line (flags too) under a key
// made from the store's master key. Only a process that can open the
// store makes one, and a ticket starts only the command it was made for.
// The nonce is also a file in komando's home that the child removes, so a
// ticket works once.

// ticketTTL is how long a ticket waits for its child.
const ticketTTL = 5 * time.Minute

// ticketLine is the ticket for the child whose words after the program are
// args, and leaves its nonce file.
func ticketLine(args []string) (string, error) {
	if err := store.MkdirPrivate("spawn"); err != nil {
		return "", err
	}
	if old, err := os.ReadDir(store.Path("spawn")); err == nil {
		for _, e := range old { // tickets of children that never started
			if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > ticketTTL {
				_ = os.Remove(store.Path("spawn", e.Name()))
			}
		}
	}
	nonce, now := randToken(16), strconv.FormatInt(time.Now().Unix(), 10)
	mac, err := ticketMAC(nonce, now, args)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(store.Path("spawn", nonce), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	f.Close()
	return "TICKET " + nonce + " " + now + " " + hex.EncodeToString(mac) + "\n", nil
}

// sealTicket puts the ticket for c first on its stdin. Call it last, once
// c's arguments are final (after vault.PassOnStdin).
func sealTicket(c *exec.Cmd) error {
	line, err := ticketLine(c.Args[1:])
	if err != nil {
		return err
	}
	var in io.Reader = strings.NewReader(line)
	if c.Stdin != nil {
		in = io.MultiReader(in, c.Stdin)
	}
	c.Stdin = in
	return nil
}

func ticketMAC(nonce, when string, args []string) ([]byte, error) {
	return vault.TicketMAC([]byte("komando spawn v1\x00" + nonce + "\x00" + when + "\x00" + strings.Join(args, "\x00")))
}

// readTicket reads the ticket line, which checkTicket checks once the
// child can open the store (after the vault passphrase on stdin).
func readTicket(in *bufio.Reader) string {
	line, _ := in.ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

// checkTicket checks line against this process's own command line and
// uses the ticket up. Without a good one the child stops: what, started
// by `komando parent`, was run by hand.
func checkTicket(cl *call, line, what, parent string) error {
	byHand := out.Errf(out.ExitPolicy, "NEEDS_PERSON", "run `komando "+parent+"`: it checks and records what "+what+" does",
		"%s is started by `komando %s`, not by hand", what, parent).NoFlag()
	f := strings.Fields(line)
	if len(f) != 4 || f[0] != "TICKET" || len(f[1]) != 32 || strings.Trim(f[1], "0123456789abcdef") != "" {
		return byHand
	}
	sec, err := strconv.ParseInt(f[2], 10, 64)
	if age := time.Since(time.Unix(sec, 0)); err != nil || age > ticketTTL || age < -time.Minute {
		return byHand
	}
	got, err := hex.DecodeString(f[3])
	if err != nil {
		return byHand
	}
	want, err := ticketMAC(f[1], f[2], cl.args[1:])
	if err != nil || !hmac.Equal(got, want) {
		return byHand
	}
	if os.Remove(store.Path("spawn", f[1])) != nil { // one child per ticket
		return byHand
	}
	return nil
}

// runVars are the variables whose value a shell, git or another program
// the line starts runs as a shell line. A name that ends like one of
// runSuffixes is read so too, known or not.
var runVars = map[string]bool{"PROMPT_COMMAND": true, "PS0": true, "PS1": true, "PS2": true, "PS4": true,
	"GIT_EXTERNAL_DIFF": true, "BROWSER": true, "FCEDIT": true, "LESSOPEN": true, "LESSCLOSE": true, "VISUAL": true}

// runSuffixes end the names of variables that name a program or a command.
var runSuffixes = []string{"_COMMAND", "EDITOR", "PAGER", "ASKPASS", "_PROGRAM", "_PROXY_COMMAND", "_SHELL", "_CMD"}

// codeVars are the variables that make a program load code of their own
// when it starts: the guard reads none of it, so a line may not set them.
var codeVars = map[string]bool{"LD_PRELOAD": true, "LD_AUDIT": true, "DYLD_INSERT_LIBRARIES": true, "PERL5OPT": true, "PERL5DB": true,
	"RUBYOPT": true, "PYTHONSTARTUP": true, "GIT_CONFIG_PARAMETERS": true, "GIT_CONFIG_COUNT": true}

// gitRunLeaves end the git settings whose value git runs as a shell line;
// gitRunHeads start them.
var (
	gitRunLeaves = []string{"sshcommand", "editor", "pager", "askpass", "fsmonitor", "external", "helper", "gitproxy", "program",
		"textconv", "driver", "uploadpack", "receivepack", "difffilter", "clean", "smudge", "process", "command", "cmd", "tool"}
	gitRunHeads = []string{"pager.", "filter.", "mergetool.", "difftool.", "credential."}
)

// gitFileKeys are git settings that make git read settings or hooks from
// a file: the guard reads neither.
var gitFileKeys = []string{"include.path", "core.hookspath"}

// nodeCode finds a NODE_OPTIONS value that makes node load code.
var nodeCode = regexp.MustCompile(`(^|\s)(--import|--require|-r|--loader|--experimental-loader|--eval|-e|--print|-p)(=|\s|$)`)

// runsValue says whether a variable named name gives its value to a
// program as a command (runVars, runSuffixes).
func runsValue(name string) bool {
	return runVars[name] || slices.ContainsFunc(runSuffixes, func(s string) bool { return strings.HasSuffix(name, s) })
}

// gitSetting reads a git setting KEY=VALUE: the value as a shell line to
// read, or why it is refused (a file of settings or hooks).
func gitSetting(kv string) (text string, run bool, why string) {
	name, val, _ := strings.Cut(kv, "=")
	key := strings.ToLower(name)
	switch {
	case strings.HasPrefix(key, "includeif.") || slices.ContainsFunc(gitFileKeys, func(k string) bool { return key == k }):
		return "", false, "the line gives git a settings or hooks file, which komando's guard does not read; set what you need with -c"
	case strings.HasPrefix(key, "alias."):
		return strings.TrimPrefix(val, "!"), strings.HasPrefix(val, "!"), ""
	case slices.ContainsFunc(gitRunHeads, func(h string) bool { return strings.HasPrefix(key, h) }),
		slices.ContainsFunc(gitRunLeaves, func(l string) bool { return strings.HasSuffix(key, "."+l) }):
		return strings.TrimPrefix(val, "!"), true, ""
	}
	return "", false, ""
}

// valueScripts are the texts the shell line raw gives, as the value of a
// variable (runsValue) or a git -c setting (gitSetting), to a program that
// runs them as a shell line: each is read one level deeper, as handed
// text. why is a refusal: a variable that loads code (codeVars, a
// NODE_OPTIONS that does, git's own variables for settings), a settings
// file, or settings git takes from a variable (--config-env).
func valueScripts(raw string) (texts []string, why string) {
	for _, seg := range splitShell(prepareLine(raw).text) {
		words := shellWords(dropRedirects(seg))
		prog, _ := program(words)
		git := filepath.Base(prog) == "git"
		for i, w := range words {
			if git && (strings.HasPrefix(w, "--config-env=") || w == "--config-env" && i+1 < len(words)) {
				return nil, "the line gives git settings through a variable (--config-env), which komando's guard does not read; set them with -c"
			}
			setting := ""
			switch {
			case git && i > 0 && words[i-1] == "-c":
				setting = w
			case git && len(w) > 2 && strings.HasPrefix(w, "-c"):
				setting = w[2:]
			}
			if setting != "" {
				text, run, no := gitSetting(setting)
				if no != "" {
					return nil, no
				}
				if run {
					texts = append(texts, text)
				}
				continue
			}
			name, val, ok := strings.Cut(w, "=")
			if !ok || !varName.MatchString(name) {
				continue
			}
			switch {
			case codeVars[name] || strings.HasPrefix(name, "GIT_CONFIG_KEY_") || strings.HasPrefix(name, "GIT_CONFIG_VALUE_"):
				return nil, name + " makes a program load code or settings when it starts, which komando's guard does not read; run the program without it"
			case name == "NODE_OPTIONS" && nodeCode.MatchString(val):
				return nil, "the line sets NODE_OPTIONS to load code, which komando's guard does not read; run the code as a file node is given"
			case runsValue(name):
				texts = append(texts, strings.TrimLeft(val, "|-"))
			}
		}
	}
	return texts, ""
}

// definesFunction says whether line may define a function named name: as
// the shell reads one (name ( ) or function name, blanks, quotes and \
// aside: zsh defines f from \f, 'f' and "f"), or a copy of name() or
// function name anywhere, as eval may build one there. A copy that defines
// nothing only makes the check refuse more.
func definesFunction(line, name string) bool {
	if strings.Contains(line, name+"()") || strings.Contains(line, "function "+name) {
		return true
	}
	return slices.Contains(functionNames(line), name)
}

// functionNames are the names line may define functions under, as the
// shell reads a definition (definesFunction): every word before ( ) (zsh's
// f g () defines both; a word that starts with - ends them, as in
// python3 -c 'main()'), the word after function, and NAME of a value
// BASH_FUNC_NAME%%=() {...}, which a bash the line starts takes as a
// function.
func functionNames(line string) []string {
	var out []string
	for _, m := range functionDef.FindAllStringSubmatch(line, -1) {
		for _, w := range strings.Fields(m[1] + " " + m[2]) {
			w = unquoted.Replace(w)
			if f, ok := strings.CutPrefix(w, "BASH_FUNC_"); ok {
				w = strings.TrimSuffix(f, "%%=")
			}
			out = append(out, w)
		}
	}
	return out
}

// paramsClose says whether each ${ of a real $ in s (an odd run of $
// outside quotes and not after a \) holds no blank, ;, |, &, (, ) or line
// break right after its {, and closes with a } before s ends. Otherwise
// (bash 5.3's ${ cmd; }, a ${ cut at an operator) shellWordsFlags splits s
// at its blanks as before.
func paramsClose(s string) bool {
	depth, run := 0, 0
	var q byte
	for i := 0; i < len(s); i++ {
		c, dollars := s[i], run
		run = 0
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
			}
		case c == '\\':
			i++
		case c == '\'' && depth == 0:
			q = c
		case c == '$':
			run = dollars + 1
		case c == '{' && dollars%2 == 1:
			if i+1 == len(s) || strings.IndexByte(" \t\n;|&()", s[i+1]) >= 0 {
				return false
			}
			depth++
		case c == '}' && depth > 0:
			depth--
		}
	}
	return depth == 0
}

// wrappedDeclaration refuses a declaration builtin run through builtin or
// command (after the line's own assignments, and command's options) with
// NAME=VALUE whose value is not plain text: there zsh, and bash for
// command, split the value into more names, and a name alone prints its
// variable.
func wrappedDeclaration(words []string) guardDecision {
	i, wrapped := 0, false
	for i < len(words) && assignStart.MatchString(words[i]) {
		i++
	}
	for ; i < len(words); i++ {
		w := words[i]
		switch {
		case w == "builtin" || w == "command":
			wrapped = true
			continue
		case wrapped && strings.HasPrefix(w, "-"):
			continue
		}
		break
	}
	if !wrapped || i >= len(words) || !declarationBuiltin[words[i]] {
		return allow()
	}
	for _, a := range words[i+1:] {
		if _, v, ok := strings.Cut(a, "="); ok && namedOperand.MatchString(a) && !plainPath.MatchString(v) {
			return dumpRefusal()
		}
	}
	return allow()
}

// outsideAssign is NAME=VALUE up to the end of its command; the variable
// comes from outside the line when VALUE holds a command output.
// outsideSetter is read, mapfile, readarray or printf with its words.
var (
	outsideAssign      = regexp.MustCompile(`(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\+?=([^;&|\n]*)`)
	commandOutputStart = regexp.MustCompile("\\$\\([^(]|`")
	outsideSetter      = regexp.MustCompile(`\b(read|mapfile|readarray|printf)\s+([^;&|\n]*)`)
)

// setterValued are the options of each setter that take a value, in the
// same word or the next; setterNamed those whose value is a name it sets.
var (
	setterValued = map[string]string{"read": "tudpnNiaA", "mapfile": "dnOsuCc", "readarray": "dnOsuCc", "printf": "v"}
	setterNamed  = map[string]string{"read": "aA", "printf": "v"}
)

// outsideNames are the variables line sets from outside it: from a command
// output, from input (read, mapfile, readarray) or with printf -v.
func outsideNames(line string) []string {
	var names []string
	for _, m := range outsideAssign.FindAllStringSubmatch(line, -1) {
		if commandOutputStart.MatchString(m[2]) {
			names = append(names, m[1])
		}
	}
	for _, m := range outsideSetter.FindAllStringSubmatch(line, -1) {
		prog, words, own := m[1], strings.Fields(m[2]), 0
		for i := 0; i < len(words); i++ {
			w := words[i]
			if !strings.HasPrefix(w, "-") || w == "-" {
				if prog != "printf" {
					names, own = append(names, w), own+1
				}
				continue
			}
			for k := 1; k < len(w); k++ {
				if !strings.ContainsRune(setterValued[prog], rune(w[k])) {
					continue
				}
				v := w[k+1:]
				if v == "" && i+1 < len(words) {
					i++
					v = words[i]
				}
				if strings.ContainsRune(setterNamed[prog], rune(w[k])) {
					names, own = append(names, v), own+1
				}
				break
			}
		}
		switch {
		case own > 0 || prog == "printf":
		case prog == "read":
			names = append(names, "REPLY")
		default:
			names = append(names, "MAPFILE")
		}
	}
	return names
}

// arithPlaces are the texts bash and zsh read as arithmetic: the bodies of
// (( )), $(( )) and $[ ], the words after let, a [[ ]] that compares
// numbers, [[ -v NAME[...] ]], an array subscript (${a[...]}, a[...]=), a
// substring offset (${s:...}) and the operands of an integer or float
// declaration.
var arithPlaces = regexp.MustCompile(`\(\((.*?)\)\)|\$\[(.*?)\]|\blet\s+([^;&|\n]*)|\[\[(.*?\s-(?:eq|ne|lt|gt|le|ge)\s.*?)\]\]` +
	`|\[\[\s*-v\s+\w+\[([^\]]*)\]|\$\{#?\w+\[([^\]]*)\]|\b\w+\[([^\]]*)\]\+?=|\$\{\w+:([^-=?+}][^}]*)\}` +
	`|\b(?:declare|typeset|local|readonly|export)\s+(?:-\w+\s+)*-[A-Za-z]*[iEF][A-Za-z]*\s+([^;&|\n]*)|\b(?:integer|float)\s+([^;&|\n]*)`)

// innerOutput is a command output inside such a text: its value, not a
// name in it, is what arithmetic reads.
var innerOutput = regexp.MustCompile("\\$\\([^()]*\\)|`[^`]*`")

// checkArithmeticOutside refuses a line whose arithmetic reads a variable
// the line sets from outside it (outsideNames): arithmetic reads the value
// as an expression, and an array index in it runs a command.
func checkArithmeticOutside(line string) guardDecision {
	// an empty '' stays a word: read -d '' NAME takes it as the value of -d
	text := outsideSingleQuotes(strings.ReplaceAll(line, "''", "_"))
	names := outsideNames(text)
	if len(names) == 0 {
		return allow()
	}
	// on such a line every name copied from a $ value or bound by -n may
	// hold the outside value too
	for _, m := range outsideAssign.FindAllStringSubmatch(text, -1) {
		if strings.Contains(m[2], "$") {
			names = append(names, m[1])
		}
	}
	for _, m := range nameRefDecl.FindAllStringSubmatch(text, -1) {
		names = append(names, m[1])
	}
	var bodies []string
	for _, b := range arithPlaces.FindAllStringSubmatch(text, -1) {
		bodies = append(bodies, innerOutput.ReplaceAllString(strings.Join(b[1:], " "), ""))
	}
	why := "arithmetic on this line reads $%s, which comes from a command output or input, as an expression that can run a command"
	fix := `compare it with [ "$%s" -gt 0 ] or count with expr "$%s" + 1, which read it as a number only`
	if slices.ContainsFunc(bodies, func(b string) bool { return strings.Contains(b, "${!") }) ||
		shellText.MatchString(line) && arithPlaces.MatchString(line) {
		return plainFormDeny(fmt.Sprintf(why, "{!...} or a shell's -c text"), fmt.Sprintf(fix, "NAME", "NAME"))
	}
	for _, name := range names {
		use := regexp.MustCompile(`(?:^|[^\w$-])\$?\{?` + regexp.QuoteMeta(name) + `\b`)
		for _, b := range bodies {
			if use.MatchString(b) {
				return plainFormDeny(fmt.Sprintf(why, name), fmt.Sprintf(fix, name, name))
			}
		}
	}
	return allow()
}

// nameRefDecl is a nameref declaration; shellText a shell given its line
// with -c.
var (
	nameRefDecl = regexp.MustCompile(`\b(?:declare|local|typeset)\s+(?:-\w+\s+)*-[A-Za-z]*n[A-Za-z]*\s+([A-Za-z_][A-Za-z0-9_]*)=`)
	shellText   = regexp.MustCompile(`\b(?:ba|z|k|da|fi)?sh\s+(?:-\w+\s+)*-[A-Za-z]*c\b`)
)

// driveLen is 2 when w starts with a drive letter and a separator (D:/,
// D:\), else 0.
func driveLen(w string) int {
	if len(w) > 2 && (w[0]|0x20 >= 'a' && w[0]|0x20 <= 'z') && w[1] == ':' && (w[2] == '/' || w[2] == '\\') {
		return 2
	}
	return 0
}

// pwdOutput gives the folder the output body prints when it is the
// shell's own pwd and the guard knows the folder (withPwdOutput): the
// working folder at the line's start, written as text into the word.
func pwdOutput(body string, vars lineVars) (string, bool) {
	_, redefined := vars[redefinedVar]
	dir := vars[pwdOutputKey]
	if redefined || len(dir) != 1 || !slices.Contains([]string{"pwd", "pwd -P"}, strings.TrimSpace(body)) {
		return "", false
	}
	return dir[0], true
}

// pwdOutputKey holds, in the variables outputEdits reads, the folder a pwd
// of the line prints. It is no shell name, so no line sets it.
const pwdOutputKey = "\x00pwd output"

// withPwdOutput is vars with the folder pwd prints on line, run in cwd:
// none when the guard does not know it (lostDir), when the folder holds a
// character that is not plain text inside double quotes, or when a
// command of the line may move the shell (plainPrograms).
func withPwdOutput(cl *call, line string, vars lineVars, cwd string) lineVars {
	if cwd == "" || cwd == lostDir || strings.ContainsAny(cwd, "\"$`\\!") || !plainPrograms(cl, line, cwd) {
		return vars
	}
	v := maps.Clone(vars)
	v[pwdOutputKey] = []string{cwd}
	return v
}

// plainPrograms says whether every command of line names its program as
// plain text (no quote, backslash, $ or output in that word) and none moves
// the shell or runs text as a line (cd, pushd, popd, eval, source, exec,
// builtin), its command outputs too. A line the guard cannot place word by
// word is not plain.
func plainPrograms(cl *call, line, cwd string) bool {
	var outs []textEdit // each command output is read as a line of its own
	for _, sp := range commandOutputs(line) {
		if !plainPrograms(cl, sp.body, cwd) {
			return false
		}
		outs = append(outs, textEdit{start: sp.start, end: sp.end, with: "_"})
	}
	for _, seg := range splitShell(applyEdits(line, outs)) {
		seg = dropRedirects(seg)
		words, spans := shellWords(seg), rawWordSpans(seg)
		at := readWrappers(words, nil).at
		if len(words) == 0 || at < 0 && strings.ContainsAny(seg, "\"'\\$`") {
			if len(words) == 0 {
				continue
			}
			return false
		}
		if at < 0 {
			continue // assignments only
		}
		if len(spans) != len(words) || strings.ContainsAny(seg[spans[at][0]:spans[at][1]], "\"'\\$`"+unknownOutput) ||
			shellDirCommands[filepath.Base(words[at])] || runsText[filepath.Base(words[at])] || !knownProgram(cl, words[at], cwd) {
			return false
		}
	}
	return true
}

// knownProgram says whether the program word w runs a command, never a
// folder: a shell builtin (shellBuiltins) or a file found on PATH (or at
// w, a path), and no folder of that name in cwd. With zsh's AUTO_CD,
// which a line or the user's start files can turn on in many ways, a word
// that runs no command and names a folder is a cd.
func knownProgram(cl *call, w, cwd string) bool {
	if fi, err := os.Stat(filepath.Join(cwd, w)); err == nil && fi.IsDir() {
		return false
	}
	if shellBuiltins[w] {
		return true
	}
	dirs := filepath.SplitList(cl.getenv("PATH"))
	if strings.Contains(w, "/") {
		dirs = []string{""}
	}
	for _, d := range dirs {
		if !filepath.IsAbs(d) && !(d == "" && strings.Contains(w, "/")) {
			return false // an empty or relative folder: the line can put a program there
		}
		for _, ext := range programExts(cl) {
			if fi, err := os.Stat(filepath.Join(d, w+ext)); err == nil && !fi.IsDir() && (runtime.GOOS == "windows" || fi.Mode()&0o111 != 0) {
				return filepath.IsAbs(w) || !strings.Contains(w, "/")
			}
		}
	}
	return false
}

// programExts are the endings a program name is looked up with: none on
// Unix, and on Windows none and each of PATHEXT (.EXE, .CMD and so on),
// where a program has no x bit.
func programExts(cl *call) []string {
	if runtime.GOOS != "windows" {
		return []string{""}
	}
	exts := cl.getenv("PATHEXT")
	if exts == "" {
		exts = ".COM;.EXE;.BAT;.CMD"
	}
	return append([]string{""}, strings.Split(strings.ToLower(exts), ";")...)
}

// shellBuiltins are the builtins of bash and zsh a plain line runs that
// run no text of their own and set no shell option: not trap (its text
// runs in this shell), set, let (arithmetic), time, eval, source, ., exec,
// command, builtin or fc.
var shellBuiltins = map[string]bool{"echo": true, "printf": true, "print": true, "test": true, "[": true, "[[": true, "true": true,
	"false": true, ":": true, "export": true, "local": true, "read": true, "unset": true, "shift": true, "return": true,
	"exit": true, "type": true, "which": true, "kill": true, "wait": true, "declare": true, "typeset": true,
	"pwd": true, "umask": true, "getopts": true, "hash": true, "jobs": true}

// runsText are the commands that run their words as a line.
var runsText = map[string]bool{"eval": true, "source": true, ".": true, "exec": true, "builtin": true, "command": true}

// lookupOutput is what withCommandOutput writes for a lookup's output.
var lookupOutput = regexp.MustCompile(unknownOutput + "/[^/" + unknownOutput + "]*" + unknownOutput)

// containerPrograms run containers with folders of the host; the options
// of containerGlobalValued (before the command) and containerValued take
// the next word.
var (
	containerPrograms     = map[string]bool{"docker": true, "podman": true, "nerdctl": true, "finch": true}
	containerGlobalValued = map[string]bool{"-H": true, "--host": true, "-c": true, "--context": true, "--config": true,
		"-l": true, "--log-level": true, "--tlscacert": true, "--tlscert": true, "--tlskey": true, "--connection": true, "--url": true}
	containerValued = map[string]bool{"--tag": true, "--build-arg": true, "--target": true, "--env": true, "--name": true,
		"--workdir": true, "--network": true, "--publish": true, "--user": true, "--hostname": true, "--label": true, "--entrypoint": true}
)

// expandsToNames says whether the operand a of a variable program is a word
// the shell expands into names: a variable, an output or a glob, not NAME=VALUE.
func expandsToNames(a string) bool {
	if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+") || namedOperand.MatchString(a) {
		return false
	}
	return strings.ContainsAny(a, "$`*?[{"+unknownOutput)
}

// unknownIn says whether the word w holds an unknown command output that
// is no lookup of a program's path.
func unknownIn(w string) bool {
	return strings.Contains(lookupOutput.ReplaceAllString(w, ""), unknownOutput)
}

func outputPlaceDeny(w string) guardDecision {
	return deny("%s names a place by a command's output, which komando's guard cannot know before the line runs; run the command first and name the place by its full path"+komandoValueHint, strings.ReplaceAll(w, unknownOutput, "$(...)"))
}

// checkTrapMoves refuses a trap whose text can move the shell while the
// line runs, which the guard could not follow for the commands after it.
// Whatever the signal, its text is one plain command: no ; & | newline,
// backslash, backquote, output, { or ( group, no function the line
// defines (funcs), no cd, pushd, popd, chdir and no code that runs other
// text (eval, source, ., exec, builtin, command). A trap on DEBUG, RETURN
// or ERR runs between the line's commands and is refused. A trap on a
// signal other than EXIT runs mid-line when the signal comes, and so does
// one set in a body (inBody: zsh runs a function's EXIT trap when the
// function returns): its command must be one of trapPlain. Options before
// the text (--) are skipped; the text itself is read as its own line.
func checkTrapMoves(base string, args []string, inBody bool, funcs map[string]bool) guardDecision {
	if base != "trap" {
		return allow()
	}
	for len(args) > 0 && strings.HasPrefix(args[0], "-") && args[0] != "-" {
		opt := args[0]
		args = args[1:]
		if opt == "--" {
			break
		}
	}
	if len(args) < 2 {
		return allow() // trap -p, or a text with no signal
	}
	text, refuse := args[0], deny("the trap's text can run between the line's commands and move the shell to another folder, which komando's guard cannot follow; run the commands without the trap")
	words := strings.Fields(text)
	if strings.ContainsAny(text, ";&|\n\\`{()"+unknownOutput) || trapMove.MatchString(text) || trapRunsText.MatchString(text) ||
		slices.ContainsFunc(words, func(w string) bool { return funcs[w] }) {
		return refuse
	}
	early := inBody
	for _, s := range args[1:] {
		switch n := strings.TrimPrefix(strings.ToUpper(s), "SIG"); n {
		case "DEBUG", "RETURN", "ERR":
			return refuse
		case "EXIT", "0":
		default:
			early = true
		}
	}
	if early && (len(words) > 0 && !trapPlain[words[0]]) {
		return refuse
	}
	return allow()
}

// bodyOpen finds a { } or ( ) body or a function on a line whose outputs
// are written as bare marks (not ${NAME}); functionName finds the name of
// a function the line defines.
var (
	bodyOpen     = regexp.MustCompile(`(^|[^$])[{(]|(^|\s)function\s`)
	functionName = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.:-]*)\s*\(\s*\)|function\s+([A-Za-z_][A-Za-z0-9_.:-]*)`)
)

// lineFunctions are the names of the functions line defines.
func lineFunctions(line string) map[string]bool {
	funcs := map[string]bool{}
	for _, m := range functionName.FindAllStringSubmatch(line, -1) {
		funcs[m[1]+m[2]] = true
	}
	return funcs
}

// trapMove and trapRunsText find a folder move and code that runs other
// text in a trap's text; trapPlain are the commands a signal's trap may
// start with ("" ignores the signal, - resets it).
var (
	trapMove     = regexp.MustCompile(`(^|[^A-Za-z0-9_.-])(cd|pushd|popd|chdir)([^A-Za-z0-9_.-]|$)`)
	trapRunsText = regexp.MustCompile(`(^|[;&|(\s])(eval|source|\.|exec|builtin|command)(\s|$)`)
	trapPlain    = map[string]bool{"": true, "-": true, "kill": true, "rm": true, "echo": true, "printf": true, "exit": true, "true": true, ":": true, "wait": true}
)

// programFolder says whether a program written into the folder dir may
// run as a command by its name: a folder named bin, one on PATH, or the
// folder of the program that runs the guard.
func programFolder(cl *call, dir string) bool {
	dir = filepath.Clean(filepath.FromSlash(dir))
	if filepath.Base(dir) == "bin" || dir == "~" {
		return true
	}
	for _, d := range filepath.SplitList(cl.getenv("PATH")) {
		if d != "" && sameDir(d, dir) {
			return true
		}
	}
	return guardFolder(dir)
}

// guardFolder says whether dir is the folder of the program that runs the
// guard.
func guardFolder(dir string) bool {
	exe, err := os.Executable()
	return err == nil && sameDir(filepath.Dir(exe), dir)
}

// installFolder is where a package install of base with args puts its
// programs, when that is the folder of the program that runs the guard:
// go install into GOBIN, or GOPATH/bin; a global npm, pnpm or yarn into
// its prefix's bin (npm_config_prefix); pip install --user into
// ~/.local/bin. "" otherwise: a default install elsewhere stays allowed.
func installFolder(cl *call, base string, args []string, vars lineVars, home, cwd string) string {
	env := func(name string) string {
		if vals, ok := vars[name]; ok && len(vals) == 1 {
			return vals[0]
		}
		return cl.getenv(name)
	}
	var dir string
	switch {
	case base == "go" && len(args) > 0 && args[0] == "install":
		dir = env("GOBIN")
		if dir == "" {
			dir = filepath.Join(cmp.Or(env("GOPATH"), filepath.Join(home, "go")), "bin")
		}
	case (base == "npm" || base == "pnpm" || base == "yarn") && slices.ContainsFunc(args, func(a string) bool { return a == "-g" || a == "--global" || a == "global" }):
		if p := cmp.Or(env("npm_config_prefix"), env("NPM_CONFIG_PREFIX")); p != "" {
			dir = filepath.Join(p, "bin")
		}
	case (base == "pip" || base == "pip3") && slices.Contains(args, "--user"):
		dir = filepath.Join(home, ".local", "bin")
	}
	if dir != "" && guardFolder(guardPath(cl, dir, home)) {
		return dir
	}
	return ""
}

// checkChosenNames refuses a program that writes files whose names come
// from elsewhere (the server, a repository, a package) into a folder
// where a protected name can land: the home folder, one that is or holds
// protected paths, or a program folder (programFolder). aria2c's -d (the
// working folder by default), git clone's target and git -C for a command
// that changes files, pip's --target, --prefix and --root, npm's --prefix.
func checkChosenNames(cl *call, base string, args []string, vars lineVars, home, cwd string) guardDecision {
	var dirs []string
	value := func(k int, names ...string) {
		name, val, eq := strings.Cut(args[k], "=")
		switch {
		case !slices.Contains(names, name):
		case eq:
			dirs = append(dirs, val)
		case k+1 < len(args):
			dirs = append(dirs, args[k+1])
		}
	}
	switch base {
	case "aria2c":
		dirs = append(dirs, ".")
		for k := range args {
			value(k, "-d", "--dir")
		}
	case "git":
		i := gitSubcommand(args)
		for k := range args[:i] {
			if !gitReadsOnly(args) {
				value(k, "-C")
			}
		}
		if ops := slices.DeleteFunc(slices.Clone(args[min(i+1, len(args)):]), func(a string) bool { return strings.HasPrefix(a, "-") }); i < len(args) && args[i] == "clone" && len(ops) > 1 {
			dirs = append(dirs, ops[len(ops)-1])
		}
	case "pip", "pip3", "npm", "pnpm", "yarn":
		for k := range args {
			value(k, "--target", "-t", "--prefix", "--root")
		}
	}
	if d := installFolder(cl, base, args, vars, home, cwd); d != "" {
		return deny("%s installs programs into %s, the folder of the program komando's guard runs; install them somewhere else", base, d)
	}
	for _, d := range dirs {
		vals, known := vars.expand(cl, d, home, cwd)
		if !known {
			return deny("%s writes names chosen elsewhere into %s, a folder komando's guard cannot know before the line runs; name the folder on the line", base, d)
		}
		for _, v := range vals {
			for _, p := range guardPathsAt(cl, v, home, cwd) {
				if sameDir(p, home) || touchesProtected(cl, p, home, vars) || programFolder(cl, p) {
					return deny("%s writes names chosen elsewhere into %s, where a protected name or a program can land; use a project folder instead", base, d)
				}
			}
		}
	}
	return allow()
}
