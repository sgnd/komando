package cli

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sgnd/komando/internal/policy"
)

// wrappers run the next word as the command. The first list is the
// options that take a value (sudo -u root, timeout -s KILL): the value is
// not the command. The second is the options that take none. A wrapper
// option that is in neither list is refused: komando could not tell where
// the command starts, or what the option does (sudo -h HOST, ionice -p PID).
var wrappers = map[string][]string{
	"sudo":    {"-u", "-g", "-p", "--user", "--group", "--prompt"},
	"doas":    {"-u"},
	"env":     {"-u", "-C", "--unset", "--chdir"},
	"nice":    {"-n", "--adjustment"},
	"timeout": {"-s", "-k", "--signal", "--kill-after"},
	"ionice":  {"-c", "-n", "--class", "--classdata"},
	"stdbuf":  {"-i", "-o", "-e", "--input", "--output", "--error"},
	"xargs":   {"-I", "-L", "-n", "-P", "-d", "-E", "-s", "-a", "--max-args", "--max-lines", "--max-procs", "--delimiter", "--eof", "--max-chars", "--arg-file", "--replace"},
	"time":    {"-f", "--format"},
	"command": nil,
}

var wrapperFlags = map[string]map[string]bool{
	"sudo":    set(`-n -H --non-interactive --set-home`), // not -E: root would get the caller's PATH
	"doas":    set(`-n`),
	"env":     set(`-i -S --ignore-environment --split-string`),
	"timeout": set(`-v --preserve-status --foreground --verbose`),
	"ionice":  set(`-t --ignore`),
	"xargs":   set(`-0 -r -t -x --null --no-run-if-empty --verbose --exit`),
	"time":    set(`-p -v -o --portability --verbose --output`),
	"command": set(`-p -v -V`),
}

// wrapperOptionKnown: a is an option of the wrapper komando knows, alone,
// in a group of letters (-nE) or with its value attached (-uroot, --user=x).
func wrapperOptionKnown(name string, opts []string, a string) bool {
	flags := wrapperFlags[name]
	if n, _, _ := strings.Cut(a, "="); flags[a] || flags[n] || slices.Contains(opts, a) || slices.Contains(opts, n) {
		return true
	}
	if strings.HasPrefix(a, "--") {
		return false
	}
	for j := 1; j < len(a); j++ {
		l := "-" + string(a[j])
		if slices.Contains(opts, l) {
			return true // the rest of the word is its value
		}
		if !flags[l] {
			return false
		}
	}
	return true
}

// wrapperWords are the words a wrapper takes before its command, each
// with the form it must have: timeout DURATION CMD.
var wrapperWords = map[string][]*regexp.Regexp{
	"timeout": {regexp.MustCompile(`^([0-9]+(\.[0-9]*)?|\.[0-9]+)[smhd]?$`)},
}

// skipWrapper steps over a wrapper's options and values (sudo -u root,
// timeout 10) and returns where its command starts, -1 when there is
// nothing more to check, or why the wrapper itself changes something.
func skipWrapper(name string, opts []string, toks []policy.Token, i int, input bool, depth int) (int, string) {
	words := texts(toks)
	positional := 0
	for i < len(words) {
		a := words[i]
		if a == "--" {
			i++
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			long := strings.HasPrefix(a, "--")
			flags := ""
			if !long {
				flags = a[1:]
			}
			switch {
			case name == "command" && (a == "-v" || a == "-V"):
				return -1, "" // only says where a command is
			case (name == "sudo" || name == "doas") && (strings.ContainsAny(flags, "e") && name == "sudo" || a == "--edit"):
				return -1, "sudo -e"
			case (name == "sudo" || name == "doas") && (strings.ContainsAny(flags, "si") || a == "--shell" || a == "--login"):
				return -1, name + " " + a + " (a shell reads the command again)"
			case name == "env" && (strings.Contains(flags, "S") || strings.HasPrefix(a, "--split-string")):
				return -1, "env -S"
			case name == "time" && (strings.Contains(flags, "o") || strings.HasPrefix(a, "--output")):
				return -1, "time -o"
			}
			if !wrapperOptionKnown(name, opts, a) {
				return -1, name + " " + a + " (komando does not know this option)"
			}
			if takesValue(opts, a) {
				i++
			}
			i++
			continue
		}
		if isAssign(a) || name == "env" && strings.Contains(a, "=") { // env NAME=VALUE, sudo NAME=VALUE
			if v := envWrite(a); v != "" {
				return -1, v
			}
			i++
			continue
		}
		if forms := wrapperWords[name]; positional < len(forms) { // timeout DURATION
			if !forms[positional].MatchString(a) {
				return -1, name + " " + a + " (komando cannot tell where the command starts)"
			}
			positional++
			i++
			continue
		}
		break
	}
	if i >= len(words) {
		return -1, ""
	}
	return i, ""
}

// takesValue says whether option a takes the next word as its value, the
// way getopt reads it: in a group of letters the first one that takes a
// value ends the group (-nu root: root is -u's value; -uroot: attached).
func takesValue(opts []string, a string) bool {
	if strings.Contains(a, "=") {
		return false
	}
	if slices.Contains(opts, a) {
		return true
	}
	if strings.HasPrefix(a, "--") {
		return false
	}
	for j := 1; j < len(a); j++ {
		if slices.Contains(opts, "-"+string(a[j])) {
			return j == len(a)-1
		}
	}
	return false
}

// The guard reads these wrappers (guard_wrappers.go).

func isWrapper(w string) bool { return wrapperNames[w] }

// wrapperNames are the programs the guard reads as running the program
// after them; the policy's table must hold each (the guard's test of the
// two tables ranges over this one).
var wrapperNames = map[string]bool{"env": true, "sudo": true, "doas": true, "time": true, "nohup": true, "exec": true, "command": true,
	"nice": true, "xargs": true, "timeout": true, "setsid": true, "stdbuf": true, "chrt": true, "ionice": true, "taskset": true,
	"caffeinate": true, "busybox": true, "toybox": true, "unbuffer": true, "rtk": true, "arch": true, "sandbox-exec": true, "xcrun": true,
	"wsl": true, "wsl.exe": true, "flock": true, "chroot": true}

// wrapperValue are the wrappers' flags that take the next word as a value.
var wrapperValue = map[string]map[string]bool{
	"env": {"-u": true, "--unset": true, "-C": true, "--chdir": true, "-S": true, "--split-string": true, "-a": true, "--argv0": true,
		"-P": true, "-L": true, "-U": true},
	"sudo": {"-u": true, "-g": true, "-h": true, "-p": true, "-C": true, "-D": true, "-r": true, "-t": true, "-U": true, "-T": true, "-R": true,
		"--user": true, "--group": true, "--host": true, "--prompt": true, "--close-from": true, "--chdir": true, "--role": true,
		"--type": true, "--other-user": true, "--command-timeout": true, "--chroot": true},
	"doas": {"-u": true, "-C": true, "-a": true},
	"nice": {"-n": true, "--adjustment": true},
	"exec": {"-a": true},
	"time": {"-f": true, "-o": true, "--format": true, "--output": true},
	"xargs": {"-I": true, "-n": true, "-P": true, "-L": true, "-d": true, "-E": true, "-s": true, "-a": true, "-J": true, "-R": true, "-S": true,
		"--max-args": true, "--max-procs": true, "--delimiter": true, "--max-chars": true, "--arg-file": true, "--process-slot-var": true},
	"timeout":    {"-s": true, "--signal": true, "-k": true, "--kill-after": true},
	"stdbuf":     {"-i": true, "-o": true, "-e": true, "--input": true, "--output": true, "--error": true},
	"ionice":     {"-c": true, "-n": true, "-p": true, "-P": true, "-u": true, "--class": true, "--classdata": true, "--pid": true, "--pgid": true, "--uid": true},
	"chrt":       {"-T": true, "-P": true, "-D": true, "--sched-runtime": true, "--sched-period": true, "--sched-deadline": true},
	"caffeinate": {"-t": true, "-w": true},
	"flock":      {"-w": true, "-E": true, "--timeout": true, "--wait": true, "--conflict-exit-code": true},
	"chroot":     {"--userspec": true, "--groups": true},
	// macOS: arch -arch NAME, -e NAME=VALUE, -d NAME; sandbox-exec's
	// profile; xcrun's SDK and toolchain
	"arch":         {"-arch": true, "-e": true, "-d": true},
	"sandbox-exec": {"-f": true, "-n": true, "-p": true, "-D": true},
	"xcrun":        {"-sdk": true, "--sdk": true, "-toolchain": true, "--toolchain": true},
	// Windows: wsl.exe runs the command after its options (and --) inside
	// WSL; -e runs the next word without a shell, so it is a flag here
	"wsl":     wslValue,
	"wsl.exe": wslValue,
}

// wslValue are wsl.exe's options that take the next word as a value.
var wslValue = map[string]bool{"-d": true, "--distribution": true, "-u": true, "--user": true, "--cd": true, "--shell-type": true}

// wslFlag are wsl.exe's options that take no value.
var wslFlag = map[string]bool{"-e": true, "--exec": true, "--system": true}

// wholeWordOptions are the wrappers whose single-dash options are whole
// words (arch -arm64, xcrun -sdk NAME), not groups of letters.
var wholeWordOptions = map[string]bool{"arch": true, "xcrun": true}

// wrapperFlag are the wrappers' options that take no value. An option in
// neither table is read both ways (wrapperReadings).
var wrapperFlag = map[string]map[string]bool{
	"env": {"-i": true, "-0": true, "-v": true, "--ignore-environment": true, "--null": true, "--debug": true, "--block-signal": true,
		"--default-signal": true, "--ignore-signal": true, "--list-signal-handling": true},
	"sudo": {"-A": true, "-B": true, "-b": true, "-E": true, "-e": true, "-H": true, "-i": true, "-K": true, "-k": true, "-l": true, "-N": true,
		"-n": true, "-P": true, "-S": true, "-s": true, "-V": true, "-v": true, "--askpass": true, "--background": true, "--bell": true,
		"--edit": true, "--login": true, "--list": true, "--non-interactive": true, "--no-update": true, "--preserve-env": true,
		"--preserve-groups": true, "--remove-timestamp": true, "--reset-timestamp": true, "--set-home": true, "--shell": true,
		"--stdin": true, "--validate": true, "--version": true},
	"doas":    {"-n": true, "-s": true, "-L": true},
	"exec":    {"-c": true, "-l": true},
	"command": {"-p": true, "-v": true, "-V": true},
	"time":    {"-p": true, "-l": true, "-v": true, "-a": true, "-q": true, "-h": true, "--portability": true, "--verbose": true, "--append": true, "--quiet": true},
	"xargs": {"-0": true, "-r": true, "-t": true, "-p": true, "-x": true, "-o": true, "-e": true, "-i": true, "-l": true, "--null": true,
		"--no-run-if-empty": true, "--verbose": true, "--interactive": true, "--exit": true, "--open-tty": true, "--replace": true,
		"--max-lines": true, "--eof": true},
	"timeout":    {"-v": true, "-f": true, "-p": true, "--foreground": true, "--preserve-status": true, "--verbose": true},
	"setsid":     {"-c": true, "-f": true, "-w": true, "--ctty": true, "--fork": true, "--wait": true},
	"caffeinate": {"-d": true, "-i": true, "-m": true, "-s": true, "-u": true},
	"arch":       {"-arm64": true, "-arm64e": true, "-x86_64": true, "-x86_64h": true, "-i386": true, "-c": true, "-32": true, "-64": true},
	"xcrun": {"-r": true, "--run": true, "-l": true, "--log": true, "-n": true, "--no-cache": true, "-k": true, "--kill-cache": true,
		"-v": true, "--verbose": true},
	"ionice":  {"-t": true, "--ignore": true},
	"taskset": {"-a": true, "-c": true, "-p": true, "--all-tasks": true, "--cpu-list": true, "--pid": true},
	"chrt": {"-a": true, "-m": true, "-p": true, "-v": true, "-b": true, "-d": true, "-f": true, "-i": true, "-o": true, "-r": true, "-R": true,
		"--all-tasks": true, "--max": true, "--pid": true, "--verbose": true, "--batch": true, "--deadline": true, "--fifo": true,
		"--idle": true, "--other": true, "--rr": true, "--reset-on-fork": true},
	"unbuffer": {"-p": true},
	"flock": {"-s": true, "-x": true, "-e": true, "-n": true, "-u": true, "-o": true, "-F": true, "-v": true, "--shared": true,
		"--exclusive": true, "--nonblock": true, "--nb": true, "--unlock": true, "--close": true, "--no-fork": true, "--verbose": true},
	"chroot":  {"--skip-chdir": true},
	"wsl":     wslFlag,
	"wsl.exe": wslFlag,
}

// wrapperPositional are the wrappers that take words before the program:
// timeout DURATION, chrt PRIORITY, taskset MASK, flock FILE, chroot DIR.
var wrapperPositional = map[string]int{"timeout": 1, "chrt": 1, "taskset": 1, "flock": 1, "chroot": 1}

// scriptOption are programs that run the text of their -c (or --command)
// option as a shell line, and parallel, which runs its command with each
// ::: value as one.
var scriptOption = map[string]bool{"script": true, "su": true, "runuser": true, "flock": true, "parallel": true}

// commandScript is the shell line base ARGS runs: watch's words after its
// options, the -c text of a scriptOption program, or the command BSD's
// script FILE COMMAND runs; "" when there is none.
func commandScript(base string, args []string) string {
	if base == "script" && !slices.ContainsFunc(args, func(a string) bool { return a == "-c" || strings.HasPrefix(a, "--command") }) {
		for i, a := range args {
			if !strings.HasPrefix(a, "-") {
				if i+1 < len(args) {
					return findCommandLine(args[i+1:], "{}")
				}
				return ""
			}
		}
		return ""
	}
	if base == "parallel" {
		return parallelLines(args)
	}
	if base == "watch" {
		for i := 0; i < len(args); i++ {
			switch a := args[i]; {
			case a == "-n" || a == "--interval" || a == "-q" || a == "--equexit":
				i++
			case a == "--":
				return strings.Join(args[i+1:], " ")
			case !strings.HasPrefix(a, "-"):
				return strings.Join(args[i:], " ")
			}
		}
		return ""
	}
	for i, a := range args {
		if (a == "-c" || a == "--command") && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(a, "--command="); ok {
			return v
		}
	}
	return ""
}

// parallelLines are the shell lines GNU parallel ARGS runs, one per line
// break: its command with the ::: values, read from each word before the
// first ::: that is no option (an option's value may stand in front), and
// with no command, the values themselves. A value goes in place of each
// replacement string ({}, {.}, {/}, {1}: the group's value), else after the
// command, quoted as parallel quotes it. Past maxValues ways to take one
// value of each group the line is refused before (checkParallelValues).
func parallelLines(args []string) string {
	k := slices.IndexFunc(args, isParallelGroup)
	if k < 0 {
		return "" // the values come from the input (checkFedPrograms)
	}
	var groups [][]string
	for _, a := range args[k:] {
		if isParallelGroup(a) {
			groups = append(groups, nil)
		} else {
			groups[len(groups)-1] = append(groups[len(groups)-1], a)
		}
	}
	tails := [][]string{nil}
	for _, g := range groups {
		var next [][]string
		for _, t := range tails {
			for _, v := range g {
				next = append(next, append(slices.Clone(t), v))
			}
		}
		tails = next
		if len(tails) > maxValues {
			return "" // refused by checkParallelValues
		}
	}
	var lines []string
	for j := 0; j <= k; j++ {
		if j < k && strings.HasPrefix(args[j], "-") {
			continue
		}
		for _, t := range tails {
			lines = append(lines, parallelLine(args[j:k], t))
		}
	}
	return strings.Join(lines, "\n")
}

// checkParallelValues refuses GNU parallel ARGS when its ::: groups give
// more than maxValues ways to take one value of each: the guard reads
// them all or not at all.
func checkParallelValues(base string, args []string) guardDecision {
	k := slices.IndexFunc(args, isParallelGroup)
	if base != "parallel" || k < 0 {
		return allow()
	}
	total, n := 1, 0
	for _, a := range args[k+1:] {
		if isParallelGroup(a) {
			total, n = min(total*max(n, 1), maxValues+1), 0
		} else {
			n++
		}
	}
	if min(total*max(n, 1), maxValues+1) > maxValues {
		return plainFormDeny(fmt.Sprintf("parallel's ::: values give more than %d commands to read", maxValues), "run fewer values at a time")
	}
	return allow()
}

// parallelReplace is a replacement string of parallel: {}, {.}, {/}, {//},
// {/.}, {#}, {%}, {1}, {1.} and the like.
var parallelReplace = regexp.MustCompile(`\{[0-9]*[./#%+]*\}`)

// parallelLine is the line parallel runs for the command cmd and one value
// of each group, values (cmd empty: the values are the command).
func parallelLine(cmd, values []string) string {
	if len(cmd) == 0 {
		return strings.Join(values, " ")
	}
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = quoteWord(v)
	}
	line, placed := strings.Join(cmd, " "), false
	line = parallelReplace.ReplaceAllStringFunc(line, func(m string) string {
		placed = true
		if n, err := strconv.Atoi(strings.Trim(m, "{}./#%+")); err == nil && n >= 1 && n <= len(quoted) {
			return quoted[n-1]
		}
		return strings.Join(quoted, " ")
	})
	if placed {
		return line
	}
	return line + " " + strings.Join(quoted, " ")
}

// checkParallelOptions refuses parallel's options that take its values
// from a file or name other replacement strings or group marks: the guard
// cannot read what runs then. -a, -i and -I count among the options in
// front of the command only (grep -i is grep's).
func checkParallelOptions(args []string) guardDecision {
	front := true
	for i := 0; i < len(args) && !isParallelGroup(args[i]); i++ {
		a := args[i]
		name, _, _ := strings.Cut(a, "=")
		switch {
		case !strings.HasPrefix(a, "-"):
			front = false
		case front && (a == "-j" || a == "-P" || a == "-n" || a == "-N" || a == "-S" || name == "--jobs") && !strings.Contains(a, "="):
			i++
		}
		if parallelUnread[name] || front && (strings.HasPrefix(a, "-a") || strings.HasPrefix(a, "-i") || strings.HasPrefix(a, "-I")) {
			return deny(fedUnreadWhy, "parallel")
		}
	}
	if slices.ContainsFunc(args, func(a string) bool { return a == "::::" || a == "::::+" }) {
		return deny(fedUnreadWhy, "parallel")
	}
	return allow()
}

// parallelUnread are parallel's long options that take values from a file
// or change the replacement strings or the ::: marks.
var parallelUnread = map[string]bool{"--arg-file": true, "--rpl": true, "--replace": true, "--arg-sep": true, "--arg-file-sep": true,
	"--extensionreplace": true, "--er": true, "--basenamereplace": true, "--bnr": true, "--dirnamereplace": true, "--dnr": true,
	"--basenameextensionreplace": true, "--bner": true, "--seqreplace": true, "--plus": true}

func isParallelGroup(w string) bool { return w == ":::" || w == "::::" || w == ":::+" || w == "::::+" }

// checkFedPrograms reads the values xargs and parallel (segs[k], cut by
// ends) give the program they run when the line shows them: the words
// echo or printf write into the pipe, split as xargs splits them, and put
// in place of a replacement string. Values the guard cannot read (a file
// of values, a redirect, a program between echo and xargs, a printf
// format it does not know) are refused; xargs fed by another program is
// read as before (checkSimple).
func checkFedPrograms(cl *call, segs []string, ends []byte, k int, vars lineVars, home, cwd string, depth int) guardDecision {
	if k >= len(segs) || strings.TrimSpace(segs[k]) == "" {
		return allow()
	}
	words := shellWords(dropRedirects(literalMarks(segs[k], true)))
	r := readWrappers(words, nil)
	if r.at < 0 || r.at >= len(words) {
		return allow()
	}
	xi, par := slices.IndexFunc(words[:r.at], isXargs), filepath.Base(words[r.at]) == "parallel"
	if xi < 0 && !par {
		return allow()
	}
	fed, args := "xargs", words[xi+1:r.at]
	// a file or redirect of names given to a program that only prints them
	// (xargs -a FILE echo) is no read
	unread := func() bool {
		b := filepath.Base(words[r.at])
		return b != "echo" && b != "printf" && b != "komando"
	}
	why := fedUnreadWhy
	if cwd == lostDir {
		why = fedLostWhy
	}
	if xi < 0 {
		fed, args = "parallel", words[r.at+1:]
		if d := checkParallelOptions(args); d.Deny || slices.ContainsFunc(args, isParallelGroup) {
			return d // the ::: values: checkProgram reads them (commandScript)
		}
	} else if unread() && slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-a") || strings.HasPrefix(a, "--arg-file") }) {
		return deny(why, fed)
	}
	if (fed == "parallel" || unread()) && inputRedirect(segs[k]) {
		return deny(why, fed)
	}
	text, state := pipedText(segs, ends, k)
	switch {
	case state == pipeUnread || state != pipeEcho && fed == "parallel":
		return deny(fedUnreadWhy, fed)
	case state != pipeEcho:
		return allow()
	case depth >= guardDepth:
		return tooDeep()
	case len(strings.Fields(text)) > maxValues && fed == "parallel":
		return plainFormDeny(fmt.Sprintf("parallel's ::: values give more than %d commands to read", maxValues), "run fewer values at a time")
	case len(strings.Fields(text)) > maxValues:
		return plainFormDeny(fmt.Sprintf("%s is fed more than %d values to read", fed, maxValues), "feed fewer values at a time")
	}
	var lines []string
	if fed == "parallel" {
		values := append(slices.Clone(args), ":::")
		values = append(values, strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == 0 })...)
		if d := checkParallelValues("parallel", values); d.Deny {
			return d
		}
		lines = strings.Split(parallelLines(values), "\n")
	} else {
		lines = xargsLines(words[r.at:], args, text)
	}
	for _, l := range lines {
		if d := checkShellIn(cl, l, home, cwd, depth+1, vars); d.Deny {
			return d
		}
	}
	return allow()
}

// fedUnreadWhy is the refusal for values xargs or parallel get from where
// the guard cannot read them.
const fedUnreadWhy = "%s gives its program values from a file, a redirect or a program komando's guard cannot read before the line runs; name the values on the line"

// fedLostWhy is fedUnreadWhy where a cd made the folder unknown.
const fedLostWhy = "%s gives its program values from a file or a redirect read in the folder a cd on this line moved to, which komando's guard cannot know before the line runs; name the values on the line"

// xargsLines are the shell lines xargs with the options opts runs with
// cmd and the names in text: one line with every name after cmd, or, with
// a replacement string (-I R, -i, --replace, -J R), one line per input
// line with it put in place.
func xargsLines(cmd, opts []string, text string) []string {
	repl := ""
	for i, o := range opts {
		switch {
		case (o == "-I" || o == "-J") && i+1 < len(opts):
			repl = opts[i+1]
		case strings.HasPrefix(o, "-I") || strings.HasPrefix(o, "-J"):
			repl = o[2:]
		case o == "-i" || o == "--replace":
			repl = "{}"
		case strings.HasPrefix(o, "-i"):
			repl = o[2:]
		case strings.HasPrefix(o, "--replace="):
			repl = strings.TrimPrefix(o, "--replace=")
		}
	}
	quoted := func(ws []string) string {
		out := make([]string, len(ws))
		for i, w := range ws {
			out[i] = quoteWord(w)
		}
		return strings.Join(out, " ")
	}
	names := xargsFields(text)
	if slices.ContainsFunc(opts, func(o string) bool {
		return o == "-0" || o == "--null" || strings.HasPrefix(o, "-d") || strings.HasPrefix(o, "--delimiter")
	}) {
		names = append(names, strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == 0 })...)
	}
	if repl == "" {
		return []string{quoted(append(slices.Clone(cmd), names...))}
	}
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		for _, n := range append(xargsFields(line), strings.Join(xargsFields(line), " ")) {
			w := slices.Clone(cmd)
			for i := range w {
				w[i] = strings.ReplaceAll(w[i], repl, n)
			}
			lines = append(lines, quoted(w))
		}
	}
	return lines
}

// xargsFields splits text as xargs reads its input: at blanks and line
// breaks, with '...', "..." and a backslash quoting.
func xargsFields(text string) []string {
	var out []string
	var b strings.Builder
	var q rune
	in := false
	rs := []rune(text)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case q != 0 && c == q:
			q = 0
		case q != 0:
			b.WriteRune(c)
		case c == '\\' && i+1 < len(rs):
			i++
			b.WriteRune(rs[i])
			in = true
		case c == '\'' || c == '"':
			q, in = c, true
		case c == ' ' || c == '\t' || c == '\n':
			if in {
				out, in = append(out, b.String()), false
				b.Reset()
			}
		default:
			b.WriteRune(c)
			in = true
		}
	}
	if in {
		out = append(out, b.String())
	}
	return out
}

// quoteWord writes w, a word as the shell gave it, as one word of a new
// line that the shell reads the same way: a leading ~ still the home, a
// $ still a value, a mark (literalMarks) as text.
func quoteWord(w string) string {
	switch {
	case strings.ContainsAny(w, literalTilde+literalDollar):
		return shellQuote(unmark(w))
	case strings.Contains(w, "$"):
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`").Replace(w) + `"`
	case strings.HasPrefix(w, "~"):
		head, rest, cut := strings.Cut(w, "/")
		if !plainShellWord.MatchString("x" + head[1:]) {
			return shellQuote(w)
		}
		if !cut {
			return head
		}
		return head + "/" + shellQuote(rest)
	}
	return shellQuote(w)
}

// pipe states of pipedText.
const (
	pipeNone   = iota // no pipe, or another program writes it
	pipeEcho          // echo or printf writes it: the text is known
	pipeUnread        // echo or printf write into it through another program, or printf's format is not read
)

// pipedText is the text echo or printf write into the pipe that feeds
// segs[k], and how the guard knows it.
func pipedText(segs []string, ends []byte, k int) (string, int) {
	if k == 0 || k > len(ends) || ends[k-1] != '|' || strings.TrimSpace(segs[k-1]) == "" {
		return "", pipeNone
	}
	writer := func(seg string) (string, []string) {
		prog, args := program(shellWords(dropRedirects(literalMarks(seg, true))))
		return filepath.Base(prog), args
	}
	switch base, args := writer(segs[k-1]); base {
	case "echo":
		for len(args) > 0 && (args[0] == "-n" || args[0] == "-e" || args[0] == "-E") {
			args = args[1:]
		}
		if text, ok := printfEscapes(strings.Join(args, " ")); ok {
			return text, pipeEcho
		}
		return "", pipeUnread
	case "printf":
		if text, ok := printfText(args); ok {
			return text, pipeEcho
		}
		return "", pipeUnread
	}
	for j := k - 1; j > 0 && j <= len(ends) && ends[j-1] == '|' && strings.TrimSpace(segs[j-1]) != ""; j-- {
		if b, _ := writer(segs[j-1]); b == "echo" || b == "printf" {
			return "", pipeUnread
		}
	}
	return "", pipeNone
}

// printfText is what printf FORMAT ARGS writes when FORMAT holds only
// text, escapes, %s, %b and %%: the format again for the args left.
func printfText(args []string) (string, bool) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", false
	}
	format, rest := args[0], args[1:]
	var b strings.Builder
	for {
		used := false
		for i := 0; i < len(format); i++ {
			if format[i] != '%' {
				b.WriteByte(format[i])
				continue
			}
			if i+1 >= len(format) {
				return "", false
			}
			i++
			switch format[i] {
			case '%':
				b.WriteByte('%')
			case 's', 'b':
				if len(rest) > 0 {
					b.WriteString(rest[0])
					rest = rest[1:]
				}
				used = true
			default:
				return "", false
			}
		}
		if !used || len(rest) == 0 {
			return printfEscapes(b.String())
		}
	}
}

// printfEscapes is s with the escapes echo -e and printf read: \n, \t,
// \0 and \\; false for any other escape (\x2e, \056, \e), whose text
// the guard does not work out.
func printfEscapes(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			return "", false
		}
		i++
		switch c := s[i]; {
		case c == 'n':
			b.WriteByte('\n')
		case c == 't':
			b.WriteByte('\t')
		case c == '\\':
			b.WriteByte('\\')
		case c == '0' && (i+1 >= len(s) || s[i+1] < '0' || s[i+1] > '7'):
			b.WriteByte(0)
		default:
			return "", false
		}
	}
	return b.String(), true
}

// inputRedirect says whether seg reads its input from a redirect (<, <<,
// <<<, <(...)) outside quotes.
func inputRedirect(seg string) bool {
	var q byte
	for i := 0; i < len(seg); i++ {
		switch c := seg[i]; {
		case q != 0 && c == q:
			q = 0
		case q == '\'':
		case c == '\\':
			i++
		case q != 0:
		case c == '\'' || c == '"':
			q = c
		case c == '<':
			return true
		}
	}
	return false
}
