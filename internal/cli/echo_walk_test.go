package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// walkRun runs one command line as the program does, in each format, and
// returns everything the run could show: the output and what komando wrote
// to stderr, which hold the whole error (message, hint, suggestion, details).
func walkRun(t *testing.T, args []string, formats ...string) (string, int) {
	t.Helper()
	savedW, savedErr, savedIn := tcl.out.W, tcl.out.Err, tcl.stdin
	tcl.stdin = eofReader{} // a command that reads a piped text finds none
	defer func() { tcl.out.W, tcl.out.Err, tcl.stdin = savedW, savedErr, savedIn }()
	var text strings.Builder
	code := 0
	for i, format := range formats {
		var buf, errBuf bytes.Buffer
		tcl.out.W, tcl.out.Err = &buf, &errBuf
		c := executeArgs(append([]string{"-o", format}, args...))
		if i == 0 {
			code = c // the second run meets what the first made
		}
		text.WriteString(buf.String() + errBuf.String())
	}
	return text.String(), code
}

// echoWalkSkipped are the top commands the walk does not run: they reach the
// network or change this computer's own files without a target to name.
var echoWalkSkipped = map[string]bool{"update": true, "doctor": true, "login": true, "logout": true, "completion": true, "agent": true}

// echoWalkLeaves are the commands the walk runs: every visible command, a group
// too (a word that is no command of it), that is not one whose argument is a
// secret on purpose.
func echoWalkLeaves(root *cobra.Command) []*cobra.Command {
	var res []*cobra.Command
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, s := range c.Commands() {
			walk(s)
		}
		id := strings.ReplaceAll(strings.TrimPrefix(c.CommandPath(), "komando "), " ", ".")
		if !c.Hidden && !secretValueLeaves[id] && c != root && !echoWalkSkipped[strings.Fields(c.CommandPath())[1]] {
			res = append(res, c)
		}
	}
	walk(root)
	return res
}

// walkPositionals fills the usage words of c with word; "--" keeps its place
// and what follows it is a plain word.
func walkPositionals(c *cobra.Command, word string, optional bool) []string {
	var res []string
	words := strings.Fields(c.Use)
	if len(words) > 1 {
		words = words[1:]
	} else {
		words = nil
	}
	rest := false
	for _, w := range words {
		switch {
		case w == "--":
			res = append(res, "--")
			rest = true
		case rest:
			res = append(res, "x")
		case strings.HasPrefix(w, "["):
			if optional {
				res = append(res, word)
			}
		default:
			res = append(res, word)
		}
	}
	return res
}

// walkStringFlags are the flags of c that take text, except the ones the
// harness itself depends on.
func walkStringFlags(c *cobra.Command) []string {
	var res []string
	add := func(f *pflag.Flag) {
		switch f.Value.Type() {
		case "string", "stringSlice", "stringArray":
			switch f.Name {
			case "output", "home", "config", "help":
				return
			}
			res = append(res, f.Name)
		}
	}
	c.NonInheritedFlags().VisitAll(add)
	c.InheritedFlags().VisitAll(add)
	return res
}

// echoWalkStores are the commands whose first argument is a text to keep, which
// the command shows back when it succeeds.
var echoWalkStores = map[string]bool{"policy create": true}

// echoWalkMarkers are the shapes of a password typed with a login name: with
// the tokens that must come back in no answer. The password may hold an @, a
// space or a slash, and the login name may be empty. The last is a conn URL
// with a login name and a token in its query, typed where a name goes: an
// error names it by its scheme and hosts only.
var echoWalkMarkers = []struct {
	text   string
	tokens []string
}{
	{"deploy:" + pwTok + "@10.0.0.5", []string{pwTok}},
	{"redis://:" + pwTok + "@c:6379", []string{pwTok}},
	{"deploy:" + pwTok + " tokB92@h", []string{pwTok, "tokB92"}},
	{"deploy:" + pwTok + "@tokC93@h", []string{pwTok, "tokC93"}},
	{"postgres://usrW4X@db/a?sig=tokD94", []string{"usrW4X", "tokD94"}},
}

// echoWalkGlued is a password glued to -p, the mysql habit, given to a command
// that has no -p: the flag parser's error names the letter, not the word.
const echoWalkGlued = "tokE95"

// A password typed where a server, a conn, a name, a flag value or a
// misspelled flag is expected comes back in no output, no error (message,
// hint, suggestion, details) and no audit line. The walk runs every command
// of the tree, groups and the ssh-gate included, each in a home of its own:
// with a marker password (echoWalkMarkers) in the first argument (the target
// or the name), with the first marker also beside a misspelled flag and in every
// argument, and with it in every text flag one at a time (each flag once for
// each top command, as a flag is read by the code its top command shares). A
// run that fails is checked in every case; a run that succeeds only when the
// marker stood where a target or a name goes, because a command may keep and
// show a text it was given to store.
func TestEveryCommandKeepsAPasswordOutOfEveryAnswer(t *testing.T) {
	type run struct {
		args   []string
		tokens []string
		target bool // the marker stands in the first argument only
		text   bool // also run with -o text
	}
	runs := 0
	seenFlag := map[string]bool{}
	for _, c := range echoWalkLeaves(newRoot(tcl)) {
		path := strings.Fields(c.CommandPath())[1:]
		with := func(rest ...string) []string { return append(append([]string{}, path...), rest...) }
		var lines []run
		for _, m := range echoWalkMarkers {
			first := walkPositionals(c, "x", true)
			if len(first) == 0 || first[0] == "--" {
				first = append([]string{m.text}, first...) // a group: a word that is no command of it
			} else {
				first[0] = m.text
			}
			lines = append(lines, run{with(first...), m.tokens, true, m.text == echoWalkMarkers[0].text})
			if m.text == echoWalkMarkers[0].text { // the other shapes are tried in the first argument only
				lines = append(lines, run{with(append(append([]string{}, first...), "--grup", "x")...), m.tokens, false, true})
				if c.Flags().ShorthandLookup("p") == nil {
					lines = append(lines, run{with(append(append([]string{}, first...), "-p"+echoWalkGlued)...), []string{echoWalkGlued}, false, true})
				}
			}
		}
		// the pair and the URL in every argument and in every text flag
		for _, m := range []struct {
			text   string
			tokens []string
		}{echoWalkMarkers[0], echoWalkMarkers[len(echoWalkMarkers)-1]} {
			lines = append(lines, run{with(walkPositionals(c, m.text, true)...), m.tokens, false, false})
			for _, f := range walkStringFlags(c) {
				if key := path[0] + " " + f + " " + m.text; !seenFlag[key] {
					seenFlag[key] = true
					lines = append(lines, run{with(append(walkPositionals(c, "x", false), "--"+f+"="+m.text)...), m.tokens, false, false})
				}
			}
		}
		// a flag that takes no value, given one (--ask-password=SECRET)
		c.Flags().VisitAll(func(f *pflag.Flag) {
			if key := path[0] + " " + f.Name + " bool"; f.Value.Type() == "bool" && f.Name != "help" && !seenFlag[key] {
				seenFlag[key] = true
				lines = append(lines, run{with(append(walkPositionals(c, "x", false), "--"+f.Name+"="+echoWalkGlued)...), []string{echoWalkGlued}, false, false})
			}
		})
		t.Run(strings.Join(path, " "), func(t *testing.T) {
			t.Chdir(t.TempDir()) // a flag that names a file may make one
			invHome(t)
			for _, r := range lines {
				before := len(auditText(t))
				formats := []string{"json"}
				if r.text {
					formats = append(formats, "text")
				}
				got, code := walkRun(t, r.args, formats...)
				runs++
				if code == 0 && (!r.target || echoWalkStores[strings.Join(path, " ")]) {
					continue
				}
				log := auditText(t)
				for _, tok := range r.tokens {
					if strings.Contains(got, tok) {
						t.Errorf("%v: %q is in the answer: %.300s", r.args, tok, got)
					}
					if strings.Contains(log[min(before, len(log)):], tok) {
						t.Errorf("%v: the audit log holds %q", r.args, tok)
					}
				}
			}
		})
	}
	if runs < 1500 {
		t.Errorf("the walk ran only %d command lines", runs)
	}
}
