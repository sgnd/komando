package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// What the review of the interactive screen says about a line (screenTier): one
// true sentence from the rule table the run itself applies (risk.go), and from
// the saved servers where a target is protected.

// screenTier says in words what running the line does, from the rule
// table the run itself applies (riskOfLine). It is information only: the
// command's own question decides.
func screenTier(words []string) string { return screenTierIn(nil, words) }

// screenTierIn is screenTier with the saved servers and services at hand, so
// the review can name a protected target and what is asked next (st nil:
// nothing is known of the store). One true sentence, from what the line and
// the store say; where komando cannot tell, it says so.
func screenTierIn(st *store.State, words []string) string {
	text := screenTierOf(st, words)
	if asks := screenAsksSecret(words); asks != "" {
		text = strings.TrimSpace(text + " " + asks)
	}
	if code := codeEnvShown(words); len(code) > 0 {
		text = strings.TrimSpace(text + " The value of --env " + strings.Join(code, ", ") + " is shown: it decides what runs.")
	}
	return text
}

// codeEnvShown are the --env names, as komando's parser read them, whose
// values the line shows because they decide what runs (secretValueHidden).
func codeEnvShown(words []string) []string {
	c, _, _ := lineWords(words)
	if c == nil {
		return nil
	}
	f := c.Flags().Lookup("env")
	if f == nil || !f.Changed {
		return nil
	}
	sv, ok := f.Value.(pflag.SliceValue)
	if !ok {
		return nil
	}
	var code []string
	for _, v := range sv.GetSlice() {
		if k, val, ok := strings.Cut(v, "="); ok && decidesWhatRuns(k) && !strings.HasPrefix(val, "credential:") {
			code = append(code, k)
		}
	}
	return code
}

// remoteTextReview is the review of the text a server's shell gets
// (execRemoteText), as it gets it: no quoting is added, a control
// character other than a line break is written as a visible escape, and
// a text of several lines is shown as numbered lines, each marked │.
func remoteTextReview(text, target string) string {
	lines := strings.Split(text, "\n")
	if len(lines) == 1 {
		return "This runs `" + visibleControls(text) + "` on " + target + "; komando cannot tell whether that changes something."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "This runs %d lines on %s; komando cannot tell whether they change something:", len(lines), target)
	for k, l := range lines {
		fmt.Fprintf(&b, "\n  %d│ %s", k+1, visibleControls(l))
	}
	return b.String()
}

// visibleControls is s with each character that does not show (a tab, a
// carriage return, an escape, a zero-width or bidi mark) written as an
// escape (\t, \r, \xNN, \uXXXX), a typed backslash as \\, and the blanks
// of a run longer than maxSpaces as \x20, with no quotes: it reads back as
// exactly s.
func visibleControls(s string) string {
	var b strings.Builder
	run := 0
	for i, r := range s {
		if r != ' ' {
			run = 0
		} else if run == 0 {
			run = len(s[i:]) - len(strings.TrimLeft(s[i:], " "))
		}
		switch {
		case r == ' ' && run > maxSpaces:
			b.WriteString(`\x20`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == ' ' || plainRune(r):
			b.WriteRune(r)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r <= 0xffff:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			fmt.Fprintf(&b, `\U%08X`, r)
		}
	}
	return b.String()
}

// screenAsksSecret is what a line that asks a person for a secret says it
// does next: an add or edit with --ask-password or --ask-psk asks for it
// itself, hidden, at this terminal, once the screen is gone. "" for any
// other line.
func screenAsksSecret(words []string) string {
	for _, w := range screenHead(words) {
		switch w {
		case "--ask-password", "--ask-password=true":
			return "Then it asks for the password, hidden, at this terminal."
		case "--ask-psk", "--ask-psk=true":
			return "Then it asks for the pre-shared key, hidden, at this terminal."
		}
	}
	return ""
}

// screenTierOf is screenTierIn without what is asked next.
func screenTierOf(st *store.State, words []string) string {
	if cloud := screenCloudLogin(words); cloud != "" {
		return cloud
	}
	if pw := screenPasswordAdd(words); pw != "" {
		return pw
	}
	r := riskOfLine(words)
	if r.tier != tierRead {
		if read := screenWriteFlag(words); read != "" {
			return read
		}
	}
	if r.tier == tierChange || r.tier == tierProtected || r.dynamic != "" && (r.tier == tierDangerous || r.tier == tierSafety) {
		return screenWithProtected(st, words, screenTierBase(words, r))
	}
	return screenTierBase(words, r)
}

// screenPasswordAdd is the review of credential password add: it saves a
// password and asks for the value next, hidden. "" for any other line.
func screenPasswordAdd(words []string) string {
	if c, _, _ := lineWords(words); c != nil && c.CommandPath() == "komando credential password add" && !slices.Contains(words, "--dry-run") {
		return "This saves a password in komando's vault; it asks for the value next, hidden."
	}
	return ""
}

// screenWriteFlag is the review of a command that has a --write switch
// ("allow changes") when the line does not give it: without it the command
// refuses anything that would change data, so the line only reads. "" for
// any other line.
func screenWriteFlag(words []string) string {
	c, w, _ := lineWords(words)
	if c == nil || c.Flags().Lookup("write") == nil || givesFlag("write")(w) || slices.Contains(w, "--dry-run") {
		return ""
	}
	return "This only reads: without --write komando refuses anything that would change data."
}

// screenWithProtected adds to a review of a change which of the line's
// targets is protected and what is asked next: komando asks to confirm
// before it changes a protected server or service.
func screenWithProtected(st *store.State, words []string, text string) string {
	if st == nil {
		return text
	}
	_, _, pos := lineWords(words)
	var names []string
	for _, p := range pos {
		if h := st.Hosts[p]; h != nil && protectedHost(st, h) || st.Conns[p] != nil && protectedConn(st, st.Conns[p]) {
			names = append(names, p)
		}
	}
	if len(names) == 0 {
		return text
	}
	verb, who := "is", "it"
	if len(names) > 1 {
		verb, who = "are", "them"
	}
	return strings.TrimSuffix(text, ".") + "; " + strings.Join(names, ", ") + " " + verb + " protected, so komando asks you to confirm before it changes " + who + "."
}

// screenTierBase is the review text from the line's risk row alone.
func screenTierBase(words []string, r riskRow) string {
	if r.dynamic != "" && (r.tier == tierDangerous || r.tier == tierSafety) {
		return screenTierIf(words, r)
	}
	switch r.tier {
	case tierRead:
		return "This only reads: nothing changes."
	case tierChange:
		if r.dynamic == "" {
			if own := screenOwnList(words); own != "" {
				return own
			}
		}
		if remote := screenRemoteRun(words); remote != "" {
			return remote
		}
		return "This changes something."
	case tierProtected:
		return "This changes something; a protected target asks you first."
	case tierDangerous:
		if r.what != "" {
			return "This " + r.what + ". It cannot be undone."
		}
		return "This cannot be undone."
	case tierSafety:
		return "This weakens komando's own safety checks."
	}
	return "Only a person at a terminal can run this."
}

// screenCloudLogin says what a cloud login or logout does before it runs:
// the sign-in opens the browser to confirm a code, the logout ends the login
// it names. Both are for a person at a terminal. "" for any other line.
func screenCloudLogin(words []string) string {
	c, w, _ := lineWords(words)
	if c == nil {
		return ""
	}
	switch c.CommandPath() {
	case "komando login aws":
		if slices.Contains(w, "--dry-run") {
			return "Only names the AWS sign-in page: nothing is signed in. A person at a terminal runs the real login."
		}
		return "Signs you in to AWS: it opens your browser to confirm the code it shows. Only a person at a terminal can run this."
	case "komando logout aws":
		return "Ends the AWS login on this computer (the sign-in page is not opened); komando login aws is needed again. Only a person at a terminal can run this."
	}
	return ""
}

// screenTierIf is the words for a tier that holds only when the command
// finds something as it runs (the row's dynamic condition): what it does
// otherwise, then the condition and what komando does then.
func screenTierIf(words []string, r riskRow) string {
	base := "This changes something."
	c, w, _ := lineWords(words)
	if c != nil {
		if k, ok := kindOf(c); ok && k.Kind == kindRead {
			base = "This reads."
		}
	}
	if remote := screenRemoteRun(words); remote != "" && base != "This reads." {
		base = remote
	}
	// a condition on a flag the line does not give cannot hold
	if flag, ok := strings.CutPrefix(strings.Fields(r.dynamic)[0], "--"); ok && !givesOption(flag)(w) {
		if own := screenOwnList(words); own != "" && base == "This changes something." {
			return own
		}
		return base
	}
	worse := "it cannot be undone, and komando asks you first."
	if r.tier == tierSafety {
		worse = "it weakens komando's own safety checks, and komando asks you first."
	}
	return base + " If " + r.dynamic + ", " + worse
}

// screenRemoteRun is the review of a line that runs a command the person
// typed after -- on a server or a service (exec, raw): komando cannot know
// whether that command changes something, so it says what runs where and
// that. "" for any other line. Nothing of the command is hidden: a
// server's text as exec sends it (execRemoteText, with exec's note on the
// words), a pod's words as it gets them (out.ArgvLine).
func screenRemoteRun(words []string) string {
	c, _, pos := lineWords(words)
	if c == nil || len(pos) == 0 || c.Name() != "exec" && c.Name() != "raw" {
		return ""
	}
	// the command starts where the parser says: a -- that is a flag's
	// value (--stdin-file --) is not the start
	d := c.Flags().ArgsLenAtDash()
	if d < 0 || d >= len(c.Flags().Args()) {
		return ""
	}
	remote := c.Flags().Args()[d:]
	switch {
	case strings.Contains(" "+c.CommandPath()+" ", " cluster "):
		// a pod's or a cluster's command runs as these words
		return "This runs `" + remoteLineShown(remote, out.ArgvLine) + "` on " + pos[0] + "; komando cannot tell whether that changes something."
	case c.Name() == "exec" && strings.HasPrefix(c.CommandPath(), "komando host "):
		return hostExecReview(pos[0], remote)
	}
	return remoteTextReview(strings.Join(remote, " "), pos[0]) // the words as the service gets them
}

// hostExecReview is the review of host ssh exec and host winrm exec: the
// text the server's shell gets, decided as exec decides it, and exec's
// note on the words; or why exec refuses the target or the words.
func hostExecReview(target string, remote []string) string {
	line, windows, err := execRemoteText(quietCall(), target, remote)
	if err == nil {
		err = tildeWords(remote, windows)
	}
	if err != nil {
		why := err.Error()
		if e, ok := err.(*out.Error); ok {
			why = e.Message + "; " + e.Hint
		}
		return "komando refuses this: " + why + "."
	}
	return remoteTextReview(line, target) + reviewNote(wordsNote(remote, windows), strings.Contains(line, "\n"))
}

// quietCall is a call that prints nothing, for a line komando reads
// outside a run (a review, a stored question): it resolves a target as the
// run will.
func quietCall() *call {
	return &call{args: []string{"komando"}, out: &out.Printer{W: io.Discard, Err: io.Discard}}
}

// reviewNote is exec's note on the words as a sentence after the review:
// on a line of its own after a review of numbered lines, so it never
// reads as part of the last one. "" for no note.
func reviewNote(note string, lines bool) string {
	if note == "" {
		return ""
	}
	sep := " "
	if lines {
		sep = "\n"
	}
	return sep + strings.ToUpper(note[:1]) + note[1:] + "."
}
