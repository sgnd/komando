package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	xterm "golang.org/x/term"

	"github.com/sgnd/komando/internal/capability"
	kitterm "github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/engine"
	"github.com/sgnd/komando/internal/interactive"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// The interactive mode (C162) is a keyboard screen for a person at a
// terminal: it only builds a command line, which then runs like a typed
// one (design note 2026-11-25). This file is its start rule; its one
// caller is interactiveStart (prompter_screen.go).

// interactiveOn is the switch of the interactive mode. It is on (the owner
// approved it on 2026-12-02): komando alone at a terminal, for a person,
// opens the screen. The gate (screenGate) is what keeps everyone else out;
// no environment variable or flag turns the mode on or off.
const interactiveOn = true

// screenGate is the start rule of the interactive mode, conditions 1 to 8
// of the design note: the switch is on, stdin, stderr (terminal) and
// stdout are terminals, the caller is a person (engine.Person: no AI
// agent, and no ssh login from a loopback address),
// promptGate lets komando ask (not CI, not TERM=dumb, text output), the
// terminal TERM names can carry the screen (screenTerm; windows: this is
// Windows), and the line carries no approval flag. Whatever fails, nobody
// sees the screen.
func screenGate(on, terminal, stdoutTerminal, person bool, ci, termName, format string, windows bool, args []string) bool {
	return on && terminal && stdoutTerminal && person && promptGate(format, !person, ci, termName) &&
		screenTerm(termName, windows) && !carriesApproval(args)
}

// screenTerms are the terminal families (TERM up to its first - or .)
// the screen is drawn for: each takes the few escape sequences it uses
// (reverse video, cursor up, clear to the end, bracketed paste). Any other
// TERM gets what komando did before (design note 2.4).
var screenTerms = []string{
	"alacritty", "ansi", "contour", "cygwin", "eterm", "foot", "ghostty", "gnome", "iterm2", "kitty",
	"konsole", "linux", "mintty", "mlterm", "nsterm", "putty", "rio", "rxvt", "screen", "st", "tmux",
	"vt100", "vt102", "vt220", "vt320", "vt420", "vt520", "wezterm", "xterm",
}

// screenTerm says whether the terminal TERM names (name) can carry the
// screen. An empty TERM can on Windows only: its console sets none, and
// the console check (kitterm.VTOK) decides there.
func screenTerm(name string, windows bool) bool {
	if name == "" {
		return windows
	}
	family := strings.ToLower(name)
	if i := strings.IndexAny(family, "-."); i >= 0 {
		family = family[:i]
	}
	return slices.Contains(screenTerms, family)
}

// The prompt_style setting (design note 2026-11-25, sections 2.4 and 4.1):
// how komando asks a person. auto lets the keyboard screen open where the
// terminal can carry it; lines keeps the questions komando asks one line
// at a time, which a screen reader reads in order.

// promptStyles is what the prompt_style setting takes.
var promptStyles = []string{"auto", "lines"}

// screenStyleOf reads the setting from the store. Tests stand in for it.
var screenStyleOf = func() (string, error) {
	st, err := store.Load()
	if err != nil {
		return "", err
	}
	return st.Settings.PromptStyle, nil
}

// screenWantsLines says the screen must not open: the person asked for
// lines, or the setting cannot be read (a locked or damaged store), or it
// holds a value nobody can set. Only auto, or no value from before the
// setting existed, lets the screen open (Audit I-3: never on a guess).
func screenWantsLines() bool {
	style, err := screenStyleOf()
	return err != nil || style != "" && style != "auto"
}

// carriesApproval says whether args hold --yes, --allow-dangerous or
// --reveal (with or without a value; approvalFlag in flag_help.go), or a
// short -y in a group (-ny): a line that carries one is a decision made,
// and no screen completes it (S-7.1, S-7.6). It errs on the side of no
// screen: a value that only looks like one (after --, or in -oyaml) also
// counts.
func carriesApproval(args []string) bool {
	for _, a := range args {
		if approvalFlag.MatchString(a) || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], 'y') {
			return true
		}
	}
	return false
}

// The one way into the interactive screen (C162, design note 2026-11-25,
// section 3.1): execute calls interactiveStart once, before it fills in a
// typed line. The screen returns the words of a command, never a value;
// execute then runs them like a typed line, so the line questions, guard,
// policy, tiers, typed confirms and the audit all apply as they do today.
// TestInteractiveOneEntry keeps it so.

// interactiveEnabled says whether the switch is on. Tests stand in for it:
// the switch is a constant (interactiveOn, above), so no flag or environment
// variable can turn it on or off.
var interactiveEnabled = func() bool { return interactiveOn }

// stdoutIsTerminal says whether the call's stdout is a terminal of this
// process. Tests stand in for it.
var stdoutIsTerminal = func(cl *call) bool { return isTerminal(cl.out.W) }

// openScreen opens the raw-mode screen on in, drawing on w, and returns it
// with the function that puts the terminal back (safe to call twice).
// Tests stand in for it: no test opens a real screen.
var openScreen = func(in *os.File, w io.Writer, opt kitterm.ScreenOptions) (interactive.Terminal, func(), error) {
	s, err := kitterm.OpenScreen(in, w, opt)
	if err != nil {
		return nil, nil, err
	}
	return s, s.Restore, nil
}

// interactiveLeaves are the commands the menu offers. Tests stand in for it.
var interactiveLeaves = treeLeaves

// interactiveText is what each row of the menu says beside its word: the
// short help of the command, or group of commands, at that word (treeText).
// Tests stand in for it.
var interactiveText = treeText

// screenBanner is the name, shown with the three chevrons of the mark above
// the first menu. It fits the smallest window (screenMin), so it is never
// cut. There is no line about what komando does: `komando --help` has it.
var screenBanner = []string{"komando"}

// screenMin is the smallest window the screen is drawn in (design note
// 2.4): a smaller one gets what komando printed before.
var screenMin = kitterm.ScreenOptions{MinWidth: 40, MinHeight: 12, Idle: promptIdle}

// screenTooSmall says why the menu did not open when the window is smaller
// than screenMin, so a person who gets the plain help instead knows what to
// change; any other reason for no screen is silent, as it was.
func screenTooSmall(cl *call, in *os.File) {
	w, h, err := xterm.GetSize(int(in.Fd()))
	if err != nil {
		return
	}
	msg := fmt.Sprintf("This window is %d columns by %d rows; the menu needs %d by %d. Make it larger, or read komando --help.",
		w, h, screenMin.MinWidth, screenMin.MinHeight)
	fmt.Fprintln(promptW(cl), out.Wrap(msg, 0, w)) // breaks at spaces, so no word is cut in a narrow window
}

// interactiveStart shows the menu of commands to a person who typed
// komando alone, when the start rule says yes, then the form of the
// command they took and the review of its line, and returns the words of
// that line. A command typed with something missing opens its form at
// once, the typed words kept. No words and no error: no screen, go on with
// args as they are (the rule said no, nothing is missing, or this terminal
// cannot carry the screen: the line questions ask). An error is the end of
// the run: Ctrl-C, an idle screen, a closed terminal or Esc out of a typed
// command's form cancel; Esc at the top of the menu leaves quietly
// (fillDone with code 0). An add
// form's lines (the add, then the test) run here once the screen is gone,
// as promptAdd runs them, and end with fillDone.
func interactiveStart(cl *call, args []string) ([]string, error) {
	cl.askedScreen, cl.screenReviewed, cl.screenLeft = false, false, nil
	in, file := cl.stdin.(*os.File)
	if !file || !screenGate(interactiveEnabled(), cl.terminal, stdoutIsTerminal(cl), cl.caller().Kind == engine.Person,
		cl.getenv("CI"), cl.getenv("TERM"), outputFlag(cl), runtime.GOOS == "windows", args) {
		return nil, nil
	}
	if screenWantsLines() { // prompt_style lines, or a setting that cannot be read
		if _, err := screenStyleOf(); err != nil && len(args) == 0 {
			storeClosedLine(cl, err)
		}
		return nil, nil
	}
	forms := &screenForms{cl: cl}
	if forms.state() == nil { // a store that cannot be read: the line questions say why (a lock or damage between the two reads would leave every row without a form)
		if len(args) == 0 {
			storeClosedLine(cl, forms.err)
		}
		return nil, nil
	}
	o := interactive.Options{Color: colorOK(cl), Banner: screenBanner, Text: interactiveText(cl), Groups: screenGroups(),
		Outside: menuOutside, Form: interactiveForm(forms)}
	if place, ok := cl.screenResume.(*interactive.Place); ok && len(args) == 0 { // back from a command: where the person left the menu
		o.Place = place
	}
	cl.screenResume = nil // a place is used once
	o.OnTake = func(p interactive.Place) { cl.screenLeft = &p }
	if st := forms.state(); st != nil && savedNothing(st) && len(args) == 0 {
		o.Note = screenFirstRun
	}
	if len(args) != 0 { // a typed command: its form, when something is missing
		spec, ok := interactiveTyped(forms, args)
		if !ok {
			return nil, nil
		}
		o.Path, o.Form = args, func([]string) (interactive.FormSpec, bool) { return spec, true }
	}
	scr, restore, err := openScreen(in, cl.out.Err, screenMin)
	if errors.Is(err, kitterm.ErrTooSmall) {
		screenTooSmall(cl, in)
	}
	if err != nil {
		return nil, nil // this terminal cannot carry it: today's output
	}
	defer restore()
	words, err := interactive.Build(scr, interactiveLeaves(cl), o)
	restore()
	switch {
	case err == nil:
	case errors.Is(err, interactive.ErrQuit) && len(args) != 0:
		return nil, errPromptCancel // out of a typed command's form: nothing runs
	case errors.Is(err, interactive.ErrQuit): // Esc or Q at the first screen: one line, so leaving is not silent
		fmt.Fprintln(promptW(cl), screenLeftLine)
		return nil, fillDone{code: 0}
	case errors.Is(err, kitterm.ErrTooSmall):
		screenTooSmall(cl, in) // the window was made smaller while the screen was up
		return nil, nil
	case errors.Is(err, kitterm.ErrNoScreen):
		return nil, nil
	default: // Ctrl-C, nobody pressed a key, the terminal closed
		return nil, errPromptCancel
	}
	if len(words) == 1 && words[0] == "ssh-gate" { // sshd's own entry: a person who finds it by search gets its help, not a refused row in the audit log
		words = []string{"ssh-gate", "--help"}
	}
	cl.askedScreen = true
	cl.screenReviewed = forms.reviewed(words)
	if add := forms.add; add != nil && cl.screenReviewed {
		return nil, promptAddRun(cl, add.st, add.sp, add.a, add.cmds, true)
	}
	if cl.screenReviewed && screenEditsNothing(words) { // the review said nothing changes: nothing runs, no error
		fmt.Fprintln(promptW(cl), screenNothingChanged)
		return nil, fillDone{code: 0}
	}
	cl.args = append([]string{cl.args[0]}, words...) // what the audit and the approval window name
	fmt.Fprintln(promptW(cl), "$ komando "+screenShown(words))
	return words, nil
}

// screenNothingChanged is what Enter on the review of an edit with every
// answer left as it is says: the menu runs nothing (the typed command
// would stop with a usage error, as it still does for agents and scripts).
const screenNothingChanged = "Nothing was changed: every answer was left as it is."

// screenFirstRun is the line under the groups of the first screen while
// nothing is saved yet.
const screenFirstRun = "Nothing saved yet: open Servers to add your first server, or press / to search."

// savedNothing says the data folder holds nothing a person saved: no server,
// service, VPN, key or recipe.
func savedNothing(st *store.State) bool {
	return len(st.Hosts)+len(st.Conns)+len(st.Vpns)+len(st.Keys)+len(st.Snippets) == 0
}

// screenLeftLine is said when Esc or Q leaves the first screen: Ctrl-C says
// "Stopped. Nothing was run.", and leaving by the other keys says as much.
const screenLeftLine = "Left the menu. Nothing was run."

// screenReturnLine is the line under the output of a command that was started
// from the menu: Enter goes back to it. When the command did not work and it
// had a form, the line says Enter goes back to the form instead, with every
// answer kept (screenReturnFormLine).
const (
	screenReturnLine     = "Enter back to the menu | Q quit"
	screenReturnFormLine = "Enter back to the form | Q quit"
)

// screenClean moves the cursor to the top of the window once the lines of
// a command run from the menu have scrolled up into the terminal's history
// (menuReturn), so the menu is drawn on a clean window and nothing is lost:
// the person scrolls back to read them.
const screenClean = "\x1b[H"

// screenBackToMenu makes the way back after this command the menu, not
// its form: an add that saved its entry, whose form would refuse the name
// now taken.
func screenBackToMenu(cl *call) {
	if place, ok := cl.screenLeft.(*interactive.Place); ok {
		place.Form = nil
	}
}

// menuReturn, after a command that was started from the menu has ended (its
// output is on the screen), says so in one line and waits for a key: Enter
// says the person goes back to the menu (true); Q, Esc, Ctrl-C and a closed
// or idle terminal end the program (false). A command that was typed, or a
// menu that was left, has no place to go back to and ends as it always did.
func menuReturn(cl *call, code int) bool {
	in, file := cl.stdin.(*os.File)
	place, ok := cl.screenLeft.(*interactive.Place)
	if !ok || !file {
		return false
	}
	toForm := code != 0 && place.Form != nil // it did not work: the form again, to change it and run it again
	if toForm {
		fmt.Fprintln(promptW(cl), screenReturnFormLine)
	} else {
		fmt.Fprintln(promptW(cl), screenReturnLine)
	}
	scr, restore, err := openScreen(in, cl.out.Err, screenMin)
	if err != nil {
		return false
	}
	defer restore()
	for {
		k, err := scr.ReadKey()
		switch {
		case err != nil:
			return false
		case k.Kind == kitterm.KeyEnter:
			if !toForm {
				place.Form = nil // the menu, where it was
			}
			// the lines of the command go up into the terminal's history, one
			// window high, and the menu or the form starts at the top of a clean window
			_, h := scr.Size()
			_, _ = scr.Write([]byte(strings.Repeat("\r\n", max(h-1, 0)) + screenClean))
			return true
		case k.Kind == kitterm.KeyEsc, k.Kind == kitterm.KeyInterrupt, k.Kind == kitterm.KeyRune && (k.Rune == 'q' || k.Rune == 'Q'):
			return false
		}
	}
}

// interactiveForm is the form of each command for the menu: its own
// fields (form.go). Tests stand in for it.
var interactiveForm = func(s *screenForms) func(path []string) (interactive.FormSpec, bool) {
	return s.form
}

// interactiveTyped is the form of a command typed with something missing
// (form.go). Tests stand in for it.
var interactiveTyped = func(s *screenForms, args []string) (interactive.FormSpec, bool) {
	return s.typed(args)
}

// treeLeaves are the rows of the menu: every visible, runnable leaf of the
// command tree itself, so a command that works is a row whether or not the
// capability table has a leaf for it (login aws, logout aws), filtered by
// the table: a leaf the table marks as not built stays out. A leaf the table
// has keeps its details; one it has not gets a leaf made from the command's
// own words and Short. No command nobody is filled in for (promptSkip) and no
// hidden command is a row, except the two cloud logins that say they are not
// built yet (menuNotBuilt). The menu offers no command that would end in
// "unknown command".
func treeLeaves(cl *call) []capability.Leaf {
	root := treeOf(cl)
	table := map[string]capability.Leaf{}
	for _, l := range capability.All() {
		table[strings.Join(l.Key.Path(), " ")] = l
	}
	var leaves []capability.Leaf
	var walk func(path []string)
	walk = func(path []string) {
		openPath(root, path) // a run prepares only the commands its line names
		parent, rest, err := root.Find(path)
		if err != nil || len(rest) != 0 || parent == nil {
			return
		}
		for _, c := range parent.Commands() {
			p := append(slices.Clone(path), c.Name())
			notBuilt := slices.ContainsFunc(menuNotBuilt, func(nb []string) bool { return slices.Equal(nb, p) })
			if (c.Hidden && !notBuilt) || c.Name() == helpCommandName || slices.Contains(promptSkip, p[0]) {
				continue
			}
			l, inTable := table[strings.Join(p, " ")]
			if inTable && l.State != capability.Built {
				continue
			}
			openPath(root, p)
			sub, _, _ := root.Find(p)
			if sub == nil || sub.CommandPath() != root.Name()+" "+strings.Join(p, " ") {
				continue
			}
			kids := false
			for _, k := range sub.Commands() {
				kids = kids || (!k.Hidden && k.Name() != helpCommandName)
			}
			if kids {
				walk(p)
			}
			// a command with commands below it is a row of its own only where the table says so
			if (!kids || inTable) && sub.Runnable() && sub.Annotations[groupOnly] != "true" {
				if !inTable {
					l = capability.Leaf{Key: keyOfPath(p), Short: sub.Short, State: capability.Built}
				}
				leaves = append(leaves, l)
			}
		}
	}
	walk(nil)
	return leaves
}

// menuNotBuilt are the cloud logins the tree answers with "coming in a later
// release": hidden commands, listed in the menu so that the line says so
// before Enter, not after it.
var menuNotBuilt = [][]string{{"login", "gcp"}, {"login", "azure"}}

// keyOfPath is a key whose Path is the words: for the types of things komando
// connects to the provider comes before the area, for its own nouns after.
func keyOfPath(p []string) capability.Key {
	w := make([]string, 4)
	copy(w, p)
	if slices.Contains([]string{"host", "database", "cache", "queue", "storage", "cluster", "registry", "vpn", "cloud"}, p[0]) {
		return capability.Key{Type: w[0], Provider: w[1], Area: w[2], Verb: w[3]}
	}
	return capability.Key{Type: w[0], Area: w[1], Provider: w[2], Verb: w[3]}
}

// treeText is what each row of the menu says: the Short of the command at
// the words (a leaf or a group), taken from the command tree itself, so
// the help and the menu say it the same way and no second copy of it
// exists. A word the tree has no command for says nothing. The tree is
// built when the first row asks.
func treeText(cl *call) func(path []string) string {
	var root *cobra.Command
	return func(path []string) string {
		if root == nil {
			root = treeOf(cl)
		}
		openPath(root, path)
		cmd, rest, err := root.Find(path)
		if err != nil || len(rest) != 0 || cmd == root || cmd.CommandPath() != root.Name()+" "+strings.Join(path, " ") {
			return ""
		}
		// a row of the menu does not carry "(person only)": everyone on this
		// screen is a person, and the review says it where it matters
		return strings.TrimSuffix(cmd.Short, " "+personOnlyMark)
	}
}

// screenAskedEnv is how the add form of the screen tells the komando
// commands it runs (the add, then its test) that a person built the line on
// the screen and pressed Enter on its review, so their audit rows say
// `asked: screen` and `confirmed: Run this?` like every other line from the
// menu. A child believes it only when it is itself a person's call at a
// terminal on both sides, as the screen is: an AI agent, a pipe or CI that
// sets it gets nothing from it.
const screenAskedEnv = "KOMANDO_SCREEN_ASKED"

// screenChildEnv is what the parent adds to a child's environment: the
// variable, only once the review was the yes to the lines.
func screenChildEnv(cl *call) []string {
	if cl.askedScreen && cl.promptConfirmed == screenYes {
		return []string{screenAskedEnv + "=1"}
	}
	return nil
}

// inheritScreenAsk is the child's side: after the questions, a call that a
// screen's add form started carries what the review said. The variable is
// taken out of the process, so nothing the call starts inherits it.
func inheritScreenAsk(cl *call) {
	v := cl.getenv(screenAskedEnv)
	_ = os.Unsetenv(screenAskedEnv)
	if v == "1" && cl.terminal && cl.caller().Kind == engine.Person {
		cl.askedScreen, cl.promptConfirmed = true, screenYes
	}
}

// askedHow says how the line of this call was built, for the audit record:
// "screen" when the menu chose the command (the line questions may have
// added to it), "lines" when only the line questions did, and "" for a
// line that was typed in full.
func askedHow(cl *call) string {
	switch {
	case cl.askedScreen:
		return "screen"
	case cl.fillSeen.prompted || cl.promptConfirmed != "":
		return "lines"
	}
	return ""
}

// fillStop ends the run for an error of the screen or the line questions:
// a command they handled gives its exit code, anything else is a cancel.
func fillStop(cl *call, err error) int {
	var done fillDone
	if errors.As(err, &done) {
		return done.code
	}
	cl.out.Format, cl.screenLeft = "text", nil // a stop ends the run: no menu again
	return cl.out.Fail("komando", promptStopped(err))
}

// screenGroups are the groups of the first screen, for the interactive mode.
func screenGroups() []interactive.Group {
	var gs []interactive.Group
	for _, g := range menuGroups {
		gs = append(gs, interactive.Group{Name: g.title, Text: g.text, Words: g.words})
	}
	return gs
}

// menuGroup is a heading of the commands: the one list that `komando
// --help` and the first screen of the interactive mode both read, so the
// two show the same groups with the same commands. text is the group's one
// sentence on the first screen (the only text of its own: a command's is
// its short help); words are the commands in it, in the order the screen
// shows them (help sorts them by name).
type menuGroup struct {
	id, title, text string
	words           []string
}

var menuGroups = []menuGroup{
	{"servers", "Servers", "Servers and clusters: add them, run commands, copy files", []string{"host", "cluster", "registry", "site", "copy", "snippet"}},
	{"data", "Data", "Databases, caches, queues and buckets", []string{"database", "cache", "queue", "storage"}},
	{"access", "Access", "Passwords, keys, tokens, cloud logins and VPNs", []string{"credential", "login", "logout", "vpn"}},
	{"check", "Check", "Test connections, see what is running, read the audit log", []string{"test", "status", "doctor", "audit"}},
	{"inventory", "Inventory", "List, group, import and export what komando knows", []string{"list", "group", "import", "export"}},
	{"setup", "Setup", "Settings, safety rules, AI agents and updates", []string{"config", "policy", "agent", "update"}},
}

// menuOutside are the commands in no group of the first screen: for shells,
// scripts and agents, so a person looks for them by search. `komando
// --help` keeps them under Setup.
var menuOutside = []string{"completion", "guide", "schema", "ssh-gate", "version"}

// helpGroups are the headings of `komando --help`, in the groups' order.
func helpGroups() []cobra.Group {
	var gs []cobra.Group
	for _, g := range menuGroups {
		gs = append(gs, cobra.Group{ID: g.id, Title: g.title + ":"})
	}
	return gs
}

// menuGroupOf is the id of the group that holds the command word, or "".
func menuGroupOf(word string) string {
	for _, g := range menuGroups {
		if slices.Contains(g.words, word) {
			return g.id
		}
	}
	return ""
}

// groupOf is the id of the group of `komando --help` that holds the command
// word: its group of the menu, or Setup for the commands the menu keeps
// outside every group. "" for a word in neither list.
func groupOf(word string) string {
	if g := menuGroupOf(word); g != "" {
		return g
	}
	if slices.Contains(menuOutside, word) {
		return "setup"
	}
	return ""
}

// menuOrder sorts the commands of the root as the menu shows them: the
// words of each group in the order of menuGroups, the commands outside every
// group after Setup's own, in the order of menuOutside. `komando --help`
// lists its groups in this order too, so help and menu read one list in one
// order. A command in neither list goes last.
func menuOrder(cmds []*cobra.Command) []*cobra.Command {
	var order []string
	for _, g := range menuGroups {
		order = append(order, g.words...)
	}
	order = append(order, menuOutside...)
	pos := func(c *cobra.Command) int {
		if i := slices.Index(order, c.Name()); i >= 0 {
			return i
		}
		return len(order)
	}
	out := slices.Clone(cmds)
	slices.SortStableFunc(out, func(a, b *cobra.Command) int { return pos(a) - pos(b) })
	return out
}

// screenEmpty makes the list of an argument that picks saved things say so
// when there is none: it has no row at all, and offers adding one.
func screenEmpty(x *interactive.Field, q formQ, leaf capability.Leaf) {
	if x.Rows == nil || q.pick == "" || !strings.HasPrefix(q.key, "arg") {
		return
	}
	text, add, ok := emptyOffer(q.pick, leaf)
	if !ok {
		return
	}
	rows := x.Rows
	x.Rows = func(a interactive.Answers) []interactive.Row {
		list := rows(a)
		if slices.ContainsFunc(list, func(r interactive.Row) bool {
			return r.Value != "all" && !strings.HasPrefix(r.Value, "@") && r.Value != ""
		}) {
			return list
		}
		return nil // only all, groups of nothing, or no row: nothing is saved
	}
	x.Empty = &interactive.Empty{Text: text, Path: add}
}

// screenOwnListLine reads a line of a command the capability table knows
// only changes komando's own list: its leaf, its arguments and how many
// flags it has, before any --. ok is false for any other line, or one with
// no argument.
func screenOwnListLine(words []string) (leaf capability.Leaf, args []string, flags int, ok bool) {
	n := 0
	for i := min(len(words), 4); i > 0 && n == 0; i-- {
		if l, found := leafAt(words[:i]); found {
			leaf, n = l, i
		}
	}
	if n == 0 || !capability.OwnList(leaf.Key) {
		return leaf, nil, 0, false
	}
	for _, w := range words[n:] {
		if w == "--" {
			break
		}
		if strings.HasPrefix(w, "-") {
			flags++
		} else {
			args = append(args, w)
		}
	}
	return leaf, args, flags, len(args) > 0
}

// screenEditsNothing: the line is an edit of a saved entry with no flag, an
// edit walked with every answer left as it is.
func screenEditsNothing(words []string) bool {
	leaf, _, flags, ok := screenOwnListLine(words)
	return ok && leaf.Verb == "edit" && flags == 0
}

// screenOwnList says in words what a line does when the capability table
// knows it only changes komando's own list (a server, service or VPN saved,
// changed, renamed or taken off): "Saves web1 in komando's list. Nothing
// changes on the server." "" when it does not know.
func screenOwnList(words []string) string {
	leaf, args, flags, ok := screenOwnListLine(words)
	if !ok {
		return ""
	}
	const tail = " in komando's list. Nothing changes on the server."
	switch leaf.Verb {
	case "add":
		return "Saves " + args[0] + tail
	case "edit":
		if flags == 0 { // walked with Enter alone: an edit changes only what was picked
			return "Nothing changes: every answer was left as it is."
		}
		return "Changes " + args[0] + tail
	case "rename":
		if len(args) > 1 {
			return "Renames " + args[0] + " to " + args[1] + tail
		}
	case "remove":
		return "Takes " + args[0] + " off komando's list. Nothing changes on the server."
	}
	return ""
}

// personHelp is `komando` alone for a person at a terminal: the commands
// by what they work on, START first, a few examples, and how to learn more.
func personHelp() string { return personHelpAt(0) }

// personHelpAt is personHelp for a window width columns wide: the lists of
// commands break at spaces, never inside a word. 0 leaves each line whole.
func personHelpAt(width int) string { return personHelpLine(width, "") }

// personHelpLine is personHelpAt with notice (the newer-release line, or
// "") under the first line.
func personHelpLine(width int, notice string) string {
	var b strings.Builder
	const label = 13 // the width of a heading and its gap; wrapped lines hang under the text
	line := func(head, text string) {
		textW := 0
		if width > 0 {
			textW = max(width-label, 10)
		}
		parts := strings.Split(out.Wrap(text, 0, textW), "\n")
		for i := 1; i < len(parts); i++ {
			parts[i] = strings.Repeat(" ", label) + strings.TrimPrefix(parts[i], "  ")
		}
		fmt.Fprintf(&b, "%-12s %s\n", head, strings.Join(parts, "\n"))
	}
	prose := func(text string) string { return out.Wrap(text, 0, width) }
	b.WriteString(prose("komando: one safe command line for "+tagline) + "\n\n")
	if notice != "" { // a newer release komando heard of (update_fetch.go)
		b.WriteString(prose(notice) + "\n\n")
	}
	if st, err := loadState(); err == nil && len(st.Hosts) == 0 && len(st.Conns) == 0 && len(st.Vpns) == 0 {
		b.WriteString(prose("Nothing added yet: komando host ssh add  or  komando import ssh-config") + "\n\n")
	}
	line("START", "host ssh add · database postgres add · import ssh-config · list · test TARGET · agent skill install")
	for _, g := range menuGroups { // the same groups, order and commands as --help and the first screen
		line(strings.ToUpper(g.title), strings.Join(g.words, "  "))
	}
	b.WriteString(`
EXAMPLES
  $ komando host ssh add web1 deploy@10.0.0.5
  $ komando snippet exec logs web1 --var unit=nginx
  $ komando database postgres query prod-db "select now()"
  $ komando copy ./nginx.conf web1:/etc/nginx/nginx.conf --sudo --dry-run

`)
	b.WriteString(prose("Leave out an argument at a terminal and komando asks for it.") + "\n")
	line("LEARN MORE", "komando <command> --help · komando guide")
	return b.String()
}

// storeClosedLine is the one line komando alone gives a person at a
// terminal above the help when its saved data does not open, so the help
// is not taken for an old or empty komando. It names no record and no
// path, and says which doctor command tells why.
func storeClosedLine(cl *call, err error) {
	run := "komando doctor"
	if store.SharedCredentialName(err) {
		run = "komando doctor --credential-duplicates"
	}
	sayLine(cl, "Note: komando cannot open its saved data, so there is no menu. Nothing is lost by waiting: run `"+run+"` to see why.")
}
