package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/engine"
)

// within runs f and fails the test when it does not return in a second: a
// loop that never ends is a failure of the test, not a hang of the run. The
// goroutine of a loop that never ends is left behind.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("%s did not return in a second", what)
	}
}

func withCaseFold(t *testing.T, on bool) {
	t.Helper()
	saved := caseFoldFS
	caseFoldFS = on
	t.Cleanup(func() { caseFoldFS = saved })
}

// A word with no [ ] list ends the scan; a word with a list the shell and Go
// read alike is no refusal.
func TestBracketDiffersEndsOnAWordWithNoList(t *testing.T) {
	within(t, "bracketDiffers", func() {
		if bracketDiffers("plain") || bracketDiffers("a?b*") || bracketDiffers("x[ab]y") || bracketDiffers("x[a-c]") {
			t.Error("a plain word and a list both read alike are no refusal")
		}
	})
	for _, w := range []string{"x[!a]", "x[[:alpha:]]", "x[a-]", "x[-a]", "x[]a]"} {
		if !bracketDiffers(w) {
			t.Errorf("%s: the shell and Go read this list differently", w)
		}
	}
}

// globGroup sees a ( inside a word of a line, but not in text: a quote ends
// where it ends, a command substitution is read for its own groups, and
// arithmetic is skipped to its own end.
func TestGlobGroupReadsQuotesSubstitutionsAndArithmetic(t *testing.T) {
	for line, want := range map[string]bool{
		`echo 'x' *(D)`:                    true,  // the single quote ends
		`echo "x" *(D)`:                    true,  // the double quote ends
		"echo `a(b|c)`":                    true,  // a group at the start of a backtick body
		"echo $(a(b|c))":                   true,  // the same in $( )
		`echo $((2*(3+4))) *(D)`:           true,  // a nested ( ) of arithmetic ends where it ends
		`echo $(( (1) + a(2) ))`:           false, // no globs in arithmetic
		`echo "(D)"`:                       false, // text in quotes
		`echo 'a(b|c)'`:                    false,
		`echo $((1+2`:                      false, // an arithmetic that is never closed
		`f() { echo hi; }; f`:              false,
		`echo ~/x/*(N)`:                    true,
		`echo a\(b`:                        false, // an escaped (
		`echo x; ls ~/.ssh/id_*(N)`:        true,
		`echo "$(ls) *(D)"`:                false, // inside the quote the group is text
		`ls $(echo x) *(D)`:                true,
		"echo `echo $((1+2))` *(D)":        true,
		`echo "a" 'b' "c" *(D)`:            true,
		`arr=(a b); echo "${arr[@]}"`:      false,
		`echo $(( 2 * (1+1) )) && ls *(D)`: true,
	} {
		if got := globGroup(line); got != want {
			t.Errorf("globGroup(%q) = %v, want %v", line, got, want)
		}
	}
	if end := arithEnd("$((1+2", 0); end != len("$((1+2")-1 {
		t.Errorf("an arithmetic with no end: got %d, want the last index", end)
	}
	if end := arithEnd("$((2*(3+4))) rest", 0); end != len("$((2*(3+4)))")-1 {
		t.Errorf("a nested arithmetic: got %d", end)
	}
}

// A glob part is matched as the shell does: * and ? do not match a leading
// dot, and an empty pattern matches nothing.
func TestGlobNameMatchesAsTheShellDoes(t *testing.T) {
	withCaseFold(t, false)
	for _, c := range []struct {
		pat, name string
		want      bool
	}{
		{"", "x", false},
		{"*", ".claude", false},
		{"?claude", ".claude", false},
		{".c*", ".claude", true},
		{".claude", ".claude", true},
		{"*", "claude", true},
		{"CLAUDE", "claude", false},
		{"[", "claude", false},
	} {
		if got := globName(c.pat, c.name); got != c.want {
			t.Errorf("globName(%q, %q) = %v, want %v", c.pat, c.name, got, c.want)
		}
	}
	withCaseFold(t, true)
	if !globName("CLAUDE", "claude") || !globName(".Claude", ".claude") {
		t.Error("a name in another case is the same name on a case-insensitive file system")
	}
}

// A glob that could name an agent's folder, its hook file or a program named
// komando is refused by its name; one that could name nothing of them is not.
func TestGuardNameGlobReadsNames(t *testing.T) {
	withCaseFold(t, false)
	sep := string(filepath.Separator)
	for _, c := range []struct {
		p    string
		want string
	}{
		{sep + "h" + sep + ".cl*de", agentFolderWhy},
		{sep + "h" + sep + ".claude", agentFolderWhy},
		{sep + "h" + sep + ".claude" + sep + "setting?.json", hookFileWhy},
		{sep + "h" + sep + ".codex" + sep + "config.t*", hookFileWhy},
		{sep + "h" + sep + "bin" + sep + "koman?o", komandoNamedWhy},
		{sep + "h" + sep + "bin" + sep + "komando", komandoNamedWhy},
		{sep + "h" + sep + "bin" + sep + "*", ""},       // a bare * matches every name: the files it matches now are checked
		{sep + "h" + sep + "bin" + sep + "?", ""},       // no letter in the glob
		{sep + "h" + sep + "bin" + sep + "other", ""},   // a name that is not komando
		{sep + "h" + sep + "bin" + sep + "KOMANDO", ""}, // another case is another name here
		{sep + "h" + sep + "x" + sep + "settings.json", ""},
		{sep + "h" + sep + "*" + sep + "settings.json", ""}, // * does not match .claude
		{sep + "h" + sep + ".c*" + sep + "settings.json", hookFileWhy},
		{"komando", komandoNamedWhy}, // a name with no folder
		{"", ""},
	} {
		if got := guardNameGlob(c.p); got != c.want {
			t.Errorf("guardNameGlob(%q) = %q, want %q", c.p, got, c.want)
		}
	}
	withCaseFold(t, true)
	if got := guardNameGlob(sep + "h" + sep + "bin" + sep + "KOMANDO"); got != komandoNamedWhy {
		t.Errorf("KOMANDO on a case-insensitive file system: got %q", got)
	}
}

// shellGlobMatches drops a file the shell would not give: a dot name that the
// glob's own part does not start with. A glob of another depth than the file
// cannot be compared part by part: it counts.
func TestShellGlobMatchesDropsDotNames(t *testing.T) {
	for _, c := range []struct {
		p, f string
		want bool
	}{
		{"/a/*", "/a/.hid", false},
		{"/a/.h*", "/a/.hid", true},
		{"/a/*", "/a/vis", true},
		{"/a/*/x", "/a/.hid/x", false},
		{"/a/*/x", "/a/v/x", true},
		{"/a/*", "/a/.hid/more", true}, // another depth
		{"/a/b/*/c", "/a/b/.d", true},
	} {
		if got := shellGlobMatches(filepath.FromSlash(c.p), filepath.FromSlash(c.f)); got != c.want {
			t.Errorf("shellGlobMatches(%q, %q) = %v, want %v", c.p, c.f, got, c.want)
		}
	}
}

// The operands rm, mv, chmod and trash take, by their options: -t and
// --target-directory make every operand a source; -S takes a suffix.
func TestTreeOperandsByOptions(t *testing.T) {
	for _, c := range []struct {
		base string
		args []string
		want []int
	}{
		{"rm", []string{"-r", "a", "b"}, []int{1, 2}},
		{"rm", []string{"-rf", "a"}, []int{1}},
		{"rm", []string{"--recursive", "a"}, []int{1}},
		{"rm", []string{"--rec", "a"}, []int{1}},
		{"rm", []string{"a", "b"}, nil},
		{"rm", []string{"--force", "-r", "a"}, []int{2}}, // another long option does not eat the next word
		{"rm", []string{"--verbose", "-r", "a"}, []int{2}},
		{"rm", []string{"-r", "--", "-a", "b"}, []int{2, 3}},
		{"chmod", []string{"-R", "755", "d"}, []int{1, 2}},
		{"chmod", []string{"755", "d"}, nil},
		{"trash", []string{"a", "b"}, []int{0, 1}},
		{"mv", []string{"a", "b", "c"}, []int{0, 1}},
		{"mv", []string{"a", "b"}, []int{0}},
		{"mv", []string{"a"}, nil},
		{"mv", []string{"--target-directory", "D", "a", "b"}, []int{2, 3}},
		{"mv", []string{"--target-directory=D", "a"}, []int{1}},
		{"mv", []string{"--target=D", "a"}, []int{1}},
		{"mv", []string{"--force", "a", "b"}, []int{1}},     // not a target option: the last word is the target
		{"mv", []string{"-t", "D", "a"}, []int{2}},          // the word after -t is the folder
		{"mv", []string{"-tD", "a"}, []int{1}},              // -tD glued: the next word is a source
		{"mv", []string{"-vt", "D", "a", "b"}, []int{2, 3}}, // a cluster that ends in t
		{"mv", []string{"-S", ".bak", "a", "b"}, []int{2}},  // -S takes a suffix, the last word is the target
		{"mv", []string{"-S.bak", "a", "b"}, []int{1}},      // glued suffix
		{"mv", []string{"-f", "a", "b"}, []int{1}},
		{anyProgram, []string{"-x", "a"}, []int{1}}, // every operand, the options are not operands
	} {
		got := treeOperands(c.base, c.args)
		if !slices.Equal(got, c.want) {
			t.Errorf("treeOperands(%s, %q) = %v, want %v", c.base, c.args, got, c.want)
		}
	}
}

// guardGlobWhy reads a glob by the files it matches now and the names it could
// match; a file the shell's * would not give (a dot name) is passed over.
func TestGuardGlobWhyReadsMatchedFilesAndNames(t *testing.T) {
	home, proj := gapHome(t)
	dir := filepath.Join(proj, "d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	claude := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claude, 0o755); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(claude, "settings.json")
	if err := os.WriteFile(settings, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// a name that holds only a link to the hook file: the glob does not name
	// it, the file it matches now is the guard file
	symlinkOrSkip(t, settings, filepath.Join(dir, "b"))

	if why := guardGlobWhy(tcl, filepath.Join(dir, "*"), home, proj); why != hookFileWhy {
		t.Errorf("a glob that matches a link to the hook file: got %q, want %q", why, hookFileWhy)
	}
	if why := guardGlobWhy(tcl, filepath.Join(dir, "a.*"), home, proj); why != "" {
		t.Errorf("a glob of an ordinary file: got %q", why)
	}
	if why := guardGlobWhy(tcl, filepath.Join(claude, "setting?.json"), home, proj); why != hookFileWhy {
		t.Errorf("a glob by the hook file's name: got %q", why)
	}
	// a name that is not there: refused by its name alone
	if why := guardGlobWhy(tcl, filepath.Join(home, "nobody", ".claude", "settings.json"), home, proj); why != hookFileWhy {
		t.Errorf("the hook file's name in a folder that is not there: got %q", why)
	}
	if why := guardGlobWhy(tcl, filepath.Join(claude, "*.zzz"), home, proj); why != "" {
		t.Errorf("a glob that matches nothing of the guard: got %q", why)
	}
	// a brace list is each of its names
	if why := guardGlobWhy(tcl, filepath.Join(dir, "{a.txt,x}")+"", home, proj); why != "" {
		t.Errorf("a brace list of ordinary names: got %q", why)
	}
	if why := guardGlobWhy(tcl, filepath.Join(claude, "{x,settings.json}"), home, proj); why != hookFileWhy {
		t.Errorf("a brace list that holds the hook file: got %q", why)
	}
	// a dot file that the glob's * would not give is passed over
	hid := filepath.Join(proj, "h")
	if err := os.MkdirAll(hid, 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, settings, filepath.Join(hid, ".hook"))
	if why := guardGlobWhy(tcl, filepath.Join(hid, "*"), home, proj); why != "" {
		t.Errorf("* does not give .hook, got %q", why)
	}
	if why := guardGlobWhy(tcl, filepath.Join(hid, ".h*"), home, proj); why != hookFileWhy {
		t.Errorf(".h* gives .hook: got %q", why)
	}
}

// The deny of a hook input is the first one: the call is checked in each home
// the guard keeps, and a later home does not undo a refusal.
func TestGuardDecideKeepsTheFirstRefusal(t *testing.T) {
	home, _ := gapHome(t)
	if len(guardHomes()) < 2 {
		t.Skip("one home only on this system")
	}
	key := filepath.Join(home, ".ssh", "id_ed25519")
	writeSecretFile(t, key)
	in := `{"tool_name":"Read","tool_input":{"file_path":` + jsonString(key) + `},"cwd":` + jsonString(home) + `}`
	cl := newCall(engine.Call{Program: "komando", LookupEnv: envOf(map[string]string{}, &sync.Map{}), Stdin: strings.NewReader(in)}, nil)
	if d := guardDecide(cl, "claude"); !d.Deny {
		t.Errorf("a read of a private key in the first home: %+v", d)
	}
}

func jsonString(s string) string {
	b := new(strings.Builder)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String()
}

// The working folder of a hook input is used when it is a full path, cleaned,
// and dropped when it is relative.
func TestHookCwdKeepsOnlyAFullPath(t *testing.T) {
	home, _ := gapHome(t)
	messy := home + string(filepath.Separator) + "x" + string(filepath.Separator) + ".."
	if got := hookCwd(messy); got != home {
		t.Errorf("hookCwd(%q) = %q, want %q", messy, got, home)
	}
	if got := hookCwd(home); got != home {
		t.Errorf("hookCwd(%q) = %q", home, got)
	}
	for _, rel := range []string{"", "src", filepath.Join("a", "b"), "."} {
		if got := hookCwd(rel); got != "" {
			t.Errorf("hookCwd(%q) = %q, want none", rel, got)
		}
	}
}

// A check that panics and a check that does not finish are both refused, each
// with its own words: a panic does not wait for the budget.
func TestGuardHookRefusalsNameTheirCause(t *testing.T) {
	stop := make(chan struct{})
	oldDecide, oldBudget := guardDecide, guardBudget
	t.Cleanup(func() { close(stop); guardDecide, guardBudget = oldDecide, oldBudget })
	guardBudget = 2 * time.Second
	guardDecide = func(*call, string) guardDecision { panic("check failed") }
	start := time.Now()
	b := string(guardHook(nil, "claude"))
	if !strings.Contains(b, "internal error") {
		t.Errorf("a check that panics: want the internal error, got %q", b)
	}
	if time.Since(start) > time.Second {
		t.Errorf("a check that panics is refused at once, it took %v", time.Since(start))
	}
	guardBudget = 50 * time.Millisecond
	guardDecide = func(*call, string) guardDecision { <-stop; return allow() }
	b = string(guardHook(nil, "claude"))
	if !strings.Contains(b, "did not finish in 50ms") {
		t.Errorf("a check that stalls: want the time budget in the refusal, got %q", b)
	}
	// a check that answers in time is passed on as it is
	guardDecide = func(*call, string) guardDecision { return deny("no thanks") }
	if b = string(guardHook(nil, "claude")); !strings.Contains(b, "no thanks") || !strings.Contains(b, "deny") {
		t.Errorf("a refusal of the check: got %q", b)
	}
	guardDecide = func(*call, string) guardDecision { return allow() }
	if b = string(guardHook(nil, "claude")); strings.Contains(b, "deny") {
		t.Errorf("an allowed call: got %q", b)
	}
}

// Of a redirect only a file is a file: >&2, 2>&1 and >&- copy or close an
// output.
func TestRedirectFilesSkipsOutputNumbers(t *testing.T) {
	for _, c := range []struct {
		seg  string
		want []string
	}{
		{"cmd >&2", nil},
		{"cmd 2>&1", nil},
		{"cmd 2>&-", nil},
		{"cmd >&2-", nil},
		{"cmd >&log.txt", []string{"log.txt"}},
		{"cmd >&2x", []string{"2x"}},
		{"cmd >out.txt 2>&1", []string{"out.txt"}},
		{"cmd >>out.txt", []string{"out.txt"}},
		{"cmd >|out.txt", []string{"out.txt"}},
		{"cmd > 'a b'", []string{"a b"}},
	} {
		if got := redirectFiles(c.seg); !slices.Equal(got, c.want) {
			t.Errorf("redirectFiles(%q) = %q, want %q", c.seg, got, c.want)
		}
	}
}

// ~NAME is the user's own home only when NAME is this home's folder name and a
// plain user name, and no variable of that name is set.
func TestUnreadNameKnowsOnlyTheOwnHome(t *testing.T) {
	home, _ := gapHome(t)
	for _, c := range []struct {
		w    string
		want bool
	}{
		{"~", false},
		{"~/x", false},
		{"~me", false},
		{"~me/x", false},
		{"~other/x", true},
		{"~+", true},
		{"~-", true},
		{"~1", true},
		{"=ls", true},
		{"=", false},
		{"plain", false},
		{"x~me", false},
	} {
		if got := unreadName(tcl, c.w, lineVars{}, home); got != c.want {
			t.Errorf("unreadName(%q) = %v, want %v", c.w, got, c.want)
		}
	}
	// a name that is no user name is read as another's even when it is the folder's name
	odd := filepath.Join(filepath.Dir(home), "9lives")
	if got := unreadName(tcl, "~9lives", lineVars{}, odd); !got {
		t.Error("~9lives is no user name: not read")
	}
	// a variable of that name, set on the line or in the call, changes the word
	if got := unreadName(tcl, "~me", lineVars{"me": {"/x"}}, home); !got {
		t.Error("~me with a variable me set on the line: not read")
	}
	if got := unreadName(envCall(map[string]string{"me": "/x"}), "~me", lineVars{}, home); !got {
		t.Error("~me with a variable me in the environment: not read")
	}
}
