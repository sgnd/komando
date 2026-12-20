package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/engine"
)

// $'...' is decoded only where the shell reads it as a quote opener: not
// inside '...' or "...", also not after a $( or a backquote that opened
// inside them and closed again.
func TestGuardDollarQuoteIsDecodedOnlyOutsideQuotes(t *testing.T) {
	for line, want := range map[string]string{
		// inside '...' and "...": left as they are
		`echo 'a $'\x41''`:   `echo 'a $'\x41''`,
		`echo "a $'\x41' b"`: `echo "a $'\x41' b"`,
		// the ) that closes a $( inside "..." gives the "..." back
		`echo "$(a) $'\x41'"`: `echo "$(a) $'\x41'"`,
		// a ) inside a backquote that closes nothing does not end the backquote
		"echo \"`echo ) $'\\x41'`\"": "echo \"`echo ) 'A'`\"",
		// a ) with nothing open, and a backquote pair, change nothing around them
		`echo a) $'\x41'`:      `echo a) 'A'`,
		"echo `date` $'\\x41'": "echo `date` 'A'",
	} {
		if got := decodeDollarQuotes(line); got != want {
			t.Errorf("decodeDollarQuotes(%q) = %q, want %q", line, got, want)
		}
	}
}

// \u gives the character of that code point in UTF-8 (two or three bytes),
// where \x gives the one byte.
func TestGuardAnsiCUnicodeEscapesGiveUTF8(t *testing.T) {
	for line, want := range map[string]string{
		`$'\u00e9'`:     "é",
		`$'\u20ac'`:     "€",
		`$'\U0001F600'`: "😀",
		`$'\xe9'`:       "\xe9",
	} {
		if got, _ := ansiC(line, 2); got != want {
			t.Errorf("ansiC(%q) = %q, want %q", line, got, want)
		}
	}
}

// A command output is read as the shell reads it: not inside '...', inside
// "..." it says so, and one that is not closed runs to the end of the line.
func TestGuardCommandOutputsFollowTheQuotes(t *testing.T) {
	if got := commandOutputs(`'a $(x)'`); len(got) != 0 {
		t.Errorf("a $( inside '...' is no command output, got %+v", got)
	}
	got := commandOutputs(`"a $(x)"`)
	if len(got) != 1 || got[0].body != "x" || !got[0].quoted {
		t.Errorf(`a $( inside "..." is one quoted command output, got %+v`, got)
	}
	line := "echo $(cat f"
	got = commandOutputs(line)
	if len(got) != 1 || got[0].start != 5 || got[0].end != len(line) || got[0].body != "cat f" {
		t.Errorf("an unclosed $( runs to the end of the line, got %+v", got)
	}
}

// outputEnd ends a $( at its own ): a ) inside "..." and one that closes a
// ( inside it do not end it, nor does the ) of an output in "..." in it,
// whose quotes are its own, or the ) of a case pattern.
func TestGuardOutputEndSkipsQuotedAndNestedParens(t *testing.T) {
	for _, c := range []struct {
		line         string
		end, bodyEnd int
	}{
		{`$(echo "a)" b) tail`, 14, 13},
		{`$(a (b) c) d`, 10, 9},
		{`echo $(abc`, len(`echo $(abc`), len(`echo $(abc`)},
		{`$(echo "$(echo ")")" x) tail`, 23, 22},
		{`$(case x in a) b;; esac) tail`, 24, 23},
		{`$(case "$y" in (a) b;; esac) tail`, 28, 27},
		{`$(echo case) tail`, 12, 11},
	} {
		i := strings.Index(c.line, "$(")
		if end, bodyEnd := outputEnd(c.line, i); end != c.end || bodyEnd != c.bodyEnd {
			t.Errorf("outputEnd(%q, %d) = %d, %d; want %d, %d", c.line, i, end, bodyEnd, c.end, c.bodyEnd)
		}
	}
}

// A command output that is not assigned stands as the value a rule proves,
// as written (date's numbers are a * there); only an assignment puts the
// value in "..." as one word.
func TestGuardProvedOutputIsQuotedOnlyInAnAssignment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the guard proves date only at /bin/date, which Windows has not")
	}
	if _, err := os.Stat("/bin/date"); err != nil {
		t.Skip("no /bin/date on this machine")
	}
	t.Setenv("PATH", "/bin:/usr/bin")
	for line, want := range map[string]string{
		`echo x > $(date +%F)`:       `echo x > *`,
		`d=$(date +%F); echo x`:      `d=""*""; echo x`,
		`echo x > $(date +%F).log`:   `echo x > *.log`,
		`echo x > "$(date +%F).log"`: `echo x > ""*".log"`,
	} {
		if got := withCommandOutput(tcl, line, lineVars{}); got != want {
			t.Errorf("withCommandOutput(%q) = %q, want %q", line, got, want)
		}
	}
}

// Only printf has a format: for the other programs a first word with a %
// is a name like any other.
func TestGuardNamedWordsSkipTheFormatOfPrintfOnly(t *testing.T) {
	for body, want := range map[string]string{
		`echo 100% done`:    `100% done`,
		`ls 50% x`:          `50% x`,
		`printf %s/x file`:  `file`,
		`printf '%s' ~/x`:   `~/x`,
		`printf file`:       `file`,
		`printf 100% done`:  `done`,
		`cat 100% x`:        ``,
		`echo 'a' "b" \c d`: `a b c d`,
	} {
		if got := namedWords(body); got != want {
			t.Errorf("namedWords(%q) = %q, want %q", body, got, want)
		}
	}
}

// A program written with a / in its name runs that file, with no search of
// PATH: /bin/date is the system date wherever PATH leads.
func TestGuardProgramWithASlashIsNotSearchedInPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the guard proves mktemp and date at their macOS and Linux paths only")
	}
	t.Setenv("PATH", t.TempDir())
	n := 0
	for _, name := range []string{"/bin/date", "/usr/bin/mktemp"} {
		if _, err := os.Stat(name); err != nil {
			continue
		}
		n++
		if !runsTrusted(tcl, name) {
			t.Errorf("runsTrusted(%q) = false, want true: a name with a / is that file", name)
		}
	}
	if n == 0 {
		t.Skip("neither /bin/date nor /usr/bin/mktemp is on this machine")
	}
}

// mktempCall is a call whose environment holds TMPDIR=/agent/tmp and nothing
// else: the process's own TMPDIR is another folder.
func mktempCall() *call {
	return newCall(engine.Call{Program: "komando", LookupEnv: func(k string) (string, bool) {
		if k == "TMPDIR" {
			return "/agent/tmp", true
		}
		return "", false
	}}, nil)
}

// The file mktemp makes is the template in the folder -p or --tmpdir names,
// else in the call's TMPDIR when -t is given or there is no template, else
// the template as written.
func TestGuardMktempFileFollowsItsOptionsAndTemplate(t *testing.T) {
	cl := mktempCall()
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, filepath.Join("/agent/tmp", "tmp.XXXXXXXXXX")},
		{[]string{"-t"}, filepath.Join("/agent/tmp", "tmp.XXXXXXXXXX")},
		{[]string{"-t", "job.XXXX"}, filepath.Join("/agent/tmp", "job.XXXX")},
		{[]string{"-p", "/d"}, filepath.Join("/d", "tmp.XXXXXXXXXX")},
		{[]string{"-p", "/d", "name.XXXX"}, filepath.Join("/d", "name.XXXX")},
		{[]string{"--tmpdir", "/d"}, filepath.Join("/d", "tmp.XXXXXXXXXX")},
		{[]string{"--tmpdir=/d", "name.XXXX"}, filepath.Join("/d", "name.XXXX")},
		// -p with no folder after it (the next word is an option) names none
		{[]string{"-p", "-v", "name.XXXX"}, "name.XXXX"},
		// a template alone is the file as written, not cleaned
		{[]string{"./a.XXXX"}, "./a.XXXX"},
		{[]string{"x//a.XXXX"}, "x//a.XXXX"},
		// a .. in the folder or the template stays: a link before it leads
		// elsewhere than the text reads
		{[]string{"-p", "lk/..", "a.XXXX"}, "lk/.." + string(filepath.Separator) + "a.XXXX"},
		{[]string{"-p", "/d", "lk/../a.XXXX"}, "/d" + string(filepath.Separator) + "lk/../a.XXXX"},
	} {
		if got, _ := mktempFile(cl, c.args); got != c.want {
			t.Errorf("mktempFile(%q) = %q, want %q", c.args, got, c.want)
		}
	}
}

// date's format gives a * for each number and keeps the other characters; in
// "..." the * is quoted.
func TestGuardDateOutputQuotesTheStarOnlyInQuotes(t *testing.T) {
	for _, c := range []struct {
		args   []string
		quoted bool
		want   string
	}{
		{[]string{"+%F"}, false, "*"},
		{[]string{"+%F"}, true, `"*"`},
		{[]string{"-u", "+%Y-%m"}, false, "*-*"},
		{[]string{"-u", "+%Y-%m"}, true, `"*"-"*"`},
		{[]string{"+x"}, false, "x"},
	} {
		got, ok := dateOutput(c.args, c.quoted)
		if !ok || got != c.want {
			t.Errorf("dateOutput(%q, %v) = %q, %v; want %q", c.args, c.quoted, got, ok, c.want)
		}
	}
}

// braceList finds the leftmost { whose } holds a comma at its own level: a
// pair with no comma is letters, before or after the list.
func TestGuardBraceListIsTheLeftmostPairWithAComma(t *testing.T) {
	for _, c := range []struct {
		w         string
		open, end int
		cuts      []int
	}{
		{"{a,b}{x}", 0, 4, []int{2}},
		{"{x}{a,b}", 3, 7, []int{5}},
		{"{a,{b,c}}", 0, 8, []int{2}},
		{"{a,b}{c,d}", 0, 4, []int{2}},
		{"{x}", -1, 0, nil},
		{"a,b", -1, 0, nil},
	} {
		open, end, cuts := braceList(c.w)
		if open != c.open || (open >= 0 && (end != c.end || !slices.Equal(cuts, c.cuts))) {
			t.Errorf("braceList(%q) = %d, %d, %v; want %d, %d, %v", c.w, open, end, cuts, c.open, c.end, c.cuts)
		}
	}
}

// A word the guard knows gives one list with that word; a brace list is
// expanded only for a glob, not for a word the shell leaves as written
// ('{a,b}' in quotes).
func TestGuardTreeLinesExpandBracesOfGlobsOnly(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, c := range []struct {
		arg  string
		glob bool
		want [][]treeWord
	}{
		{"a", false, [][]treeWord{{{"a", false, 0}}}},
		{"{a,b}", false, [][]treeWord{{{"{a,b}", false, 0}}}},
		{"{a,b}", true, [][]treeWord{{{"a", false, 0}, {"b", false, 0}}}},
	} {
		lines, flat, whole := treeLines(tcl, []string{c.arg}, []bool{c.glob}, lineVars{}, home, home)
		if flat || !whole || !slices.EqualFunc(lines, c.want, slices.Equal[[]treeWord]) {
			t.Errorf("treeLines(%q, glob %v) = %v, %v, %v; want %v", c.arg, c.glob, lines, flat, whole, c.want)
		}
	}
}

// In a folder the guard cannot know, a name that is relative gives the
// shape "unknown folder + /name"; an option, an empty word and a full path
// give none.
func TestGuardUnknownShapesAfterALostFolderNameRelativeWordsOnly(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, v := range []string{"-rf", "-", "", filepath.Join(home, "x")} {
		if got := unknownShapes(tcl, v, false, lineVars{}, home, lostDir); len(got) != 0 {
			t.Errorf("unknownShapes(%q) = %q, want none", v, got)
		}
	}
	got := unknownShapes(tcl, "state.json", false, lineVars{}, home, lostDir)
	if want := []string{unknownOutput + "/state.json"}; !slices.Equal(got, want) {
		t.Errorf("unknownShapes(state.json) = %q, want %q", got, want)
	}
}

// The fixed path after an unknown folder is read from its first name: "/x"
// is a name one level under the unknown folder, "x" is the end of the last
// name. A folder rule that read "/x" as a name with one more level above it
// would miss the shortest folders: a tail as long as the longest folder the
// rule holds is reached, a longer one is not.
func TestGuardUnknownFolderTailMatchesFoldersAsLongAsItself(t *testing.T) {
	home, _ := guardLineHome(t)
	vars := lineVars{inUseVar: {}}
	most := 0
	for _, d := range holderFolders(tcl, home, vars) {
		most = max(most, len(strings.Split(filepath.ToSlash(d), "/")))
	}
	if most < 3 {
		t.Fatalf("the longest holder folder has %d parts", most)
	}
	if !unknownFolderReaches(tcl, unknownOutput+strings.Repeat("/*", most), home, vars) {
		t.Errorf("a tail of %d parts, as long as the longest holder folder, is not reached", most)
	}
	if unknownFolderReaches(tcl, unknownOutput+strings.Repeat("/*", most+1), home, vars) {
		t.Errorf("a tail of %d parts, longer than every holder folder, is reached", most+1)
	}
}

// The fixed path after an unknown folder is compared in the letter case the
// file system has: on one that folds case, SETTINGS.JSON is settings.json;
// on one that does not, it is another file.
func TestGuardUnknownFolderTailFoldsCaseOnlyWhereTheFileSystemDoes(t *testing.T) {
	home, _ := guardLineHome(t)
	vars := lineVars{inUseVar: {}}
	saved := caseFoldFS
	t.Cleanup(func() { caseFoldFS = saved })
	caseFoldFS = false
	if unknownFolderReaches(tcl, unknownOutput+"/SETTINGS.JSON", home, vars) {
		t.Error("SETTINGS.JSON is reached where case matters")
	}
	if !unknownFolderReaches(tcl, unknownOutput+"/settings.json", home, vars) {
		t.Error("settings.json is not reached")
	}
	caseFoldFS = true
	if !unknownFolderReaches(tcl, unknownOutput+"/SETTINGS.JSON", home, vars) {
		t.Error("SETTINGS.JSON is not reached where case folds")
	}
}

// A glob names the files it matches now, as the shell reads it (a * skips
// a name that starts with a dot); a word that is no glob names itself only.
func TestGuardTreeTargetsAreTheNamesAGlobMatchesNow(t *testing.T) {
	home, _ := guardLineHome(t)
	dir := t.TempDir()
	for _, f := range []string{"vis", ".hid", "vis2"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pat := filepath.Join(dir, "*")
	got := treeTargets(tcl, pat, true, home, dir)
	if len(got) != 3 || got[0] != pat || !slices.Contains(got, filepath.Join(dir, "vis")) || !slices.Contains(got, filepath.Join(dir, "vis2")) {
		t.Errorf("treeTargets(%q, glob) = %q, want the pattern, vis and vis2", pat, got)
	}
	if slices.Contains(got, filepath.Join(dir, ".hid")) {
		t.Errorf("treeTargets(%q, glob) = %q: a * does not match .hid", pat, got)
	}
	file := filepath.Join(dir, "vis")
	if got := treeTargets(tcl, file, false, home, dir); !slices.Equal(got, []string{file}) {
		t.Errorf("treeTargets(%q, no glob) = %q, want the name alone", file, got)
	}
}
