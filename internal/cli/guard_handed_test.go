package cli

import (
	"reflect"
	"slices"
	"testing"
)

// The text a line hands to a shell is checked for every text, not only the
// first: an allowed text does not end the check before one the guard
// refuses.
func TestHandedTextChecksEveryText(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`echo ok | sh; echo 'echo x > ~/.komando/state.json' | sh`,
		`bash <<< 'echo ok'; bash <<< 'echo x > ~/.komando/state.json'`,
	}, true)
	checkLines(t, home, home, []string{
		`echo ok | sh; echo 'ls' | sh`,
	}, false)
}

// A text handed on runs with the variables the line has anywhere on it, and
// with the guard's own marks, which are not variable names: they are
// copied as they are, and decide what a variable's value is.
func TestHandedContextKeepsTheGuardsMarks(t *testing.T) {
	home, _ := guardLineHome(t)
	vars := func(start, end lineVars, moved bool) (string, lineVars) {
		return handedContext(tcl, start, end, nil, home, "/work", moved)
	}
	cwd, got := vars(lineVars{}, lineVars{redefinedVar: nil, inUseVar: []string{"/a/.claude"}}, false)
	if cwd != "/work" {
		t.Errorf("folder %q", cwd)
	}
	if v, ok := got[redefinedVar]; !ok || v != nil {
		t.Errorf("the mark %q: %v, %v", "redefined", v, ok)
	}
	if !reflect.DeepEqual(got[inUseVar], []string{"/a/.claude"}) {
		t.Errorf("the in-use mark: %v", got[inUseVar])
	}
	// a mark that makes every unset variable unknown is in force when a name is set
	_, got = vars(lineVars{}, lineVars{anyVar: nil, "X": []string{"a"}}, false)
	if v, ok := got["X"]; !ok || v != nil {
		t.Errorf("X with the any-mark: %v, %v; want unknown", v, ok)
	}
	// names: the value before the line and each one the line sets, and
	// empty for a name not proven exported, which a shell started on the
	// line does not get
	_, got = vars(lineVars{"X": []string{"a"}}, lineVars{"X": []string{"b"}}, false)
	if want := []string{"a", "b", ""}; !slices.Equal(got["X"], want) {
		t.Errorf("X: %v, want %v", got["X"], want)
	}
	_, got = vars(lineVars{"X": []string{"a"}}, lineVars{"X": []string{"b"}, exportedVar: {"X"}}, false)
	if want := []string{"a", "b"}; !slices.Equal(got["X"], want) {
		t.Errorf("X exported: %v, want %v", got["X"], want)
	}
	// the values in front of a shell on the line
	_, got = handedContext(tcl, lineVars{}, lineVars{}, lineVars{"G": {"/g"}}, home, "/work", false)
	if want := []string{"", "/g"}; !slices.Equal(got["G"], want) {
		t.Errorf("G in front of a shell: %v, want %v", got["G"], want)
	}
	// a change of folder on the line: a relative name is read as after a cd
	if cwd, _ = vars(lineVars{}, lineVars{}, true); cwd != lostDir {
		t.Errorf("folder after a cd: %q", cwd)
	}
}

// ownTexts remembers the texts the guard's own readers read; a nil set
// remembers nothing and does not fail.
func TestOwnTextsAdd(t *testing.T) {
	o := ownTexts{}
	o.add("echo a")
	if !o["echo a"] || o["echo b"] || len(o) != 1 {
		t.Errorf("%v", o)
	}
	var none ownTexts
	none.add("echo a")
	if none["echo a"] {
		t.Error("a nil set remembers a text")
	}
}
