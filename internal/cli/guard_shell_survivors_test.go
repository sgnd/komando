package cli

import (
	"slices"
	"testing"
)

// A command output ($( and a backquote) is a command of its own: it ends
// the command before it, and the ) that closes a $( inside "..." ends it,
// as a ) outside quotes does. The byte that ended each command is kept.
func TestGuardShellCutsAtACommandOutput(t *testing.T) {
	for _, c := range []struct {
		line string
		segs []string
		ends string
	}{
		{"echo $(cat f) x", []string{"echo ", "cat f", " x"}, "$)\x00"},
		{"echo `cat f` x", []string{"echo ", "cat f", " x"}, "``\x00"},
		{`echo "$(cat f) x"`, []string{`echo "`, "cat f", ` x"`}, "$)\x00"},
		{"echo \"`cat f` x\"", []string{`echo "`, "cat f", ` x"`}, "``\x00"},
		// a $( outside quotes leaves no open one behind for a later "..."
		{`echo $(a) "b)c"`, []string{"echo ", "a", ` "b)c"`}, "$)\x00"},
	} {
		segs, ends := shellCuts(c.line)
		if !slices.Equal(segs, c.segs) || string(ends) != c.ends {
			t.Errorf("shellCuts(%q) = %q, %q; want %q, %q", c.line, segs, string(ends), c.segs, c.ends)
		}
	}
}

// A \ and the line break after it are dropped outside '...'; a quote that
// closes lets the next \ and line break join again, and a ' as the first
// character after the opening one does not close it.
func TestGuardContinuedLineJoinsAfterAClosedQuote(t *testing.T) {
	for line, want := range map[string]string{
		"echo 'a' b\\\nc":   "echo 'a' bc",
		"echo 'a\\\nb'":     "echo 'a\\\nb'",
		"echo \"a\" b\\\nc": "echo \"a\" bc",
		"echo 'a' 'b\\\nc'": "echo 'a' 'b\\\nc'",
	} {
		if got := joinContinuedLines(line); got != want {
			t.Errorf("joinContinuedLines(%q) = %q, want %q", line, got, want)
		}
	}
}

// A here-document is found after a '...' that has closed, and not inside
// one; (( opens arithmetic at the start of a word only, where << shifts.
func TestGuardHeredocScanReadsQuotesAndArithmetic(t *testing.T) {
	for _, c := range []struct {
		line string
		want int
	}{
		{"echo 'x' <<EOF\nbody\nEOF", 1},
		{"echo 'a<<EOF'\nbody\nEOF", 0},
		{"((1<<2))\nbody\n2", 0},
		{"echo a((1<<EOF\nbody\nEOF", 1},
	} {
		if got := heredocs(c.line); len(got) != c.want {
			t.Errorf("heredocs(%q) found %d, want %d", c.line, len(got), c.want)
		}
	}
}

// The ) that ends a $( ends it only when no ( is open inside it, and a
// $( ends at its ): inside ${...} a << is text, but inside the $( in it it
// starts a here-document.
func TestGuardHeredocScanEndsACommandOutputAtItsParen(t *testing.T) {
	for _, c := range []struct {
		line string
		want int
	}{
		{"echo ${x:-$(a) <<EOF}\nbody\nEOF", 0},
		{"echo ${x:-$( (a) <<EOF )}\nbody\nEOF", 1},
	} {
		if got := heredocs(c.line); len(got) != c.want {
			t.Errorf("heredocs(%q) found %d, want %d", c.line, len(got), c.want)
		}
	}
}

// The word of a here-document starts after <<, or after <<- and the blanks;
// the body ends at the line that holds the word.
func TestGuardHeredocWordStartsAfterTheOperator(t *testing.T) {
	line := "cat <<EOF\nbody\nEOF\necho x"
	got := heredocs(line)
	if len(got) != 1 || line[got[0].body:got[0].end] != "body\n" {
		t.Errorf("heredocs(%q) = %+v, want one with body %q", line, got, "body\n")
	}
	line = "cat <<-EOF\n\tbody\n\tEOF\necho x"
	got = heredocs(line)
	if len(got) != 1 || line[got[0].body:got[0].end] != "\tbody\n" {
		t.Errorf("heredocs(%q) = %+v, want one with body %q", line, got, "\tbody\n")
	}
}
