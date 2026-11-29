package policy

import (
	"slices"
	"strings"
	"testing"
)

// HandedText gives the text a line hands on, one level down only: the
// agent guard reads each text as a line of its own, and finds the next
// level there.
func TestHandedTextIsOneLevel(t *testing.T) {
	for _, c := range []struct {
		line string
		want []string
	}{
		{"uptime", nil},
		{"bash <<< 'echo a'", []string{"echo a"}},
		{"bash <<< \"bash <<< 'echo a'\"", []string{"bash <<< 'echo a'"}},
		{"cat <<'EOF' | sh\necho a\nEOF", []string{"echo a"}},
		{"echo 'echo a' | sh; env -S 'tee /tmp/b'", []string{"echo a", "env tee /tmp/b "}}, // env runs the split words
		{"echo $(bash <<< 'echo a')", []string{"echo a"}},                                  // a substitution's line
		{"echo 'echo a' > /tmp/f | sh", []string{"echo a"}},                                // still read as piped, as Check reads it
	} {
		got, ok := HandedText(c.line)
		if !ok || !slices.Equal(got, c.want) {
			t.Errorf("HandedText(%q) = %q, %v; want %q, true", c.line, got, ok, c.want)
		}
	}
}

// What Check refuses as unreadable, HandedText says it cannot read: a lone
// \r, a here-document whose end the shell may see elsewhere (fed to any
// program), text with a part it cannot read, text past the reading budget,
// and a reader that crashed.
func TestHandedTextSaysWhatItCannotRead(t *testing.T) {
	printfs := strings.Repeat("printf '"+strings.Repeat("u", 1000)+"%s\\n'"+strings.Repeat(" a", 60)+" | sh; ", 3)
	for name, line := range map[string]string{
		"lone carriage return":              "echo a\rb | sh",
		"here-document of a shell, unsure":  "bash <<\rEOF\nuptime\nEOF\n",
		"here-document of cat, unsure":      "cat << \rEOF\nuptime\nEOF\n",
		"here-document left open in $( )":   "x=$(cat <<EOF)\nuptime\nEOF\n",
		"printf past its cap":               workLines()["printf repeating"],
		"filled arguments past their limit": "sh -c '" + strings.Repeat("$1", 2000) + "' _ " + strings.Repeat("u", 100),
		"texts past the budget":             printfs,
	} {
		if got, ok := HandedText(line); ok {
			t.Errorf("%s: HandedText gave %d texts and ok, want not ok", name, len(got))
		}
	}
	// each printf of the budget line alone is read
	one := "printf '" + strings.Repeat("u", 1000) + "%s\\n'" + strings.Repeat(" a", 60) + " | sh"
	if got, ok := HandedText(one); !ok || len(got) != 1 {
		t.Errorf("one printf of 60 KB into sh: %d texts, %v; want 1, true", len(got), ok)
	}
	// a \r that ends the text is read, as Check reads it
	if got, ok := HandedText("bash <<< 'echo a'\r"); !ok || len(got) != 1 {
		t.Errorf("a final carriage return: %q, %v; want one text, true", got, ok)
	}
	saved := readLine
	t.Cleanup(func() { readLine = saved })
	readLine = func(*lexer) []Token { panic("boom") }
	if _, ok := HandedText("bash <<< 'echo a'"); ok {
		t.Error("a crashed reader: ok, want not ok")
	}
}

// FillParams stops filling once the text grows past the reading budget of
// the script and its arguments: the text is refused, never built. A number
// too large for the arguments is empty, also past the size of an int.
func TestFillParamsStopsGrowing(t *testing.T) {
	if got := FillParams(strings.Repeat("$1", 2000), []string{"_", strings.Repeat("u", 100)}); got != unreadableMark {
		t.Errorf("2000 x $1 of 100 bytes: %d bytes, want the unreadable mark", len(got))
	}
	if got := FillParams(strings.Repeat("$@", 2000), []string{"_", strings.Repeat("u", 100)}); got != unreadableMark {
		t.Errorf("2000 x $@ of 100 bytes: %d bytes, want the unreadable mark", len(got))
	}
	if got := FillParams(strings.Repeat("$1", 20), []string{"_", "ab"}); got != strings.Repeat("ab", 20) {
		t.Errorf("20 x $1 of 2 bytes = %q, want it filled", got)
	}
	for _, c := range []struct {
		script string
		params []string
		want   string
	}{
		{"rm ${99999999999999999999}x", []string{"a"}, "rm x"},
		{"rm ${10}", []string{"a", "b", "c"}, "rm "},
		{"rm ${01}", []string{"a", "b"}, "rm b"},
	} {
		if got := FillParams(c.script, c.params); got != c.want {
			t.Errorf("FillParams(%q, %q) = %q, want %q", c.script, c.params, got, c.want)
		}
	}
}
