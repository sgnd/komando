package cli

import "testing"

// A $'...' after a quoted word, a quoted word after it, or a command substitution is still read as
// the word the shell makes of it: the quote that ended before it must end in the reader too.
func TestDecodeDollarQuotesAfterAQuotedWord(t *testing.T) {
	for _, c := range []struct{ name, line, want string }{
		{"after a single-quoted word", `echo 'a' $'\x72m' x`, `echo 'a' 'rm' x`},
		{"after a double-quoted word", `echo "a" $'\x72m' x`, `echo "a" 'rm' x`},
		{"after a backtick substitution", "echo `echo x` $'\\x72m' x", "echo `echo x` 'rm' x"},
		{"after a $( ) substitution", `echo $(echo x) $'\x72m' x`, `echo $(echo x) 'rm' x`},
		{"after a quoted word and before another", `echo 'a' $'\x72m' "b" $'\x6cs'`, `echo 'a' 'rm' "b" 'ls'`},
		{"inside single quotes it stays as written", `echo '$'"'"'x'`, `echo '$'"'"'x'`},
		{"inside double quotes it stays as written", `echo "$'\x72m'"`, `echo "$'\x72m'"`},
		{"no dollar quote at all", `echo 'a' "b" x`, `echo 'a' "b" x`},
		{"$\"...\" is \"...\"", `echo $"a b" x`, `echo "a b" x`},
	} {
		if got := decodeDollarQuotes(c.line); got != c.want {
			t.Errorf("%s: decodeDollarQuotes(%q) = %q, want %q", c.name, c.line, got, c.want)
		}
	}
}
