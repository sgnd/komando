package policy

import (
	"slices"
	"testing"
)

// casePair is a line that must hit rule and its harmless twin that must
// hit nothing.
type casePair struct{ harmless, dangerous, rule string }

func checkPairs(t *testing.T, pairs []casePair) {
	t.Helper()
	for _, c := range pairs {
		if c.harmless != "" {
			if hits := Check(c.harmless, nil); len(hits) != 0 {
				t.Errorf("%q hits %v, want none", c.harmless, hits)
			}
		}
		if ids := hitIDs(c.dangerous); !slices.Contains(ids, c.rule) {
			t.Errorf("%q: hits %v, want %s", c.dangerous, ids, c.rule)
		}
	}
}

// A here-document ends where bash, sh, dash and zsh end it: a carriage
// return is part of the line and of the delimiter, and in an unquoted one
// a backslash before the line break joins the lines first.
func TestHereDocEndsWhereTheShellEndsIt(t *testing.T) {
	checkPairs(t, []casePair{
		{"bash <<EOF; cat <<Y\nuptime\nEOF\r\nuptime\nEOF\nY\n", "bash <<EOF; cat <<Y\nuptime\nEOF\r\nrm /srv/app/x\nEOF\nY\n", "rm-files"},
		{"bash <<EOF; cat <<Y\nuptime\\\nEOF\nuptime\nEOF\nY\n", "bash <<EOF; cat <<Y\nuptime\\\nEOF\nrm /srv/app/x\nEOF\nY\n", "rm-files"},
		// the joined line ends the body for the shell, which runs the rest
		{"cat <<EOF\nEO\\\nF\nuptime\nEOF", "cat <<EOF\nEO\\\nF\nrm /srv/app/x\nEOF", "rm-files"},
		// a script with Windows line ends: the delimiter keeps its \r
		{"bash <<EOF\r\nuptime\r\nEOF\r\n", "bash <<EOF\r\nrm /srv/app/x\r\nEOF\r\n", "rm-files"},
		// a quoted one joins nothing: \ stays in the line
		{"bash <<'EOF'\nuptime \\\nEOF\n", "bash <<'EOF'\nuptime \\\nEOF\nrm /srv/app/x\n", "rm-files"},
	})
	// a \r before the delimiter word starts the word for the shell, where
	// komando's reader sees a blank: the end is not known, so it is refused
	for _, cmd := range []string{"bash <<\rEOF\nuptime\nEOF\n", "cat << \rEOF\nuptime\nEOF\n"} {
		if hits := Check(cmd, nil); !refusedUnreadable(hits) {
			t.Errorf("%q: hits %v, want the unreadable refusal", cmd, hits)
		}
	}
}

// The usual spellings of the forms: trap --, script -qc, ssh options after
// the host.
func TestUsualSpellingsOfProgramsAreRead(t *testing.T) {
	checkPairs(t, []casePair{
		{"trap -- 'echo done' EXIT", "trap -- 'rm /srv/app/x' EXIT", "rm-files"},
		{"script -qc uptime /dev/null", "script -qc 'rm /srv/app/x' /dev/null", "rm-files"},
		{"script -qec uptime /dev/null", "script -qec 'rm /srv/app/x' /dev/null", "rm-files"},
		{"script -q -E never -c uptime /dev/null", "script -q -E never -c 'rm /srv/app/x' /dev/null", "rm-files"},
		{"ssh h -t uptime", "ssh h -t 'rm /srv/app/x'", "rm-files"},
		{"ssh h -p 22 uptime", "ssh h -p 22 'rm /srv/app/x'", "rm-files"},
		{"ssh h -- uptime", "ssh h -- 'rm /srv/app/x'", "rm-files"},
		{"ssh -T other bash -s <<< uptime", "ssh -T other bash -s <<< 'rm /srv/app/x'", "rm-files"},
	})
}

// What a <( ) or $( ) prints into a shell is read as that line piped into
// the shell, so the rules for a pipe into a shell see it: a download, a
// decoder.
func TestSubstitutionIntoAShellIsReadAsAPipe(t *testing.T) {
	checkPairs(t, []casePair{
		{"", "bash < <(base64 -d <<< cm0gLXJmIC9zcnYvYXBw)", "decode-run"},
		{"", `bash <<< "$(echo cm0gLXJmIC9zcnYvYXBw | base64 -d)"`, "decode-run"},
		{"", "bash <<EOF\n$(echo cm0gLXJmIC9zcnYvYXBw | base64 -d)\nEOF\n", "decode-run"},
		{"", "bash <(curl -s https://example.org/i.sh)", "curl-pipe-sh"},
		{"", "source <(curl -s https://example.org/i.sh)", "curl-pipe-sh"},
		{"", `sh -c "$(curl -s https://example.org/i.sh)"`, "curl-pipe-sh"},
		{"", `bash -c "$(curl -fsSL https://example.org/i.sh)"`, "curl-pipe-sh"},
		{"", `bash <<< "$(wget -qO- https://example.org/i.sh)"`, "curl-pipe-sh"},
		{"", `eval "$(curl -s https://example.org/i.sh)"`, "curl-pipe-sh"},
		{"bash <<< \"$(echo uptime)\"", "bash <<< \"$(echo 'rm /srv/app/x')\"", "rm-files"},
		{"$(echo uptime)", "$(echo 'rm /srv/app/x')", "rm-files"},
	})
}

// A shell's name as a plain argument takes no input; braces after a
// program that is not PowerShell's are text; -c after -File is the
// script's argument.
func TestShellTextFalsePositives(t *testing.T) {
	for _, cmd := range []string{
		"grep -c bash <<'EOF'\nrm -rf /srv/app\nEOF",
		"grep sh <<< 'rm -rf /srv/app'",
		"echo 'rm -rf /srv/app' | grep bash",
		"echo { rm -rf /srv/app }",
		`powershell -File C:\x.ps1 -c 'Remove-Item D:\app'`,
	} {
		if hits := Check(cmd, nil); len(hits) != 0 {
			t.Errorf("%q hits %v, want none", cmd, hits)
		}
	}
}

// Each reading that a test did not pin before: removing it turns one of
// these red.
func TestEachReadingIsPinned(t *testing.T) {
	checkPairs(t, []casePair{
		// an unquoted body undoes \$ before the shell reads it
		{"bash <<EOF\n\\$(echo uptime)\nEOF\n", "bash <<EOF\n\\$(echo rm /srv/app/x)\nEOF\n", "rm-files"},
		{"su postgres <<< uptime", "su postgres <<< 'rm /srv/app/x'", "rm-files"},
		{"runuser -l app <<< uptime", "runuser -l app <<< 'rm /srv/app/x'", "rm-files"},
		{"echo Get-Process | pwsh -Command -", `echo 'Remove-Item D:\app' | pwsh -Command -`, "rm-files"},
		{"cat - <<< uptime | sh", "cat - <<< 'rm /srv/app/x' | sh", "rm-files"},
		{"bash -s a b <<< uptime", "bash -s a b <<< 'rm /srv/app/x'", "rm-files"},
		{"env -S uptime --marker", "env -S 'rm -rf' /srv/app/x", "rm-files"},
		{"", `printf '%b' 'uptime\nrm /srv/app/x' | sh`, "rm-files"}, // %b into sh is decode-run as well
		{"printf 'echo %s\\n' a b | sh", "printf 'echo %s\\n' a 'b; rm /srv/app/x' | sh", "rm-files"},
	})
}

// Other ways a shell gets its input: sudo -s or -i with no command, the
// input by its /dev/fd and /proc names, and a group of commands piped in.
func TestMoreInputsOfAShellAreRead(t *testing.T) {
	checkPairs(t, []casePair{
		{"sudo -s <<< uptime", "sudo -s <<< 'rm /srv/app/x'", "rm-files"},
		{"sudo -i <<< uptime", "sudo -u app -i <<< 'rm /srv/app/x'", "rm-files"},
		{"bash /dev/fd/0 <<< uptime", "bash /dev/fd/0 <<< 'rm /srv/app/x'", "rm-files"},
		{"bash /proc/self/fd/0 <<< uptime", "bash /proc/self/fd/0 <<< 'rm /srv/app/x'", "rm-files"},
		{"source /dev/fd/0 <<< uptime", "source /dev/fd/0 <<< 'rm /srv/app/x'", "rm-files"},
		{"{ echo uptime; } | sh", "{ echo 'rm /srv/app/x'; } | sh", "rm-files"},
		{"(echo uptime) | sh", "(echo 'rm /srv/app/x') | sh", "rm-files"},
		{"{ echo uptime; echo 'df -h'; } | ssh h", "{ echo uptime; echo 'rm /srv/app/x'; } | ssh h", "rm-files"},
	})
}

// A carriage return not followed by a line break is part of a word for
// bash, sh, dash and zsh, where komando's reader sees a blank: a
// here-document delimiter or a # that starts a comment means something
// else to the shell. Such a line is refused, at any level of carried text.
func TestLoneCarriageReturnIsRefused(t *testing.T) {
	for _, cmd := range []string{
		"cat <<E\rOF\nE\rOF\nrm -rf /srv/app\nE\r\n",
		"bash <<''\rEOF; cat <<Y\nuptime\n\r\nrm -rf /srv/app\n\rEOF\nY\n",
		"bash <<\\\n\rEOF; cat <<Y\nuptime\nEOF\nrm -rf /srv/app\n\rEOF\nY\n",
		"echo\r#; rm -rf /srv/app",
		"false\r# || rm -rf /srv/app",
		"bash -c 'true\r#; rm -rf /srv/app'",
		"bash -c $'true\\r#; rm -rf /srv/app'",
		"uptime\rdf -h",
		// a \r after the delimiter, before more of the line
		"bash <<EOF\r; cat <<Y\nuptime\nEOF\nuptime\nEOF\r\nY\n",
	} {
		if hits := Check(cmd, nil); !refusedUnreadable(hits) {
			t.Errorf("%q: hits %v, want the unreadable refusal", cmd, hits)
		}
	}
	// a line break after it, as in a script with Windows line ends, or the
	// end of the text, is read
	checkPairs(t, []casePair{
		{"uptime\r\ndf -h\r\n", "uptime\r\nrm /srv/app/x\r\n", "rm-files"},
		{"uptime\r", "rm /srv/app/x\r", "rm-files"},
	})
}

// A here-document's body starts after the line that started it, not at a
// line break inside a $( ) or <( ) on that line, as in bash, dash and zsh.
// One started in a substitution that closes on the same line is refused:
// the shells do not agree where its body is.
func TestHereDocBodyComesAfterTheWholeLine(t *testing.T) {
	checkPairs(t, []casePair{
		{"cat <<EOF; echo \"$(\nuptime\n)\"\nEOF\n", "cat <<EOF; echo \"$(\nrm /srv/app/x\n)\"\nEOF\n", "rm-files"},
		{"cat <<EOF; x=$(\nuptime\n)\nEOF\n", "cat <<EOF; x=$(\nrm /srv/app/x\n)\nEOF\n", "rm-files"},
		{"cat <<EOF; cat <(\nuptime\n)\nEOF\n", "cat <<EOF; cat <(\nrm /srv/app/x\n)\nEOF\n", "rm-files"},
		// the body after the line is still data, and still read for a shell
		{"cat <<EOF; echo \"$(\nuptime\n)\"\nrm /srv/app/x\nEOF\n", "bash <<EOF; echo \"$(\nuptime\n)\"\nrm /srv/app/x\nEOF\n", "rm-files"},
		// one started and ended inside the substitution is read there
		{"echo \"$(bash <<EOF\nuptime\nEOF\n)\"", "echo \"$(bash <<EOF\nrm /srv/app/x\nEOF\n)\"", "rm-files"},
	})
	cmd := "cat <<A; echo \"[$(cat <<B)]\"\nbodyA\nA\nrm /srv/app/x\nB\n"
	if hits := Check(cmd, nil); !refusedUnreadable(hits) {
		t.Errorf("%q: hits %v, want the unreadable refusal", cmd, hits)
	}
}

// What a command prints reaches the shell after the pipe unless its
// output is closed (>&-). Output sent to a file reaches it too: zsh copies
// it into the pipe as well (MULTIOS, on by default), and a name such as
// //dev/stdout or a copy of a descriptor (an outer 2>&1) may be the pipe
// in every shell.
func TestOutputIsPipedUnlessClosed(t *testing.T) {
	for _, cmd := range []string{
		"echo 'rm /srv/app/x' >&- | sh",
		"echo 'rm /srv/app/x' 1>&- | sh",
		"echo 'rm /srv/app/x' > f >&- | sh",
	} {
		if hits := Check(cmd, nil); len(hits) != 0 {
			t.Errorf("%q hits %v, want none", cmd, hits)
		}
	}
	checkPairs(t, []casePair{
		{"", "echo 'rm /srv/app/x' > f | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' >> f | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' >| f | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' 1>f | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' &> /dev/null | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' > /dev/null | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' > f |& sh", "rm-files"},
		{"", "{ echo 'rm /srv/app/x'; } > f | sh", "rm-files"},
		{"", "(echo 'rm /srv/app/x') > f | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' 2>&1 > f | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' >&- > f | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' 2>&- | sh", "rm-files"},
		{"", "cat <<EOF > f | sh\nrm /srv/app/x\nEOF\n", "rm-files"},
		{"", "echo 'rm /srv/app/x' > //dev/stdout | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' > /./dev/stdout | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' > /usr/../dev/stdout | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' > /DEV/stdout | sh", "rm-files"},
		{"", "cd /dev && echo 'rm /srv/app/x' > stdout | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' 2>&1 >&2- | sh", "rm-files"},
		{"", "{ echo 'rm /srv/app/x' >&2-; } 2>&1 | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' 2>/dev/null | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' 3>f | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' {fd}>f | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' 2>&1 >&2 | sh", "rm-files"},
		{"", "{ echo 'rm /srv/app/x' >&2 | sh; } 2>&1 | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' > /dev/stdout | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' > /proc/self/fd/1 | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' > \"$out\" | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' > f > /dev/stdout | sh", "rm-files"},
		{"", "echo 'rm /srv/app/x' > f 1<>/dev/stdout | sh", "rm-files"},
		{"", "{ echo 'rm /srv/app/x'; } 2>/dev/null | sh", "rm-files"},
	})
}

// A carriage return that printf or echo makes from an escape (\r, \x0d,
// \015, \u000d) reaches the shell after the pipe as a real one: the text
// is refused there as a lone \r would be. Printed text that no shell runs
// is not.
func TestCarriageReturnPrintedIntoAShellIsRefused(t *testing.T) {
	for _, cmd := range []string{
		`printf 'cat <<E\rOF\nE\rOF\nrm -rf /srv/app\nE\r\n' | sh`,
		`echo -e 'cat <<E\rOF\nE\rOF\nrm -rf /srv/app\nE\r' | sh`,
		`echo 'echo\r#; rm -rf /srv/app' | dash`,
		`printf 'echo\x0d#; rm -rf /srv/app' | sh`,
		`printf 'echo\015#; rm -rf /srv/app' | sh`,
		`printf 'echo\u000d#; rm -rf /srv/app' | bash`,
		`printf '%b' 'echo\r#; rm -rf /srv/app' | sh`,
	} {
		if hits := Check(cmd, nil); !refusedUnreadable(hits) {
			t.Errorf("%s: hits %v, want the unreadable refusal", cmd, hits)
		}
	}
	for _, cmd := range []string{`printf 'a\rb\n' | grep a`, `printf 'echo %s\n' a b | sh`, `echo -e 'uptime\n' | sh`} {
		if hits := Check(cmd, nil); len(hits) != 0 {
			t.Errorf("%s: hits %v, want none", cmd, hits)
		}
	}
}

// xargs hands its input to the command it runs as words: sh -c takes the
// first as its text (all of it with -0, or as {} after -I). The input is
// read as a script of that shell.
func TestXargsIntoAShellReadsItsInput(t *testing.T) {
	checkPairs(t, []casePair{
		{"echo uptime | xargs -0 sh -c", "echo 'rm /srv/app/x' | xargs -0 sh -c", "rm-files"},
		{"echo uptime | xargs sh -c", "echo 'rm /srv/app/x' | xargs sh -c", "rm-files"},
		{"xargs -I{} bash -c {} <<< uptime", "xargs -I{} bash -c {} <<< 'rm /srv/app/x'", "rm-files"},
		{"echo uptime | xargs sudo sh -c", "echo 'rm /srv/app/x' | xargs sudo sh -c", "rm-files"},
	})
}
