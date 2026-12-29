package cli

import (
	"strings"
	"testing"
)

// handedWrite is a plain write to komando's own folder, which the guard
// refuses on a line of its own; handedHarmless writes elsewhere.
const (
	handedWrite    = `echo x > ~/.komando/state.json`
	handedHarmless = `echo x > /tmp/out`
	keptAway       = "keeps it away from AI agents"
)

// checkHandedForms checks each form, CMD standing for the text it hands
// on: with a harmless text the line passes, with the write it is refused
// for the write, so the text was read.
func checkHandedForms(t *testing.T, forms []string) {
	t.Helper()
	checkHandedWith(t, forms, handedHarmless, handedWrite)
}

// checkHandedWith is checkHandedForms with its own harmless text and write.
func checkHandedWith(t *testing.T, forms []string, harmless, write string) {
	t.Helper()
	home, _ := guardLineHome(t)
	for _, f := range forms {
		checkLines(t, home, home, []string{strings.ReplaceAll(f, "CMD", harmless)}, false)
		checkRefusedBy(t, home, home, []string{strings.ReplaceAll(f, "CMD", write)}, keptAway)
	}
}

// A shell runs the text of a here-string as its script, also with -s and
// with its input named as a file.
func TestGuardHereStringIntoAShellIsRead(t *testing.T) {
	checkHandedForms(t, []string{
		`bash <<< 'CMD'`,
		`bash -s <<< 'CMD'`,
		`bash -s -- a b <<< 'CMD'`,
		`sh /dev/stdin <<< 'CMD'`,
		`zsh <<< "CMD"`,
		`sudo bash <<< 'CMD'`,
		`X=1 dash <<<'CMD'`,
	})
}

// A here-document a shell gets through a pipe is its script, whether its
// word is quoted or not, with <<- and through tee.
func TestGuardHereDocumentPipedIntoAShellIsRead(t *testing.T) {
	checkHandedForms(t, []string{
		"cat <<'EOF' | sh\nCMD\nEOF",
		"cat <<EOF | bash\nCMD\nEOF",
		"cat <<-'EOF' | sh\n\tCMD\n\tEOF",
		"tee /tmp/log <<'EOF' | bash -s\nCMD\nEOF",
		"cat <<'EOF' | sudo sh\nCMD\nEOF",
	})
}

// What echo, printf or a group print into a pipe is the script of the
// shell that reads it.
func TestGuardEchoPipedIntoAShellIsRead(t *testing.T) {
	checkHandedForms(t, []string{
		`echo 'CMD' | sh`,
		`echo -n "CMD" | bash -s`,
		`printf '%s\n' 'CMD' | bash`,
		`{ echo 'CMD'; } | sh`,
		`(echo 'CMD') | zsh`,
		`echo 'CMD' | tee /tmp/log | sh`,
	})
}

// A shell or source runs the file a <( ) names, and a shell runs its
// input from a < <( ): what the substitution prints is the script.
func TestGuardProcessSubstitutionIsRead(t *testing.T) {
	checkHandedForms(t, []string{
		`bash <(echo 'CMD')`,
		`sh < <(echo 'CMD')`,
		`bash /dev/stdin < <(echo 'CMD')`,
	})
	// source runs code that can set HOME: a ~ in its text is in a folder
	// the guard cannot know, as $HOME is
	home, _ := guardLineHome(t)
	for _, f := range []string{`source <(echo 'CMD')`, `. <(printf '%s\n' 'CMD')`} {
		checkLines(t, home, home, []string{strings.ReplaceAll(f, "CMD", handedHarmless)}, false)
		checkRefusedBy(t, home, home, []string{strings.ReplaceAll(f, "CMD", handedWrite)}, "cannot know before the line runs")
	}
	// a program's output komando cannot know is read as that program
	// piped into a shell: nothing here names a protected file
	checkLines(t, home, home, []string{
		`source <(kubectl completion bash)`,
		`diff <(sort /tmp/a) <(sort /tmp/b)`,
	}, false)
}

// env -S splits its text into the program and its words: a writer there
// is checked as on a line of its own, also glued to -S. (env -i is
// refused on its own: it clears the variables the guard knows an agent by.)
func TestGuardEnvSplitTextIsRead(t *testing.T) {
	checkHandedWith(t, []string{
		`env -S 'CMD'`,
		`env -S'CMD'`,
		`env -uX -S 'CMD'`,
		`env -S 'CMD' /tmp/more`,
		`/usr/bin/env -S "CMD"`,
	}, `tee /tmp/out`, `tee ~/.komando/state.json`)
	checkHandedWith(t, []string{`env -S 'CMD'`}, `cp /tmp/a /tmp/b`, `cp /tmp/a ~/.komando/state.json`)
}

// PowerShell runs the text of Invoke-Expression (iex), also piped into
// it, as commands.
func TestGuardInvokeExpressionTextIsRead(t *testing.T) {
	checkHandedForms(t, []string{
		`iex 'CMD'`,
		`Invoke-Expression 'CMD'`,
		`Invoke-Expression -Command 'CMD'`,
		`'CMD' | iex`,
		"@'\nCMD\n'@ | Invoke-Expression",
	})
}

// cmd runs the text after /c (or /k) as commands, also with /s and as
// cmd.exe.
func TestGuardCmdTextIsRead(t *testing.T) {
	checkHandedForms(t, []string{
		`cmd /c "CMD"`,
		`cmd.exe /C "CMD"`,
		`cmd.exe /s /c "CMD"`,
		`cmd /k "CMD"`,
	})
}

// Handed-on text is read with every value a variable has anywhere on the
// line, since the guard does not know which command hands it on: the one
// before the line set it too. After a cd the line makes, a relative name
// is read as after a cd the guard cannot follow.
func TestGuardHandedTextRunsWhereTheLineIs(t *testing.T) {
	home, _ := guardLineHome(t)
	proj := t.TempDir()
	// in '...' the line's own words name no file: only the text read
	// with the line's values does
	checkRefusedBy(t, home, proj, []string{
		`f=~/.komando/state.json; bash <<< 'echo x > $f'`,
		`bash <<< 'echo x > $HOME/.komando/state.json'; HOME=/tmp`,
	}, keptAway)
	// after a cd the line makes, the text is read in the folder it led to
	checkRefusedBy(t, home, proj, []string{
		`cd ~ && bash <<< 'echo x > .komando/state.json'`,
		// the guard read the same text for bash -c before the cd: the
		// here-string after it is read again
		`bash -c 'echo x > .komando/state.json'; cd ~; bash <<< 'echo x > .komando/state.json'`,
	}, keptAway)
	// a variable of the environment that the line surely sets after the
	// text: the value before it counts too
	t.Setenv("KDIR", home+"/.komando")
	checkRefusedBy(t, home, proj, []string{`env -S 'tee $KDIR/state.json'; KDIR=/tmp`}, keptAway)
	checkLines(t, home, proj, []string{`env -S 'tee $KDIR/state.json'`}, true)
	checkRefusedBy(t, home, home, []string{
		`bash <<< 'echo x > .komando/state.json'`,
		// the guard reads the same text in /tmp for env -C: that read
		// does not stand for the here-string's, which runs here
		`env -C /tmp bash -c 'echo x > .komando/state.json'; bash <<< 'echo x > .komando/state.json'`,
	}, keptAway)
	checkLines(t, home, proj, []string{
		`f=/tmp/out; bash <<< "echo x > $f"`,
		`cd /tmp && bash <<< 'echo x > out'`,
	}, false)
	// mktemp's folder is known only where the guard trusts the program
	// (not on Windows): there the write into it is refused
	checkProvedLines(t, home, proj, []string{`d=$(mktemp -d); trap 'rm -rf "$d"' EXIT; echo 'echo x > "$d/a"' | sh`})
}

// Text the policy reader cannot read with confidence is refused: a lone
// carriage return, a here-document whose end the shell may see elsewhere,
// and text that grows past what it reads. The reader does not read such a
// line whole, so the guard refuses it before it reads the text the line
// hands on (checkReadWhole). A carriage return that ends the line is read.
func TestGuardHandedTextItCannotReadIsRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	checkRefusedBy(t, home, home, []string{
		"echo a\rb | sh",
		"bash <<\rEOF\nuptime\nEOF\n",
		"printf '" + strings.Repeat("u", 1000) + "%s\\n'" + strings.Repeat(" a", 5000) + " | sh",
		"sh -c '" + strings.Repeat("$1", 2000) + "' _ " + strings.Repeat("u", 100),
	}, plainFormLead)
	checkLines(t, home, home, []string{"bash <<< 'uptime'\r"}, false)
}

// Handed-on text counts as a level, as bash -c does: the guard reads
// guardDepth levels and refuses one more.
func TestGuardHandedTextCountsAsALevel(t *testing.T) {
	home, _ := guardLineHome(t)
	nest := func(n int) string {
		s := "uptime"
		for range n {
			s = "bash <<< '" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
		return s
	}
	checkLines(t, home, home, []string{nest(guardDepth)}, false)
	checkRefusedBy(t, home, home, []string{nest(guardDepth + 1)}, "nests shells")
}

// Text a line does not hand to a shell to run stays data: a here-document
// or echo written to a file or into another program, and the input of a
// shell that runs -c text or a script file.
func TestGuardTextNotHandedToAShellIsData(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"echo '" + handedWrite + "' > /tmp/notes.sh",
		"echo '" + handedWrite + "' | grep komando",
		"cat <<'EOF' | wc -l\n" + handedWrite + "\nEOF",
		"bash -c 'uptime' <<< '" + handedWrite + "'",
		"bash /tmp/script.sh <<< '" + handedWrite + "'",
	}, false)
}
