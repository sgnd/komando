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
		`source <(echo 'CMD')`,
		`. <(printf '%s\n' 'CMD')`,
		`sh < <(echo 'CMD')`,
		`bash /dev/stdin < <(echo 'CMD')`,
	})
	// a program's output komando cannot know is read as that program
	// piped into a shell: nothing here names a protected file
	home, _ := guardLineHome(t)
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
