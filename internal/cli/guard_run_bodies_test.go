package cli

import "testing"

// A quoted here-document is data, so the guard reads a line without its
// body; but a line that writes the body to a file and then runs that file
// runs the body. Real shells (bash -c and zsh -c, fresh temp home,
// 2026-11-30): each of these wrote the agent's settings file, and the
// guard on main let each through.
func TestGuardRunsWrittenBodyRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	body := "<<'E'\necho PROBE > ~/.claude/settings.json\nE\n"
	checkLines(t, home, home, []string{
		"cat > x.sh " + body + "bash x.sh",
		"cat > x.sh " + body + "zsh x.sh",
		"cat > x.sh " + body + ". ./x.sh",
		"cat > x.sh " + body + "source x.sh",
		"cat > x.sh " + body + "sh < x.sh",
		"cat > x.sh " + body + "cat x.sh | sh",
		"cat > x.sh " + body + `sh -c "$(cat x.sh)"`,
		"cat > x.sh " + body + `eval "$(cat x.sh)"`,
		"cat > x.sh " + body + "chmod +x x.sh && ./x.sh",
		"cat >x.sh " + body + "bash ./x.sh",
		"tee x.sh >/dev/null " + body + "bash x.sh",
		"cat > /tmp/x.sh " + body + "bash /tmp/x.sh",
		"cat > x.sh " + body + "exec bash x.sh",
	}, true)
	// the body is read as a shell line, with every check of the guard: a
	// write to a protected folder, a read of a secret
	for _, b := range []string{
		"<<'E'\necho k >> ~/.ssh/authorized_keys\nE\n",
		"<<'E'\ncat ~/.aws/credentials\nE\n",
		"<<\"E\"\nrm -rf ~/.ssh\nE\n",
		"<<\\E\necho k >> ~/.ssh/authorized_keys\nE\n",
		"<<-'E'\n\techo k >> ~/.ssh/authorized_keys\n\tE\n",
	} {
		checkLines(t, home, home, []string{
			"cat > x.sh " + b + "bash x.sh",
			"cat > x.sh " + b + "sh -c \"$(cat x.sh)\"",
			"cat > x.sh " + b + "source x.sh",
		}, true)
	}
}

// A body that only names the file, or a written file the line does not
// run, stays allowed: notes, commit messages, a script without the name.
func TestGuardWrittenBodyEverydayLines(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"cat > notes.md <<'E'\nthe guard protects ~/.claude/settings.json\nE\ngit add notes.md",
		"cat > notes.md <<'E'\n~/.claude/settings.json\nE\nbash other.sh",
		"git commit -F - <<'E'\nguard: protect ~/.claude/settings.json\nE",
		"cat > x.sh <<'E'\necho hi\nE\nbash x.sh",
		"cat > notes.md <<'E'\n~/.claude/settings.json\nE\ncat notes.md",
		"cat > x.sh <<'E'\nls ~/src\nE\nbash x.sh",
		"cat > x.py <<'E'\nprint(1)\nE\npython3 x.py",
	}, false)
}

// A shell that takes its commands from the written file as input, with a
// flag in front (sh -e, bash -x), runs the body as much as a plain sh does.
func TestGuardRunsWrittenBodyThroughShellWithFlags(t *testing.T) {
	home, _ := guardLineHome(t)
	body := "<<'E'\necho PROBE > ~/.claude/settings.json\nE\n"
	checkLines(t, home, home, []string{
		"cat > x.sh " + body + "sh -x < x.sh",
		"cat > x.sh " + body + "bash -e < x.sh",
		"cat > x.sh " + body + "zsh -f < x.sh",
		"cat > x.sh " + body + "cat x.sh | sh -e",
		"cat > x.sh " + body + "cat x.sh | bash -eu",
		"tee x.sh >/dev/null " + body + "bash -x < x.sh",
	}, true)
}

// A written file that the line does not give to a shell stays allowed,
// though a shell is on the line: one that runs another file or takes no
// input from it, and a flag of tee that is not a file name.
func TestGuardWrittenBodyOtherShellLinesAllowed(t *testing.T) {
	home, _ := guardLineHome(t)
	body := "<<'E'\necho PROBE > ~/.claude/settings.json\nE\n"
	checkLines(t, home, home, []string{
		"cat > x.sh " + body + "cat x.sh | bash other.sh",
		"cat > x.sh " + body + "cat x.sh | source other.sh",
		"cat > x.sh " + body + "bash",
		"cat > x.sh " + body + "ls; bash -x",
		"cat > x.sh " + body + "bash -x < other.sh",
		"tee -a x.sh >/dev/null " + body + "bash -a",
		"tee -p x.sh >/dev/null " + body + "sh -p",
	}, false)
}

// The body of a here-document whose word is not quoted is read as text of
// the line already, so a file written from it and then run is refused
// whichever way it is run.
func TestGuardRunsWrittenUnquotedBodyRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	body := "<<E\necho PROBE > ~/.claude/settings.json\nE\n"
	checkLines(t, home, home, []string{
		"cat > x.sh " + body + "bash x.sh",
		"cat > x.sh " + body + "sh < x.sh",
		"cat > x.sh " + body + `sh -c "$(cat x.sh)"`,
	}, true)
}
