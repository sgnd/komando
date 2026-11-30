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
	}, false)
}
