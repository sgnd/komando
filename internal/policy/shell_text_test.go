package policy

import (
	"slices"
	"strings"
	"testing"
)

// The policy reads the text a command hands to a shell or a program that
// runs it, wherever that text is carried: the input of a shell (a
// here-string, a here-document, the output of echo or cat piped in), a file
// a shell reads that is the output of <( ), and the text of programs that
// pass it on to a shell (env -S, ssh, flock -c, watch, cmd /c, PowerShell).
// A rule inside that text hits its rule, the same as in sh -c '...'.

// testShells are the shells the cases run with.
var testShells = []string{"bash", "sh", "zsh", "dash"}

// shellQuote puts s in double quotes for a shell. Nested, it doubles the
// backslashes per level, where single quotes would grow fourfold.
func shellQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(s) + `"`
}

// shellTextForm is a way to hand text to a shell: the line that runs text
// with the shell sh.
type shellTextForm struct {
	name string
	line func(sh, text string) string
}

var shellTextForms = []shellTextForm{
	{"here-string", func(sh, text string) string { return sh + " <<< " + shellQuote(text) }},
	{"here-string with -s", func(sh, text string) string { return sh + " -s <<< " + shellQuote(text) }},
	{"here-document", func(sh, text string) string { return sh + " <<'EOF'\n" + text + "\nEOF" }},
	{"unquoted here-document", func(sh, text string) string { return sh + " <<EOF\n" + text + "\nEOF" }},
	{"here-document with tabs", func(sh, text string) string { return sh + " <<-EOF\n\t" + text + "\n\tEOF" }},
	{"here-document piped through cat", func(sh, text string) string { return "cat <<'EOF' | " + sh + "\n" + text + "\nEOF" }},
	{"here-string piped through cat", func(sh, text string) string { return "cat <<< " + shellQuote(text) + " | sudo " + sh }},
	{"echo piped through tee", func(sh, text string) string { return "echo " + shellQuote(text) + " | tee /tmp/log | " + sh }},
	{"process substitution", func(sh, text string) string { return sh + " <(echo " + shellQuote(text) + ")" }},
	{"input from process substitution", func(sh, text string) string { return sh + " < <(printf '%s\\n' " + shellQuote(text) + ")" }},
	{"source of process substitution", func(sh, text string) string { return "source <(echo " + shellQuote(text) + ")" }},
	{"dot of process substitution", func(sh, text string) string { return ". <(echo " + shellQuote(text) + ")" }},
	{"source of its input", func(sh, text string) string { return "source /dev/stdin <<< " + shellQuote(text) }},
	{"shell reads /dev/stdin", func(sh, text string) string { return sh + " /dev/stdin <<< " + shellQuote(text) }},
	{"here-document in sh -c", func(sh, text string) string { return sh + " -c " + shellQuote(sh+" <<'EOF'\n"+text+"\nEOF") }},
	{"env -S", func(sh, text string) string { return "env -S " + shellQuote(text) }},
	{"env -S with its words after", func(sh, text string) string { return "env -S " + shellQuote(text) + " --marker" }},
	{"env --split-string=", func(sh, text string) string { return "env --split-string=" + shellQuote(text) }},
	{"env -S into a shell", func(sh, text string) string { return "env -S " + shellQuote(sh+" -c "+shellQuote(text)) }},
	{"env -iS glued", func(sh, text string) string { return "env -iS" + shellQuote(text) }},
}

// The rules that must hit a delete inside the text: the command reader
// (rm-files) and the line reader (rm-system-dir) both read it.
func TestShellTextIsRead(t *testing.T) {
	for _, c := range shellTextForms {
		for _, sh := range testShells {
			if ids := hitIDs(c.line(sh, "rm /srv/app/x")); !slices.Contains(ids, "rm-files") {
				t.Errorf("%s, %s: hits %v, want rm-files", c.name, sh, ids)
			}
			if ids := hitIDs(c.line(sh, `r\m -rf /etc`)); !slices.Contains(ids, "rm-system-dir") {
				t.Errorf("%s, %s: hits %v, want rm-system-dir", c.name, sh, ids)
			}
			// CheckScript leaves out the carried rules, not the reading
			if hits := CheckScript(c.line(sh, `r\m -rf /etc`), nil); !slices.ContainsFunc(hits, func(r Rule) bool { return r.ID == "rm-system-dir" }) {
				t.Errorf("%s, %s (CheckScript): hits %v, want rm-system-dir", c.name, sh, hits)
			}
		}
	}
}

func TestHarmlessShellTextHitsNothing(t *testing.T) {
	for _, c := range shellTextForms {
		for _, sh := range testShells {
			cmd := c.line(sh, "uptime")
			if hits := Check(cmd, nil); len(hits) != 0 {
				t.Errorf("%s, %s: %q hits %v, want none", c.name, sh, cmd, hits)
			}
		}
	}
}

// Text a shell does not run stays data: a here-document or here-string
// for cat, grep or tee, process substitutions for diff, the input of a
// shell that runs -c text, of ssh with a command, and env without -S.
func TestTextAShellDoesNotRunHitsNothing(t *testing.T) {
	for _, cmd := range []string{
		"cat <<EOF\nrm -rf /srv/app\nEOF",
		"cat <<'EOF' > /tmp/notes\nrm -rf /srv/app\nEOF",
		"grep rm <<< 'rm -rf /srv/app'",
		"tee /tmp/notes <<EOF\nrm -rf /srv/app\nEOF",
		"sudo tee /etc/app.conf <<'EOF'\nrm -rf /srv/app\nEOF",
		"cat <<EOF | grep rm\nrm -rf /srv/app\nEOF",
		"diff <(echo 'rm -rf /srv/app') <(echo uptime)",
		"bash -c 'cat > /tmp/x' <<'EOF'\nrm -rf /srv/app\nEOF",
		"bash script.sh <<< 'rm -rf /srv/app'",
		"ssh other 'cat > /tmp/x' <<'EOF'\nrm -rf /srv/app\nEOF",
		"env FOO=1 uptime",
		"env -S 'python3 -u' app.py",
		"echo 'rm -rf /srv/app' > /tmp/notes",
		"echo 'rm -rf /srv/app' | grep rm",
		"echo { rm -rf /srv/app",
		"at -f /srv/app/job.sh now <<< 'rm -rf /srv/app'",
	} {
		if hits := Check(cmd, nil); len(hits) != 0 {
			t.Errorf("%q hits %v, want none", cmd, hits)
		}
	}
}

// Text komando cannot know (a file, the output of another program) is not
// read, the same as sh FILE: it is neither a hit nor refused as
// unreadable.
func TestOutputOfAnotherProgramIsNotRead(t *testing.T) {
	for _, sh := range testShells {
		for _, cmd := range []string{
			"source <(kubectl completion " + sh + ")",
			sh + " <(cat /srv/app/run.sh)",
			"cat /srv/app/run.sh | " + sh,
			sh + " < /srv/app/run.sh",
		} {
			if hits := Check(cmd, nil); len(hits) != 0 {
				t.Errorf("%q hits %v, want none", cmd, hits)
			}
		}
	}
}

// Programs that hand their text to a shell or to cmd.
func TestTextOfProgramsThatRunItInAShellIsRead(t *testing.T) {
	for _, c := range []struct{ harmless, dangerous string }{
		{"ssh other uptime", "ssh other 'rm -rf /srv/app'"},
		{"ssh -p 2222 -o BatchMode=yes other uptime", "ssh -p 2222 -o BatchMode=yes other rm -rf /srv/app"},
		{"ssh -i ~/.ssh/k -tt other 'sudo uptime'", "ssh -i ~/.ssh/k -tt other 'sudo rm -rf /srv/app'"},
		{"ssh other <<'EOF'\nuptime\nEOF", "ssh other <<'EOF'\nrm -rf /srv/app\nEOF"},
		{"ssh -T other bash -s <<< uptime", "ssh -T other bash -s <<< 'rm -rf /srv/app'"},
		{"flock /tmp/l -c uptime", "flock /tmp/l -c 'rm -rf /srv/app'"},
		{"flock -w 5 /tmp/l --command uptime", "flock -w 5 /tmp/l --command 'rm -rf /srv/app'"},
		{"flock -n /tmp/l uptime", "flock -n /tmp/l rm -rf /srv/app"},
		{"watch -n 5 'df -h'", "watch -n 5 'rm -rf /srv/app'"},
		{"watch df -h", "watch rm -rf /srv/app"},
		{"script -q -c uptime /dev/null", "script -q -c 'rm -rf /srv/app' /dev/null"},
		{"script -q /dev/null uptime", "script -q /dev/null rm -rf /srv/app"},
		{"echo uptime | at now + 1 minute", "echo 'rm -rf /srv/app' | at now + 1 minute"},
		{"batch <<< uptime", "batch <<< 'rm -rf /srv/app'"},
		{"trap 'echo done' EXIT", "trap 'rm -rf /srv/app' EXIT"},
		{`cmd /c "dir D:\app"`, `cmd /c "del /s /q D:\app"`},
		{`cmd.exe /s /c "dir D:\app & ver"`, `cmd.exe /s /c "dir D:\app & rd /s /q D:\app"`},
	} {
		if hits := Check(c.harmless, nil); len(hits) != 0 {
			t.Errorf("%q hits %v, want none", c.harmless, hits)
		}
		if ids := hitIDs(c.dangerous); !slices.Contains(ids, "rm-files") {
			t.Errorf("%q: hits %v, want rm-files", c.dangerous, ids)
		}
	}
}

// PowerShell runs text with Invoke-Expression, -Command and script
// blocks; the PowerShell reading (backticks taken out) reads the same
// forms.
func TestPowerShellTextIsRead(t *testing.T) {
	for _, c := range []struct{ harmless, dangerous string }{
		{`powershell -NoProfile -Command "Get-Process"`, `powershell -NoProfile -Command "Remove-Item -Recurse D:\app"`},
		{`pwsh -c 'Get-Process'`, `pwsh -c 'Remove-Item -Recurse D:\app'`},
		{`powershell.exe -ExecutionPolicy RemoteSigned -com Get-Process`, `powershell.exe -ExecutionPolicy RemoteSigned -com Remove-Item D:\app`},
		{`iex 'Get-Process'`, `iex 'Remove-Item -Recurse D:\app'`},
		{`Invoke-Expression -Command 'Get-Process'`, `Invoke-Expression -Command 'Remove-Item -Recurse D:\app'`},
		{`'Get-Process' | iex`, `'Remove-Item -Recurse D:\app' | iex`},
		{"@'\nGet-Process\n'@ | Invoke-Expression", "@'\nRemove-Item -Recurse D:\\app\n'@ | Invoke-Expression"},
		{`Get-ChildItem D:\app | ForEach-Object { Get-Item $_ }`, `Get-ChildItem D:\app | ForEach-Object { Remove-Item $_ -Recurse }`},
		{`Invoke-Command -ComputerName web1 -ScriptBlock {Get-Process}`, `Invoke-Command -ComputerName web1 -ScriptBlock {Remove-Item D:\app}`},
		// the PowerShell reading: backticks are its escape character
		{"i`ex 'Get-Process'", "i`ex 'Remove-Item -Recurse D:\\app'"},
		{"e`n`v -S 'uptime'", "e`n`v -S 'rm -rf /srv/app'"},
		{"b`ash <<< 'uptime'", "b`ash <<< 'rm -rf /srv/app'"},
	} {
		if hits := Check(c.harmless, nil); len(hits) != 0 {
			t.Errorf("%q hits %v, want none", c.harmless, hits)
		}
		if ids := hitIDs(c.dangerous); !slices.Contains(ids, "rm-files") {
			t.Errorf("%q: hits %v, want rm-files", c.dangerous, ids)
		}
	}
}

// Each form counts as one level of nesting, so text nested past the level
// the readers follow is refused as unreadable, the same as sh -c.
func TestShellTextCountsAsALevel(t *testing.T) {
	for _, c := range shellTextForms {
		nest := func(n int, text string) string {
			for range n {
				text = c.line("bash", text)
			}
			return text
		}
		if strings.HasPrefix(c.name, "here-document") || strings.HasPrefix(c.name, "unquoted") {
			continue // one delimiter cannot nest in itself; nestHereDoc covers here-documents
		}
		if c.name == "env -S into a shell" {
			continue // two levels each: env -S, then sh -c
		}
		if hits := Check(nest(readingDepth, "uptime"), nil); len(hits) != 0 {
			t.Errorf("%s under %d levels: hits %v, want none", c.name, readingDepth, hits)
		}
		if hits := Check(nest(readingDepth+1, "uptime"), nil); !refusedUnreadable(hits) {
			t.Errorf("%s under %d levels: hits %v, want the unreadable refusal", c.name, readingDepth+1, hits)
		}
	}
}

// nestHereDoc puts text under n here-documents into bash, each with its
// own delimiter.
func nestHereDoc(n int, text string) string {
	for i := range n {
		d := "E" + strings.Repeat("X", i)
		text = "bash <<'" + d + "'\n" + text + "\n" + d
	}
	return text
}

// nestHereString puts text under n here-strings into bash.
func nestHereString(n int, text string) string {
	for range n {
		text = "bash <<< " + shellQuote(text)
	}
	return text
}

// nestPipe puts text under n levels of echo ... | bash.
func nestPipe(n int, text string) string {
	for range n {
		text = "echo " + shellQuote(text) + " | bash"
	}
	return text
}
