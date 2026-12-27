package cli

import (
	"encoding/base64"
	"errors"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/sgnd/komando/internal/out"
)

// psLineInText matches a Windows hook line as it stands in a settings file.
var psLineInText = regexp.MustCompile(regexp.QuoteMeta(psHookProgram+psHookOptions) + `[A-Za-z0-9+/=]+`)

// hookText is a settings file's text with every Windows hook line written
// out as its script, so a test reads "guide guard --for h" on every system.
func hookText(s string) string {
	return psLineInText.ReplaceAllStringFunc(s, func(line string) string {
		if script, ok := psHookScript(line); ok {
			return script
		}
		return line
	})
}

// withHookOS runs the rest of the test with hookOS set to goos.
func withHookOS(t *testing.T, goos string) {
	t.Helper()
	was := hookOS
	hookOS = goos
	t.Cleanup(func() { hookOS = was })
}

// The Windows hook line is Windows PowerShell with the script encoded, so
// cmd, PowerShell and Git Bash all pass it on unchanged; the script it
// carries is fixed word for word.
func TestWindowsGuardHookLineText(t *testing.T) {
	withHookOS(t, "windows")
	prog := `C:\Users\it's me\komando.exe`
	line := guardHookLine(prog, "codex")
	words := strings.Fields(line)
	if want := []string{psHookProgram, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"}; len(words) != 8 || !slices.Equal(words[:7], want) {
		t.Fatalf("line %q, want the words %q and the script", line, want)
	}
	script, ok := psHookScript(line)
	if !ok {
		t.Fatalf("the script of %q cannot be read", line)
	}
	want := `try {` +
		`try {$u = New-Object System.Text.UTF8Encoding $false; [Console]::InputEncoding = $u; [Console]::OutputEncoding = $u; $OutputEncoding = $u} catch {}; ` +
		`$in = [Console]::In.ReadToEnd(); ` +
		`$out = $in | & 'C:\Users\it''s me\komando.exe' guide guard --for codex; ` +
		`if ($LASTEXITCODE -ne 0) { throw 'komando failed' }; ` +
		`[Console]::Out.Write(($out -join "` + "`" + `n")); exit 0` +
		`} catch {` +
		`Write-Output '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"komando''s agent guard: it did not run, so the call is refused: run komando doctor"}}'; ` +
		`try {[Console]::Error.WriteLine('komando guard: it did not run, so the call is refused: run komando doctor')} catch {}` +
		`}; exit 2`
	if script != want {
		t.Errorf("script:\n%s\nwant:\n%s", script, want)
	}
	if got, wrapped := hookLineProgram(line); got != prog || !wrapped {
		t.Errorf("hookLineProgram: %q %v", got, wrapped)
	}
	if !isGuardEntry(map[string]any{"hooks": []any{map[string]any{"command": line}}}) {
		t.Error("the line is not found as komando's guard")
	}
}

// Every step that can fail (reading the call, starting komando, its exit
// code, writing the answer) sits inside the try. The catch uses only
// Write-Output, which works in ConstrainedLanguage mode too, and the
// script's last statement is exit 2, so a guard that cannot run, or a catch
// that fails, still refuses the call.
func TestWindowsGuardHookLineRefusesWhenTheGuardCannotRun(t *testing.T) {
	withHookOS(t, "windows")
	for _, h := range []string{"claude", "cursor", "gemini", "codex"} {
		script, ok := psHookScript(guardHookLine(`C:\k\komando.exe`, h))
		if !ok {
			t.Fatalf("%s: no script", h)
		}
		if !strings.HasSuffix(script, "}; exit 2") {
			t.Errorf("%s: exit 2 is not the last statement: %q", h, script)
		}
		body, ok := strings.CutSuffix(script, "; exit 2")
		try, catch, found := strings.Cut(body, "} catch {Write-Output ")
		if !ok || !found || !strings.HasPrefix(try, "try {") || !strings.HasSuffix(try, "exit 0") {
			t.Fatalf("%s: not one try, catch and exit 2: %q", h, script)
		}
		if want := out.PSQ(hookRefusal(h)) + "; try {[Console]::Error.WriteLine(" + out.PSQ("komando guard: "+guardDidNotRun) + ")} catch {}}"; catch != want {
			t.Errorf("%s: the catch is %q, want Write-Output and the guarded reason: %s", h, catch, want)
		}
		for _, step := range []string{"ReadToEnd()", "& 'C:\\k\\komando.exe' guide guard --for " + h, "$LASTEXITCODE -ne 0", "[Console]::Out.Write(($out"} {
			if !strings.Contains(try, step) {
				t.Errorf("%s: %q is not inside the try", h, step)
			}
		}
		if !strings.Contains(try, "try {$u = New-Object System.Text.UTF8Encoding $false; [Console]::InputEncoding = $u; [Console]::OutputEncoding = $u; $OutputEncoding = $u} catch {}") {
			t.Errorf("%s: the encodings are not in a try of their own: %q", h, try)
		}
	}
}

// Only the exact line komando writes is read as its guard: a line with
// the same program but another script is not.
func TestWindowsGuardHookLineIsReadExactly(t *testing.T) {
	withHookOS(t, "windows")
	line := guardHookLine(`C:\k\komando.exe`, "gemini")
	if prog, ok := psHookProgramOf(line); !ok || prog != `C:\k\komando.exe` {
		t.Errorf("the line komando writes: %q %v", prog, ok)
	}
	script, _ := psHookScript(line)
	other := strings.Replace(script, "; exit 2", "; exit 0", 1)
	u := utf16.Encode([]rune(other))
	b := make([]byte, 0, 2*len(u))
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	changed := psHookProgram + psHookOptions + base64.StdEncoding.EncodeToString(b)
	if _, ok := psHookProgramOf(changed); ok || isPSGuardLine(changed) {
		t.Error("a changed script is read as komando's line")
	}
}

// doctor on Windows: the closed line is fine, the old open line is old,
// and the warning that the hook lets a call through is gone.
func TestWindowsGuardHookDoctor(t *testing.T) {
	unixOnly(t, "program checks read Unix modes")
	withHookOS(t, "windows")
	prog := fakeKomando(t, t.TempDir(), "komando", "exit 0")
	if p := guardHookProblem(guardHookLine(prog, "claude")); p != "" {
		t.Errorf("the closed line: %q", p)
	}
	if p := guardHookProblem(shellQuote(prog) + " guide guard"); !strings.Contains(p, "old hook line") {
		t.Errorf("the old line: %q", p)
	}
	if p := guardHookProblem(guardHookLine(filepath.Join(t.TempDir(), "gone"), "claude")); !strings.HasSuffix(p, "every tool call is refused") {
		t.Errorf("the closed line, program gone: %q", p)
	}
	var lines []string
	agentGuardChecks([]string{"/x/.claude/skills/komando/SKILL.md"}, func(name string, ok bool, detail string, _ ...string) {
		lines = append(lines, name+": "+detail)
	})
	if slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, "lets a call through") }) {
		t.Errorf("doctor still says the hook lets a call through: %q", lines)
	}
	if !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, "agent_guard_windows: ") }) {
		t.Errorf("doctor's line on program modes is gone: %q", lines)
	}
}

// On Windows itself the line runs: a missing komando gives the deny.
func TestWindowsGuardHookLineRuns(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("runs Windows PowerShell")
	}
	for _, h := range []string{"claude", "codex"} {
		w := strings.Fields(guardHookLine(filepath.Join(t.TempDir(), "gone.exe"), h))
		cmd := exec.Command(w[0], w[1:]...)
		cmd.Stdin = strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"ls"}}`)
		b, err := cmd.Output()
		// the refusal is the deny on stdout (Write-Output ends it with a
		// line break) and exit status 2
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 {
			t.Errorf("%s: %v, want exit status 2", h, err)
		}
		if want := strings.TrimSpace(string(guardAnswer(h, deny(guardDidNotRun)))); strings.TrimRight(string(b), "\r\n") != want {
			t.Errorf("%s: %q, want %q", h, b, want)
		}
	}
}

// Inside WSL doctor says that an agent on Windows runs without the guard.
func TestDoctorInsideWSL(t *testing.T) {
	for _, c := range []struct {
		release string
		warn    bool
	}{
		{"5.15.167.4-microsoft-standard-WSL2\n", true},
		{"4.4.0-19041-Microsoft\n", true},
		{"6.8.0-49-generic\n", false},
		{"", false},
	} {
		var lines []string
		wslCheck(func() string { return c.release }, func(name string, ok bool, detail string, _ ...string) {
			lines = append(lines, name+": "+detail)
		})
		if got := len(lines) == 1 && strings.HasPrefix(lines[0], "agent_guard_wsl: ") && strings.Contains(lines[0], "without komando's guard"); got != c.warn {
			t.Errorf("%q: %q", c.release, lines)
		}
	}
}
