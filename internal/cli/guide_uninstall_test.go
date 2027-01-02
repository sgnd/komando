package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// A agent skill uninstall that stops for the guard removes nothing, not even the
// skill files, and says so in the audit log; its dry run names the stop.
func TestGuideUninstallStopsBeforeRemovingAnything(t *testing.T) {
	invHome(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // os.UserHomeDir reads USERPROFILE on Windows
	noAgent(t)
	mustRun(t, "agent", "skill", "install")
	skill := filepath.Join(home, ".claude", "skills", "komando", "SKILL.md")
	asAgent(t, false, true)
	d := mustRun(t, "agent", "skill", "uninstall", "--dry-run")
	meta, _ := d["_meta"].(map[string]any)
	if b, _ := meta["would_be_blocked"].(map[string]any); b["code"] != "SAFETY_SETTING" {
		t.Errorf("dry run: meta %v", meta)
	}
	if _, e := invRun(t, "agent", "skill", "uninstall"); e == nil || e.Code != "SAFETY_SETTING" {
		t.Fatalf("an agent removes its guard: %+v", e)
	}
	for _, p := range []string{skill, filepath.Join(home, ".agents", "skills", "komando", "SKILL.md")} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("a stopped uninstall removed %s", p)
		}
	}
	a := mustRun(t, "audit", "list", "--command", "agent.skill.uninstall")
	found := false
	for _, e := range a["entries"].([]any) {
		m := e.(map[string]any)
		if m["ok"] == false && m["blocked"] == "SAFETY_SETTING" && m["dry_run"] == false {
			found = true
		}
	}
	if !found {
		t.Errorf("the stopped run is not in the audit log: %v", a)
	}
}

// Text says what a dry run would do, and asks for a restart only after a
// change, in words that fit install or uninstall.
func TestSkillResultText(t *testing.T) {
	t.Cleanup(func() { setGate(tcl, false, gateDryRun) })
	files := []skillFile{{Path: "/h/.claude/skills/komando/SKILL.md", Action: "created"}, {Path: "/h/.claude/settings.json", Action: "unchanged"}}
	for _, tc := range []struct {
		dry       bool
		r         skillResult
		want, not string
	}{
		{false, skillResult{Files: files}, "created  /h/.claude/skills/komando/SKILL.md\nunchanged  /h/.claude/settings.json\nRestart your AI agent so it sees the skill.", ""},
		{true, skillResult{Files: files}, "would create  /h/", "Restart"},
		{false, skillResult{Files: []skillFile{{Path: "/x", Action: "unchanged"}}}, "unchanged  /x", "Restart"},
		{false, skillResult{Files: []skillFile{{Path: "/x", Action: "removed"}}, uninstall: true}, "stops using komando's skill", "sees the skill"},
		{true, skillResult{Files: []skillFile{{Path: "/x", Action: "removed"}}, uninstall: true}, "would remove  /x", "Restart"},
		{false, skillResult{Files: []skillFile{}, uninstall: true}, "nothing to remove", "Restart"},
	} {
		got := tc.r.TextFor(&out.Printer{DryRun: tc.dry})
		if !strings.Contains(got, tc.want) || tc.not != "" && strings.Contains(got, tc.not) {
			t.Errorf("dry %v %+v:\n%s", tc.dry, tc.r, got)
		}
	}
}

// agent skill install --project writes the name komando has in PATH, which works
// on every computer the project's files go to.
func TestGuideInstallProjectUsesThePathName(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	bin := t.TempDir()
	name := "komando"
	if runtime.GOOS == "windows" {
		name += ".exe" // PATH finds a program there by its extension
	}
	if err := os.Symlink(self, filepath.Join(bin, name)); err != nil {
		t.Skip(err)
	}
	t.Setenv("PATH", bin)
	// the hook names komando by its absolute path, in PATH or not: a bare
	// name would run whichever komando comes first in PATH
	if prog, note, err := hookProgram(true); err != nil || !filepath.IsAbs(prog) || !strings.Contains(note, "a path on this computer only") {
		t.Errorf("in PATH, project: %q %q %v", prog, note, err)
	}
	if prog, _, err := hookProgram(false); err != nil || !filepath.IsAbs(prog) {
		t.Errorf("home folder: %q %v", prog, err)
	}
}

// Two agents' skill folders that are links to one folder hold one skill:
// uninstall names it once and removes it.
func TestGuideUninstallLinkedSkillFolders(t *testing.T) {
	unixOnly(t, "symbolic links")
	invHome(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	noAgent(t)
	for _, d := range []string{".claude/skills", ".cline"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(home, ".claude", "skills"), filepath.Join(home, ".cline", "skills")); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "agent", "skill", "install", "--no-guard")
	files, _ := mustRun(t, "agent", "skill", "uninstall")["files"].([]any)
	if len(files) != 2 { // .claude (with .cline) and .agents
		t.Errorf("files %v, want two", files)
	}
	for _, f := range files {
		if a := f.(map[string]any)["action"]; a != "removed" {
			t.Errorf("action %q in %v", a, f)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "skills", "komando", "SKILL.md")); !os.IsNotExist(err) {
		t.Errorf("the skill is still there: %v", err)
	}
}
