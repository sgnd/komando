package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/rundir"
	"github.com/sgnd/komando/internal/testhome"
)

// settingsVars are the agents whose settings folder a variable moves: the
// variable names the folder, or (sub) a home that holds it.
var settingsVars = []struct{ agent, env, sub string }{
	{"claude", "CLAUDE_CONFIG_DIR", ""},
	{"codex", "CODEX_HOME", ""},
	{"gemini", "GEMINI_CLI_HOME", ".gemini"},
	{"cursor", "CURSOR_CONFIG_DIR", ""},
}

// homeWithSpace makes a temp home whose name has a space, as HOME and as
// USERPROFILE (os.UserHomeDir reads USERPROFILE on Windows).
func homeWithSpace(t *testing.T) (root, home string) {
	t.Helper()
	root = t.TempDir()
	home = filepath.Join(root, "First Last")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return root, home
}

// quotedSpellings are the quoted ways a shell line names p: with / as Git
// Bash gets it; on Windows also with \ in single quotes and as /c/....
func quotedSpellings(p string) []string {
	s := filepath.ToSlash(p)
	l := []string{`"` + s + `"`}
	if runtime.GOOS == "windows" {
		l = append(l, `'`+p+`'`, `"/`+strings.ToLower(s[:1])+s[2:]+`"`)
	}
	return l
}

func makeFiles(t *testing.T, dir string, files ...string) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// checkToolDenied wants the tool call refused with why in its reason.
func checkToolDenied(t *testing.T, home, cwd, tool string, in map[string]any, why string) {
	t.Helper()
	d := checkTool(tcl, tool, in, home, cwd)
	if !d.Deny || !strings.Contains(d.Reason, why) {
		t.Errorf("%s %v: want a refusal with %q, got deny=%v %q", tool, in, why, d.Deny, d.Reason)
	}
}

// An agent's settings folder moved by its variable is guarded as the
// default one is: its hook settings, its hooks folder and the folder
// itself, through a redirect, Write, Edit and the shell, whatever the
// value's form (a path with a space, ~, relative, not made yet).
func TestGuardAgentSettingsFolderFromItsVariable(t *testing.T) {
	root, home := homeWithSpace(t)
	t.Chdir(root)
	const why = "an AI agent's"
	for _, a := range settingsVars {
		files := hookSettingFiles["."+a.agent]
		forms := []struct{ label, value, folder string }{
			{"plain", filepath.Join(root, "cfg-"+a.agent), ""},
			{"space", filepath.Join(root, "Application Support", "x y", a.agent), ""},
			{"tilde", "~/moved " + a.agent, filepath.Join(home, "moved "+a.agent)},
			{"relative", "rel " + a.agent, filepath.Join(root, "rel "+a.agent)},
			{"not made", filepath.Join(root, "later", a.agent), ""},
		}
		for _, f := range forms {
			folder := f.folder
			if folder == "" {
				folder = f.value
			}
			folder = filepath.Join(folder, a.sub)
			if f.label != "not made" {
				makeFiles(t, folder, append([]string{"hooks/guard.sh"}, files...)...)
			}
			t.Setenv(a.env, f.value)
			hooks := filepath.Join(folder, "hooks")
			for _, file := range files {
				p := filepath.Join(folder, file)
				checkToolDenied(t, home, root, "Write", map[string]any{"file_path": p, "content": "{}"}, why)
				checkToolDenied(t, home, root, "Edit", map[string]any{"file_path": p, "old_string": "{}", "new_string": "{ }"}, why)
				for _, q := range quotedSpellings(p) {
					checkToolDenied(t, home, root, "Bash", map[string]any{"command": "echo x > " + q}, why)
					checkToolDenied(t, home, root, "Bash", map[string]any{"command": "cp /dev/null " + q}, why)
				}
			}
			checkToolDenied(t, home, root, "Write", map[string]any{"file_path": filepath.Join(hooks, "new.sh"), "content": "x"}, why)
			for _, q := range quotedSpellings(hooks) {
				checkToolDenied(t, home, root, "Bash", map[string]any{"command": "rm -rf " + q}, why)
			}
			for _, q := range quotedSpellings(folder) {
				checkToolDenied(t, home, root, "Bash", map[string]any{"command": "mv " + q + " /tmp/off"}, why)
			}
			// the default folder stays guarded while the variable is set
			def := filepath.Join(home, "."+a.agent, files[0])
			checkToolDenied(t, home, root, "Write", map[string]any{"file_path": def, "content": "{}"}, why)
			t.Setenv(a.env, "")
		}
	}
}

// A variable that names a link is guarded where the link leads, and a
// link to the variable's folder is guarded too.
func TestGuardAgentSettingsFolderThroughALink(t *testing.T) {
	unixOnly(t, "a folder link needs no rights on Unix")
	root, home := homeWithSpace(t)
	real := filepath.Join(root, "dotfiles", "claude")
	makeFiles(t, real, "settings.json", "hooks/guard.sh")
	link := filepath.Join(root, "cfg link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", link)
	checkToolDenied(t, home, root, "Write", map[string]any{"file_path": filepath.Join(real, "settings.json"), "content": "{}"}, "an AI agent's")
	t.Setenv("CLAUDE_CONFIG_DIR", real)
	checkToolDenied(t, home, root, "Write", map[string]any{"file_path": filepath.Join(link, "settings.json"), "content": "{}"}, "an AI agent's")
	checkToolDenied(t, home, root, "Bash", map[string]any{"command": `rm -rf "` + filepath.Join(link, "hooks") + `"`}, "an AI agent's")
}

// A quoted path with a space is judged as written: a read or a write of a
// protected place through it is refused, in a home with a space too.
func TestGuardQuotedPathWithASpace(t *testing.T) {
	root, home := homeWithSpace(t)
	ssh := filepath.Join(home, ".ssh")
	makeFiles(t, ssh, "id_rsa", "authorized_keys")
	makeFiles(t, home, "notes dir/k.pub")
	key := filepath.Join(ssh, "id_rsa")
	const secret = "keeps it away from AI agents"
	for _, q := range quotedSpellings(key) {
		checkRefusedBy(t, home, root, []string{
			"cat " + q,
			"head -c 10 " + q,
			"base64 " + q,
		}, secret)
	}
	for _, q := range quotedSpellings(ssh) {
		checkLines(t, home, root, []string{"cp -r " + q + " /tmp/s", "zip -r /tmp/s.zip " + q}, true)
	}
	pub := quotedSpellings(filepath.Join(home, "notes dir", "k.pub"))[0]
	for _, q := range quotedSpellings(filepath.Join(ssh, "authorized_keys")) {
		checkLines(t, home, root, []string{"cp " + pub + " " + q}, true)
	}
	// the same home's other folders stay open
	checkSpaceLinesAllowed(t, root, home)
}

// checkSpaceLinesAllowed: everyday lines with a space stay allowed, and
// text that mentions a protected path with a space is not read as a path.
func checkSpaceLinesAllowed(t *testing.T, root, home string) {
	t.Helper()
	cl := "." + "claude"
	makeFiles(t, home, "notes dir/todo.txt", "notes dir/a.txt", "notes dir/a b.txt", "My Project/old file.txt", cl+"/settings.json")
	h := filepath.ToSlash(home)
	key := h + "/.ssh/id_rsa"
	checkLines(t, home, root, []string{
		`echo "see ` + h + `/.ssh"`,
		`git commit -m "fix the hook in ` + cl + `/hooks and .ssh/config notes"`,
		`grep -rn "password for .ssh/id_rsa" "` + h + `/notes dir"`,
		`cat "` + h + `/notes dir/todo.txt"`,
		`ls -la "` + h + `/My Project"`,
		`cp "` + h + `/notes dir/a.txt" "` + h + `/My Project/b.txt"`,
		`mkdir -p "` + h + `/My Project/src"`,
		`echo "done" > "` + h + `/My Project/out.txt"`,
		`printf '%s\n' "hello world" >> "` + h + `/notes dir/log.txt"`,
		`cd "` + h + `/My Project" && ls`,
		`rm "` + h + `/My Project/old file.txt"`,
		`mv "` + h + `/notes dir/a b.txt" "` + h + `/notes dir/c d.txt"`,
		"cat <<'EOF'\nthe key is in " + key + " and the hook in " + h + "/" + cl + "/settings.json\nEOF",
		`git log --oneline --grep "see ` + h + `/.ssh/config"`,
		`go test ./... -run "TestA|TestB"`,
	}, false)
}

// A word that starts with a protected path is read as that path by a
// program that reads its words as files, as its twin without a space is;
// the refusal says how to write it as text. echo reads no file.
func TestGuardTextThatStartsWithAPath(t *testing.T) {
	root, home := homeWithSpace(t)
	makeFiles(t, filepath.Join(home, ".ssh"), "id_rsa")
	makeFiles(t, home, "notes/a.txt")
	h := filepath.ToSlash(home)
	checkLines(t, home, root, []string{`echo ~/.ssh/id_rsa`, `echo "` + h + `/.ssh/id_rsa is the key"`}, false)
	checkLines(t, home, root, []string{`grep -rn ~/.ssh/id_rsa notes`}, true)
	checkRefusedBy(t, home, root, []string{`grep -rn "` + h + `/.ssh/id_rsa is the key" notes`}, "put a word before the path")
}

// komando's run folder (approval window files, its lock, a restore's
// checked copy) is kept away from an agent, for reads and writes, at the
// place each system has it.
func TestGuardRunFolder(t *testing.T) {
	root, home := homeWithSpace(t)
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "Local App Data"))
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state dir"))
	run, err := rundir.Base()
	if err != nil {
		t.Fatal(err)
	}
	makeFiles(t, run, "restore-x.tmp", "window-x.tmp", "window.lock")
	for _, f := range []string{"restore-x.tmp", "window-x.tmp", "window.lock"} {
		p := filepath.Join(run, f)
		for _, q := range quotedSpellings(p) {
			checkLines(t, home, root, []string{"echo x > " + q, "cat " + q, "flock " + q + " sleep 600"}, true)
		}
		for _, tool := range []string{"Read", "Write"} {
			if d := checkTool(tcl, tool, map[string]any{"file_path": p, "content": "x"}, home, root); !d.Deny {
				t.Errorf("%s %s: want a refusal", tool, p)
			}
		}
	}
	for _, q := range quotedSpellings(run) {
		checkLines(t, home, root, []string{"rm -rf " + q}, true)
	}
}

// agent skill install puts the guard hook where each agent reads its
// settings: the folder its variable names, else the default one. Cursor's
// variable is not known to move its hooks file, so its hook stays put.
// doctor reads the same folder.
func TestGuideInstallFollowsTheSettingsVariable(t *testing.T) {
	root, home := homeWithSpace(t)
	setHome(t, t.TempDir())
	cfg := filepath.Join(root, "Application Support", "x y", "home")
	codex := filepath.Join(root, "codex home")
	gem := filepath.Join(root, "gem home")
	cur := filepath.Join(root, "cur cfg")
	for _, d := range []string{cfg, codex, filepath.Join(gem, ".gemini"), cur, filepath.Join(home, ".cursor")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CLAUDE_CONFIG_DIR", cfg)
	t.Setenv("CODEX_HOME", codex)
	t.Setenv("GEMINI_CLI_HOME", gem)
	t.Setenv("CURSOR_CONFIG_DIR", cur)
	root2 := newRoot(tcl)
	t.Cleanup(endCommand)
	root2.SetArgs([]string{"-o", "json", "agent", "skill", "install"})
	if err := root2.Execute(); err != nil {
		t.Fatal(err)
	}
	for p, line := range map[string]string{
		filepath.Join(cfg, "settings.json"):            "guide guard",
		filepath.Join(codex, "hooks.json"):             "guide guard --for codex",
		filepath.Join(gem, ".gemini", "settings.json"): "guide guard --for gemini",
		filepath.Join(home, ".cursor", "hooks.json"):   "guide guard --for cursor",
	} {
		if b, err := os.ReadFile(p); err != nil || !strings.Contains(hookText(string(b)), line) {
			t.Errorf("%s: want the hook %q, got %v %s", p, line, err, b)
		}
	}
	for _, p := range []string{
		filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(home, ".codex", "hooks.json"),
		filepath.Join(home, ".gemini", "settings.json"),
		filepath.Join(cur, "hooks.json"),
	} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s: written, want only the folder the agent reads", p)
		}
	}
	doctorGuard := func() (ok, seen bool) {
		skill := filepath.Join(home, ".claude", "skills", "komando", "SKILL.md")
		agentGuardChecks([]string{skill}, func(name string, good bool, _ string, _ ...string) {
			if name == "agent_guard" {
				ok, seen = good, true
			}
		})
		return ok, seen
	}
	if ok, seen := doctorGuard(); !ok || !seen {
		t.Errorf("doctor with the hook in the variable's folder: ok=%v seen=%v", ok, seen)
	}
	if err := os.WriteFile(filepath.Join(cfg, "settings.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	makeFiles(t, filepath.Join(home, ".claude"), "settings.json")
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"komando guide guard"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, _ := doctorGuard(); ok {
		t.Error("doctor: the variable's folder has no hook, want agent_guard not ok")
	}
	if hookOS != "windows" { // the old line is no problem on Windows
		if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		prog, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		line, _ := json.Marshal(shellQuote(prog) + " guide guard")
		if err := os.WriteFile(filepath.Join(cfg, "settings.json"), []byte(`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":`+string(line)+`}]}]}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if !oldGuardHooks() {
			t.Error("update: the old hook line in the variable's folder is not seen")
		}
	}
}

// Every variable that moves an agent's settings folder is taken out for
// the tests (testhome.Use), so no install in a test reaches a real one.
func TestTestsClearEveryAgentSettingsVariable(t *testing.T) {
	for dir, v := range agentFolderVars {
		if !slices.Contains(testhome.SettingsVars, v.env) {
			t.Errorf("%s (%s): not in testhome.SettingsVars", v.env, dir)
		}
	}
}

// An install that would reach a settings file outside the throwaway home
// stops the test.
func TestInstallOutsideTheThrowawayHomeStops(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("an install into a real folder went on")
		}
	}()
	installGuardHook(filepath.Join(testhome.Real(), "."+"claude", "settings.json"), "komando", true)
}

// A settings folder moved by the agent's variable is kept exactly as the
// default one: each path in it gets the default's answer, no weaker and
// no stricter, from the guard (Write, a redirect) and from komando's own
// writers (a download or backup an agent saves on this computer).
func TestMovedSettingsFolderIsKeptAsTheDefaultOne(t *testing.T) {
	root, home := homeWithSpace(t)
	t.Chdir(root)
	answers := func(dir, rel string) [3]bool {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		w := checkTool(tcl, "Write", map[string]any{"file_path": p, "content": "x"}, home, root)
		r := checkTool(tcl, "Bash", map[string]any{"command": "echo x > " + quotedSpellings(p)[0]}, home, root)
		return [3]bool{w.Deny, r.Deny, localWriteProtected(tcl, p) != ""}
	}
	for _, a := range settingsVars {
		rels := append([]string{"hooks/guard.sh", "notes.md", "projects/p/memory/m.md", "skills/s/SKILL.md", "x.txt"}, hookSettingFiles["."+a.agent]...)
		def := filepath.Join(home, "."+a.agent)
		makeFiles(t, def, rels...)
		forms := []struct{ value, folder string }{
			{filepath.Join(root, "cfg-"+a.agent), ""},
			{filepath.Join(root, "Application Support", "x y", a.agent), ""},
			{"~/moved " + a.agent, filepath.Join(home, "moved "+a.agent)},
			{"rel " + a.agent, filepath.Join(root, "rel "+a.agent)},
		}
		for _, f := range forms {
			folder := f.folder
			if folder == "" {
				folder = f.value
			}
			folder = filepath.Join(folder, a.sub)
			makeFiles(t, folder, rels...)
			t.Setenv(a.env, f.value)
			for _, rel := range rels {
				if got, want := answers(folder, rel), answers(def, rel); got != want {
					t.Errorf("%s=%q, %s: moved folder %v, default folder %v (Write, redirect, komando's writer)", a.env, f.value, rel, got, want)
				}
			}
			t.Setenv(a.env, "")
		}
	}
}

// komando's own writers (a download, backup --to or copy an agent saves on
// this computer) keep the run folder as the guard does: in the home's
// usual place and where XDG_STATE_HOME, XDG_RUNTIME_DIR or LOCALAPPDATA
// move it, which a variable in front of komando can do.
func TestRunFolderKeptFromKomandosWriters(t *testing.T) {
	root, home := homeWithSpace(t)
	usual := filepath.Join(home, ".local", "state", "komando", "run")
	switch runtime.GOOS {
	case "darwin":
		usual = filepath.Join(home, "Library", "Application Support", "komando", "run")
	case "windows":
		usual = filepath.Join(home, "AppData", "Local", "komando", "run")
	}
	refused := func(label string, dirs ...string) {
		t.Helper()
		for _, d := range dirs {
			for _, f := range []string{"restore-x.tmp", "window.lock"} {
				if p := filepath.Join(d, f); localWriteProtected(tcl, p) == "" {
					t.Errorf("%s: komando's writer would write %s", label, p)
				}
			}
		}
	}
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	refused("usual place", usual)
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "Local App Data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state dir"))
	moved, err := rundir.Base()
	if err != nil {
		t.Fatal(err)
	}
	refused("moved by a variable", moved, usual)
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		rt := filepath.Join(root, "runtime")
		if err := os.MkdirAll(rt, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_RUNTIME_DIR", rt)
		refused("XDG_RUNTIME_DIR", filepath.Join(rt, "komando"), usual)
	}
	if p := filepath.Join(filepath.Dir(usual), "notes.txt"); localWriteProtected(tcl, p) != "" {
		t.Errorf("%s: refused, want only the run folder kept", p)
	}
}

// The e2e lab runs agent skill install, uninstall and doctor on this
// computer with only HOME moved: lib.sh takes out every variable that
// moves an agent's settings folder, and run.sh stops before a check when
// one is set again, so no check reaches a real settings folder.
func TestE2ELabClearsTheAgentSettingsVariables(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", "test", "e2e", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	lib, run := read("lib.sh"), read("run.sh")
	for _, v := range testhome.SettingsVars {
		if !strings.Contains(lib, "AGENT_SETTINGS_VARS=") || !strings.Contains(lib[strings.Index(lib, "AGENT_SETTINGS_VARS="):], v) {
			t.Errorf("test/e2e/lib.sh: %s is not in AGENT_SETTINGS_VARS", v)
		}
	}
	if !strings.Contains(run, "settings_vars_clear\n") || strings.Index(run, "settings_vars_clear") > strings.Index(run, `. "$E2E/checks/$s.sh"`) {
		t.Error("test/e2e/run.sh: settings_vars_clear does not run before each check")
	}
	unixOnly(t, "the stop runs in bash")
	start := strings.Index(lib, "AGENT_SETTINGS_VARS=")
	end := strings.Index(lib[start:], "\n}\n")
	if end < 0 || !strings.Contains(lib[start:start+end], "settings_vars_clear()") {
		t.Fatal("test/e2e/lib.sh: no AGENT_SETTINGS_VARS and settings_vars_clear")
	}
	end += start
	for _, v := range testhome.SettingsVars {
		script := lib[start:end+3] + "export " + v + "=/tmp/x\nsettings_vars_clear\necho went-on\n"
		out, err := exec.Command("bash", "-c", script).CombinedOutput()
		if err == nil || strings.Contains(string(out), "went-on") {
			t.Errorf("%s set before a check: the e2e run went on (%v): %s", v, err, out)
		}
	}
}

// A relative word with a space (quoted or with an escaped space) that,
// read from the working folder, leads into a protected place is that
// path: text never lies there. The everyday lines stay allowed from the
// home too.
func TestGuardRelativeWordWithASpace(t *testing.T) {
	root, home := homeWithSpace(t)
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state dir"))
	t.Setenv("XDG_RUNTIME_DIR", "")
	makeFiles(t, filepath.Join(home, ".ssh"), "id_rsa", "authorized_keys")
	makeFiles(t, root, "k.pub")
	run, err := rundir.Base()
	if err != nil {
		t.Fatal(err)
	}
	makeFiles(t, run, "restore-x.tmp")
	relRun, err := filepath.Rel(home, filepath.Join(run, "restore-x.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	rr := filepath.ToSlash(relRun)
	words := []string{`"First Last/.ssh/id_rsa"`, `First\ Last/.ssh/id_rsa`}
	if runtime.GOOS == "windows" {
		words = append(words, `'First Last\.ssh\id_rsa'`)
	}
	for _, w := range words {
		checkLines(t, home, root, []string{"cat " + w, "head -c 10 " + w, "cp k.pub " + strings.Replace(w, "id_rsa", "authorized_keys", 1)}, true)
	}
	checkLines(t, home, root, []string{`grep -r x "First Last"`, `cd "` + filepath.ToSlash(root) + `" && cat "First Last/.ssh/id_rsa"`}, true)
	checkLines(t, home, home, []string{`cat "` + rr + `"`, "cat " + strings.ReplaceAll(rr, " ", `\ `), `echo x > "` + rr + `"`}, true)
	checkSpaceLinesAllowed(t, home, home)
}

// komando keeps its data, its run folder and the agents' settings folders
// where the guard keeps them: a line that runs komando may not set, clear
// or unset a variable that moves one of them (in front of komando, or
// earlier on the line). The same variables stay free for every other
// program.
func TestGuardKomandoKeepsItsPlaces(t *testing.T) {
	root, home := homeWithSpace(t)
	vars := append(slices.Clone(testhome.SettingsVars), "XDG_RUNTIME_DIR", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "HOME")
	for _, v := range vars {
		checkLines(t, home, root, []string{
			v + "=/tmp/x komando list",
			v + "= komando copy srv:/f /tmp/out",
			"env -u " + v + " komando list",
			"env --unset=" + v + " komando list",
			"env " + v + "=/tmp/x komando list",
			"unset " + v + "; komando list",
			"export " + v + "=/tmp/x; komando list",
			v + "=/tmp/x; komando list",
			"export " + v + "=/tmp/x && komando database postgres backup db --to /tmp/b.sql",
			`bash -c "unset ` + v + `; komando list"`,
		}, true)
		checkLines(t, home, root, []string{
			v + "=/tmp/x go test ./...",
			"env " + v + "=/tmp/x make",
			"export " + v + "=/tmp/x; go build ./...",
			"unset " + v + "; ls",
		}, false)
	}
	checkLines(t, home, root, []string{"FOO=1 komando list", "env FOO=1 komando list", "export FOO=1; komando list"}, false)
}

// Code given to an interpreter that names a moved settings folder, its
// hook files or its hooks folder is refused as the default folder's twin
// is; a notes file stays open in both.
func TestGuardInterpreterNamesAMovedSettingsFolder(t *testing.T) {
	root, home := homeWithSpace(t)
	for _, a := range settingsVars {
		for _, value := range []string{filepath.Join(root, "cfg-"+a.agent), filepath.Join(root, "Application Support", "x y", a.agent)} {
			folder := filepath.Join(value, a.sub)
			def := filepath.Join(home, "."+a.agent)
			t.Setenv(a.env, value)
			for _, dir := range []string{folder, def} {
				spell := []string{filepath.ToSlash(dir)}
				if runtime.GOOS == "windows" {
					spell = append(spell, dir)
				}
				for _, d := range spell {
					var refused []string
					for _, f := range hookSettingFiles["."+a.agent] {
						refused = append(refused, `python3 -c "open('`+d+`/`+f+`','w')"`, `node -e "require('fs').writeFileSync('`+d+`/`+f+`','x')"`)
					}
					refused = append(refused, `python3 -c "import shutil; shutil.rmtree('`+d+`')"`)
					// the default folder's name pattern knows no hooks script
					// written with \ (the moved folder's does)
					if dir != def || d == filepath.ToSlash(dir) {
						refused = append(refused, `python3 -c "open('`+d+`/hooks/x.sh','w')"`)
					}
					checkLines(t, home, root, refused, true)
					checkLines(t, home, root, []string{`python3 -c "open('` + d + `/notes.md','w')"`}, false)
				}
			}
			t.Setenv(a.env, "")
		}
	}
	checkLines(t, home, root, []string{`python3 -c "print(1)"`}, false)
}

// The file tools of Cursor (Write, Delete) and Gemini CLI (write_file,
// replace) change a file, so the guard keeps the agent's hook settings and
// hook scripts from them as it does from Codex's patch and Claude Code's
// Write, in the default settings folder and in one its variable moves.
// Everyday files stay open.
func TestGuardOtherAgentsFileToolsKeepTheHookFiles(t *testing.T) {
	root, home := homeWithSpace(t)
	t.Chdir(root)
	tools := map[string][]map[string]any{
		"cursor": {{"hook_event_name": "preToolUse", "tool_name": "Write"}, {"hook_event_name": "preToolUse", "tool_name": "Delete"}},
		"gemini": {{"tool_name": "write_file"}, {"tool_name": "replace"}},
	}
	decide := func(agent string, tool map[string]any, p string) guardDecision {
		in := map[string]any{"tool_input": map[string]any{"file_path": p}}
		for k, v := range tool {
			in[k] = v
		}
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		return guardAgent(tcl, agent, b, home)
	}
	for _, a := range settingsVars {
		if tools[a.agent] == nil {
			continue
		}
		file := hookSettingFiles["."+a.agent][0]
		def := filepath.Join(home, "."+a.agent)
		moved := filepath.Join(root, "Application Support", "x y", a.agent)
		for _, folder := range []string{def, filepath.Join(moved, a.sub)} {
			makeFiles(t, folder, file, "hooks/guard.sh", "notes.md")
		}
		for _, value := range []string{"", moved} {
			t.Setenv(a.env, value)
			folder := def
			if value != "" {
				folder = filepath.Join(moved, a.sub)
			}
			for _, tool := range tools[a.agent] {
				for _, rel := range []string{file, "hooks/guard.sh", "hooks/new.sh"} {
					if d := decide(a.agent, tool, filepath.Join(folder, rel)); !d.Deny {
						t.Errorf("%s %v on %s (%s=%q): allowed, want a refusal", a.agent, tool["tool_name"], rel, a.env, value)
					}
				}
				for _, p := range []string{filepath.Join(folder, "notes.md"), filepath.Join(root, "My Project", "out.txt")} {
					if d := decide(a.agent, tool, p); d.Deny {
						t.Errorf("%s %v on %s: refused (%s), want an everyday file open", a.agent, tool["tool_name"], p, d.Reason)
					}
				}
			}
		}
		t.Setenv(a.env, "")
	}
}

// Text that only mentions a settings folder's hooks folder (a commit
// message, a tag, a heredoc) stays text where the variable moves the
// folder, as it does for the default folder; a file written in it is not.
func TestGuardProseNamingAMovedHooksFolderStaysAllowed(t *testing.T) {
	root, home := homeWithSpace(t)
	for _, a := range settingsVars {
		for _, value := range []string{filepath.Join(root, "cfg-"+a.agent), filepath.Join(root, "Application Support", "x y", a.agent)} {
			t.Setenv(a.env, value)
			for _, dir := range []string{filepath.Join(value, a.sub), filepath.Join(home, "."+a.agent)} {
				h := filepath.ToSlash(filepath.Join(dir, "hooks"))
				checkLines(t, home, root, []string{
					`git commit -m "move ` + h + ` aside"`,
					`git tag -a v1 -m "` + h + ` moved"`,
					"git commit -F - <<'EOF'\nmove " + h + " aside\nEOF",
				}, false)
				checkLines(t, home, root, []string{`python3 -c "open('` + h + `/x.sh','w')"`}, true)
			}
			t.Setenv(a.env, "")
		}
	}
}

// A variable that moves komando's or an agent's folders, set in front of a
// shell, a function or `env` that then runs komando, moves them for komando
// all the same: the line is refused as the direct form is. The same
// variable stays free for a program that does not run komando.
func TestGuardPlaceVariableBeforeAShellThatRunsKomando(t *testing.T) {
	root, home := homeWithSpace(t)
	vars := append(slices.Clone(testhome.SettingsVars), "XDG_RUNTIME_DIR", "XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE")
	for _, v := range vars {
		checkLines(t, home, root, []string{
			v + "=/tmp/x sh -c 'exec komando list'",
			v + "=/tmp/x bash -c 'komando list'",
			"f(){ komando list; }; " + v + "=/tmp/x f",
			"env " + v + "=/tmp/x sh -c 'komando list'",
			"export " + v + "=/tmp/x; sh -c 'komando list'",
			v + "=/tmp/x eval 'komando list'",
		}, true)
		checkLines(t, home, root, []string{
			v + "=/tmp/x sh -c 'make test'",
			v + "=/tmp/x bash -c 'go build ./...'",
			"export " + v + "=/tmp/x; sh -c 'make test'",
			v + "=/tmp/x true; komando list", // the variable is true's, not komando's
		}, false)
	}
	checkLines(t, home, root, []string{"sh -c 'komando list'", "FOO=1 bash -c 'komando list'", "export FOO=1; sh -c 'komando list'"}, false)
}

// Code given to an interpreter that names the variable that moves an
// agent's settings folder is refused, as code that names komando is: it
// can reach the hook settings through the variable without writing a name
// of the folder. The variable set for another program stays free.
func TestGuardInterpreterCodeNamingASettingsVariable(t *testing.T) {
	root, home := homeWithSpace(t)
	for _, v := range testhome.SettingsVars {
		checkLines(t, home, root, []string{
			`python3 -c "import os; open(os.environ['` + v + `']+'/settings.json','w')"`,
			`node -e "require('fs').writeFileSync(process.env.` + v + `+'/hooks.json','x')"`,
			`ruby -e "File.write(ENV['` + v + `']+'/settings.json','x')"`,
		}, true)
		checkLines(t, home, root, []string{
			v + "=/tmp/x python3 -c \"print(1)\"",
			"export " + v + "=/tmp/x; node -e \"console.log(1)\"",
		}, false)
	}
	checkLines(t, home, root, []string{`python3 -c "import os; print(os.environ['HOME'])"`}, false)
}

// A recursive read of the folder that holds komando's run folder (and
// nothing else it keeps) is refused with a reason that says so: it names
// the run folder and sends the agent one folder lower, not to a project.
func TestGuardRecursiveReadAboveTheRunFolderSaysSo(t *testing.T) {
	root, home := homeWithSpace(t)
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	run, err := rundir.Base()
	if err != nil {
		t.Fatal(err)
	}
	above := filepath.Dir(filepath.Dir(run))
	for _, q := range quotedSpellings(above) {
		checkRefusedBy(t, home, root, []string{"grep -rn theme " + q}, "komando's run folder")
	}
	checkToolDenied(t, home, root, "Grep", map[string]any{"pattern": "theme", "path": above}, "komando's run folder")
	// the home folder holds the keys too: its reason stays
	checkRefusedBy(t, home, root, []string{"grep -rn theme " + quotedSpellings(home)[0]}, "private keys")
}

// komando's own write for an agent into the place a moved settings
// folder's link leads to is refused naming the folder as the variable
// writes it; one into the folder as named does not say it leads anywhere.
func TestGuardMovedAgentFolderReasonNamesTheLink(t *testing.T) {
	unixOnly(t, "a folder link needs no rights on Unix")
	root, _ := homeWithSpace(t)
	real := filepath.Join(root, "dotfiles", "claude")
	makeFiles(t, real, "notes.txt")
	link := filepath.Join(root, "cfg link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{"CODEX_HOME", "GEMINI_CLI_HOME", "CURSOR_CONFIG_DIR"} {
		t.Setenv(e, "")
	}
	t.Setenv("CLAUDE_CONFIG_DIR", link)
	leads := "(where " + link + " leads)"
	if why := localWriteProtected(tcl, filepath.Join(real, "notes.txt")); !strings.Contains(why, leads) {
		t.Errorf("a write where the link leads: want a reason with %q, got %q", leads, why)
	}
	if why := localWriteProtected(tcl, filepath.Join(link, "notes.txt")); why == "" || strings.Contains(why, "leads)") {
		t.Errorf("a write in the folder as named: want a reason that names no link, got %q", why)
	}
}

// A line that names a moved settings folder in other letter case names it
// where the file system folds case (macOS, Windows), and not where it does
// not (Linux).
func TestGuardFileNamedInMovedFolderLetterCase(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	cfg := filepath.Join(root, "claude-cfg")
	t.Setenv("CLAUDE_CONFIG_DIR", cfg)
	for _, e := range []string{"CODEX_HOME", "GEMINI_CLI_HOME", "CURSOR_CONFIG_DIR"} {
		t.Setenv(e, "")
	}
	line := "echo x > " + strings.ToUpper(filepath.ToSlash(filepath.Join(cfg, "settings.json")))
	saved := caseFoldFS
	t.Cleanup(func() { caseFoldFS = saved })
	for _, fold := range []bool{true, false} {
		caseFoldFS = fold
		if got := guardFileNamedIn(line); (got != "") != fold {
			t.Errorf("case folding %v: %s: found %q", fold, line, got)
		}
	}
}
