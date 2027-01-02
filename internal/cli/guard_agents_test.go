package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Each harness's own hook input, from its documentation: a secret read is
// denied in that harness's answer format, an ordinary call is let through.
func TestGuardOtherAgents(t *testing.T) {
	home := "/home/u"
	for _, c := range []struct {
		agent, in string
		deny      bool
	}{
		{"cursor", `{"hook_event_name":"beforeShellExecution","command":"cat ~/.ssh/id_ed25519","cwd":"/p"}`, true},
		{"cursor", `{"hook_event_name":"beforeShellExecution","command":"ls -la","cwd":"/p"}`, false},
		{"cursor", `{"hook_event_name":"beforeReadFile","file_path":"/p/.env","content":"X=1"}`, true},
		{"cursor", `{"hook_event_name":"preToolUse","tool_name":"Write","tool_input":{"file_path":"/home/u/.komando/vault.json"}}`, true},
		{"cursor", `{"hook_event_name":"preToolUse","tool_name":"Grep","tool_input":{"path":"/p/src"}}`, false},
		{"gemini", `{"hook_event_name":"BeforeTool","tool_name":"read_file","tool_input":{"file_path":"/home/u/.ssh/id_ed25519"}}`, true},
		{"gemini", `{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"env","dir_path":"/p"}}`, true},
		{"gemini", `{"hook_event_name":"BeforeTool","tool_name":"glob","tool_input":{"pattern":"**/*.go","path":"/p"}}`, false},
		{"gemini", `{"hook_event_name":"BeforeTool","tool_name":"read_many_files","tool_input":{"paths":["src/a.go","/p/.env"]}}`, true},
		{"codex", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat .env"}}`, true},
		{"codex", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"go test ./..."}}`, false},
		{"codex", `{"hook_event_name":"PreToolUse","tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Update File: /home/u/.komando/state.json\n@@\n-a\n+b\n*** End Patch"}}`, true},
		{"codex", `{"hook_event_name":"PreToolUse","tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Add File: src/x.go\n+package x\n*** End Patch"}}`, false},
		{"gemini", `not json`, false},
	} {
		d := guardAgent(tcl, c.agent, []byte(c.in), home)
		if d.Deny != c.deny {
			t.Errorf("%s %s: deny %v (%s)", c.agent, c.in, d.Deny, d.Reason)
		}
		ans := guardAnswer(c.agent, d)
		var m map[string]any
		switch {
		case c.agent == "cursor":
			if json.Unmarshal(ans, &m) != nil || m["permission"] != map[bool]string{true: "deny", false: "allow"}[c.deny] {
				t.Errorf("cursor answer %s", ans)
			}
		case !c.deny:
			if ans != nil {
				t.Errorf("%s allow prints %s", c.agent, ans)
			}
		case c.agent == "gemini":
			if json.Unmarshal(ans, &m) != nil || m["decision"] != "deny" || !strings.HasPrefix(m["reason"].(string), "komando's agent guard: ") {
				t.Errorf("gemini answer %s", ans)
			}
		case c.agent == "codex":
			if !strings.Contains(string(ans), `"permissionDecision":"deny"`) {
				t.Errorf("codex answer %s", ans)
			}
		}
	}
}

// agent skill install sets the guard up for the agents whose folders exist,
// keeps the person's own hooks, and is unchanged when run again.
func TestGuideInstallOtherAgents(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // os.UserHomeDir reads USERPROFILE on Windows
	setHome(t, t.TempDir())
	for _, d := range []string{".cursor", ".gemini", ".codex"} {
		os.MkdirAll(filepath.Join(home, d), 0o755)
	}
	os.WriteFile(filepath.Join(home, ".gemini", "settings.json"), []byte(`{"theme":"dark","hooks":{"BeforeTool":[{"matcher":"x","hooks":[{"type":"command","command":"mine"}]}]}}`), 0o600)
	run := func() {
		root := newRoot(tcl)
		t.Cleanup(endCommand) // the next test starts with none of this command's flags
		root.SetArgs([]string{"-o", "json", "agent", "skill", "install"})
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
	}
	run()
	read := func(p string) map[string]any {
		b, err := os.ReadFile(filepath.Join(home, p))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		json.Unmarshal(b, &m)
		return m
	}
	cur := read(".cursor/hooks.json")
	if cur["version"] != float64(1) || !strings.Contains(hookText(jsonStr(cur)), "guide guard --for cursor") || !strings.Contains(jsonStr(cur), "beforeReadFile") {
		t.Errorf("cursor %s", jsonStr(cur))
	}
	gem := read(".gemini/settings.json")
	if gem["theme"] != "dark" || !strings.Contains(jsonStr(gem), `"mine"`) || !strings.Contains(hookText(jsonStr(gem)), "guide guard --for gemini") {
		t.Errorf("gemini %s", jsonStr(gem))
	}
	if !strings.Contains(hookText(jsonStr(read(".codex/hooks.json"))), "guide guard --for codex") {
		t.Error("codex")
	}
	before, _ := os.ReadFile(filepath.Join(home, ".gemini", "settings.json"))
	run()
	after, _ := os.ReadFile(filepath.Join(home, ".gemini", "settings.json"))
	if string(before) != string(after) || strings.Count(hookText(string(after)), "guide guard") != 1 {
		t.Errorf("a second install changed it:\n%s", after)
	}
}

// guardCalls turns each harness's hook input into the Claude Code tool
// calls checkTool reads. A call that is dropped here is never checked, so
// each tool a harness names has its own row, and so has input that names
// no tool: it gives no calls.
func TestGuardCallsPerAgent(t *testing.T) {
	bash := func(c string) agentCall { return agentCall{"Bash", map[string]any{"command": c}} }
	for _, c := range []struct {
		name, agent, in string
		want            []agentCall
	}{
		{"cursor shell event", "cursor", `{"hook_event_name":"beforeShellExecution","command":"ls"}`, []agentCall{bash("ls")}},
		{"cursor read event", "cursor", `{"hook_event_name":"beforeReadFile","file_path":"/p/a"}`, []agentCall{{"Read", map[string]any{"file_path": "/p/a"}}}},
		{"cursor Shell tool", "cursor", `{"hook_event_name":"preToolUse","tool_name":"Shell","tool_input":{"command":"cat /p/x"}}`, []agentCall{bash("cat /p/x")}},
		{"cursor Write by path", "cursor", `{"tool_name":"Write","tool_input":{"path":"/p/b"}}`, []agentCall{{"Read", map[string]any{"file_path": "/p/b"}}, {"Write", map[string]any{"file_path": "/p/b"}}}},
		{"cursor Delete by target_file", "cursor", `{"tool_name":"Delete","tool_input":{"target_file":"/p/c"}}`, []agentCall{{"Read", map[string]any{"file_path": "/p/c"}}, {"Write", map[string]any{"file_path": "/p/c"}}}},
		{"cursor Grep", "cursor", `{"tool_name":"Grep","tool_input":{"path":"/p","glob":"*.go"}}`, []agentCall{{"Grep", map[string]any{"path": "/p", "glob": "*.go"}}}},
		{"cursor unknown tool", "cursor", `{"tool_name":"Browse","tool_input":{"command":"ls"}}`, nil},
		{"gemini shell", "gemini", `{"tool_name":"run_shell_command","tool_input":{"command":"ls"}}`, []agentCall{bash("ls")}},
		{"gemini write_file", "gemini", `{"tool_name":"write_file","tool_input":{"file_path":"/p/a"}}`, []agentCall{{"Read", map[string]any{"file_path": "/p/a"}}, {"Write", map[string]any{"file_path": "/p/a"}}}},
		{"gemini read_many_files", "gemini", `{"tool_name":"read_many_files","tool_input":{"paths":["a","b"],"include":["c"]}}`, []agentCall{
			{"Grep", map[string]any{"path": "a", "glob": "a"}}, {"Grep", map[string]any{"path": "b", "glob": "b"}}, {"Grep", map[string]any{"path": "c", "glob": "c"}}}},
		{"gemini glob", "gemini", `{"tool_name":"glob","tool_input":{"path":"/p","pattern":"**/*.go"}}`, []agentCall{{"Glob", map[string]any{"path": "/p", "glob": "**/*.go"}}}},
		{"gemini grep_search", "gemini", `{"tool_name":"grep_search","tool_input":{"path":"/p","include":"*.go"}}`, []agentCall{{"Grep", map[string]any{"path": "/p", "glob": "*.go"}}}},
		{"gemini list_directory", "gemini", `{"tool_name":"list_directory","tool_input":{"dir_path":"/p"}}`, []agentCall{{"Glob", map[string]any{"path": "/p"}}}},
		{"gemini unknown tool", "gemini", `{"tool_name":"web_fetch","tool_input":{"url":"x"}}`, nil},
		{"codex Bash", "codex", `{"tool_name":"Bash","tool_input":{"command":"ls"}}`, []agentCall{bash("ls")}},
		{"codex Edit with a file_path", "codex", `{"tool_name":"Edit","tool_input":{"file_path":"/p/a"}}`, []agentCall{{"Write", map[string]any{"file_path": "/p/a"}}}},
		{"codex Write with no file_path", "codex", `{"tool_name":"Write","tool_input":{"content":"x"}}`, nil},
		{"codex apply_patch and a file_path", "codex", `{"tool_name":"apply_patch","tool_input":{"command":"*** Update File: /p/a\n*** Add File: /p/b","file_path":"/p/c"}}`, []agentCall{
			{"Write", map[string]any{"file_path": "/p/a"}}, {"Write", map[string]any{"file_path": "/p/b"}}, {"Write", map[string]any{"file_path": "/p/c"}}}},
		{"codex unknown tool", "codex", `{"tool_name":"Search","tool_input":{"command":"ls"}}`, nil},
		{"an agent that is not known", "other", `{"tool_name":"Bash","tool_input":{"command":"ls"}}`, nil},
		{"no tool_input", "gemini", `{"tool_name":"run_shell_command"}`, []agentCall{bash("")}},
		{"not JSON", "codex", `not json`, nil},
	} {
		if got := guardCalls(c.agent, []byte(c.in)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// What a harness names in the tools above reaches checkTool: each of them
// is refused on a secret, and an ordinary call is let through.
func TestGuardAgentChecksEveryToolItNames(t *testing.T) {
	home := "/home/u"
	for _, c := range []struct {
		name, agent, in string
		deny            bool
	}{
		{"cursor Shell", "cursor", `{"hook_event_name":"preToolUse","tool_name":"Shell","tool_input":{"command":"cat ~/.ssh/id_ed25519"}}`, true},
		{"cursor Shell, ordinary", "cursor", `{"hook_event_name":"preToolUse","tool_name":"Shell","tool_input":{"command":"ls -la"}}`, false},
		{"gemini grep_search", "gemini", `{"tool_name":"grep_search","tool_input":{"path":"/home/u/.komando","include":"*"}}`, true},
		{"gemini grep_search, ordinary", "gemini", `{"tool_name":"grep_search","tool_input":{"path":"/p/src","include":"*.go"}}`, false},
		{"gemini list_directory", "gemini", `{"tool_name":"list_directory","tool_input":{"dir_path":"/home/u/.komando"}}`, true},
		{"gemini list_directory, ordinary", "gemini", `{"tool_name":"list_directory","tool_input":{"dir_path":"/p/src"}}`, false},
		{"codex Write with a file_path", "codex", `{"tool_name":"Write","tool_input":{"file_path":"/home/u/.komando/vault.json"}}`, true},
		{"codex Write with a file_path, ordinary", "codex", `{"tool_name":"Write","tool_input":{"file_path":"/p/src/x.go"}}`, false},
		{"codex Write, no file_path", "codex", `{"tool_name":"Write","tool_input":{}}`, false},
		{"gemini tool that is not known", "gemini", `{"tool_name":"web_fetch","tool_input":{"url":"~/.ssh/id_ed25519"}}`, false},
	} {
		if d := guardAgent(tcl, c.agent, []byte(c.in), home); d.Deny != c.deny {
			t.Errorf("%s: deny %v (%s), want %v", c.name, d.Deny, d.Reason, c.deny)
		}
	}
}

func jsonStr(v any) string { b, _ := json.Marshal(v); return string(b) }

// agent skill install writes the hook line for every harness, replaces an old
// line, and the readers find both forms; doctor flags the old form and a
// missing program.
func TestGuardHookInstallAndReaders(t *testing.T) {
	unixOnly(t, "program checks read Unix modes")
	dir := t.TempDir()
	prog := fakeKomando(t, dir, "komando", "exit 0")
	settings := filepath.Join(dir, "settings.json")
	old := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"` + prog + ` guide guard"}]}]}}`
	if err := os.WriteFile(settings, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if found, problem := claudeGuard(settings); !found || !strings.Contains(problem, "old hook line") {
		t.Errorf("doctor on the old line: found %v, problem %q", found, problem)
	}
	if _, err := installGuardHook(settings, prog, false); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(settings)
	var v any
	_ = json.Unmarshal(b, &v)
	if got := guardHookCommands(v); len(got) != 1 || got[0] != guardHookLine(prog, "claude") {
		t.Errorf("after install: want one wrapper line, got %q", got)
	}
	if found, problem := claudeGuard(settings); !found || problem != "" {
		t.Errorf("doctor on the wrapper: found %v, problem %q", found, problem)
	}
	for _, h := range agentHooks {
		path := filepath.Join(dir, h.name+".json")
		if _, err := installAgentHook(path, h.add, guardHookLine(prog, h.name), false); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(path)
		var v any
		_ = json.Unmarshal(b, &v)
		for _, c := range guardHookCommands(v) {
			if p, wrapped := hookLineProgram(c); p != prog || !wrapped {
				t.Errorf("%s: the line %q names %q (wrapped %v)", h.name, c, p, wrapped)
			}
		}
	}
	for _, line := range []string{prog + " guide guard", prog + " guide guard --for codex", guardHookLine(prog, "claude"), guardHookLine(prog, "cursor")} {
		entry := map[string]any{"hooks": []any{map[string]any{"command": line}}}
		if !isGuardEntry(entry) || len(withoutGuard([]any{entry, map[string]any{"command": line}})) != 0 {
			t.Errorf("the readers miss %q", line)
		}
	}
	if err := os.Remove(prog); err != nil {
		t.Fatal(err)
	}
	if _, problem := claudeGuard(settings); !strings.Contains(problem, "does not exist") || !strings.Contains(problem, "every tool call is refused") {
		t.Errorf("doctor with the program gone: %q", problem)
	}
}

// With no full path for komando, agent skill install writes no hook (a bare name
// is found through PATH), and doctor flags a hook that names komando bare.
func TestGuardHookNeedsAFullPath(t *testing.T) {
	was := selfProgram
	selfProgram = func() (string, error) { return "", errors.New("unknown") }
	t.Cleanup(func() { selfProgram = was })
	t.Setenv("PATH", t.TempDir())
	if _, _, err := hookProgram(false); toErr(err).Code != "GUARD_PATH_MISSING" {
		t.Errorf("home install without a full path: %v, want GUARD_PATH_MISSING", err)
	}
	if _, _, err := hookProgram(true); toErr(err).Code != "GUARD_PATH_MISSING" {
		t.Errorf("project install without a full path: %v, want GUARD_PATH_MISSING", err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := runRoot(t, "agent", "skill", "install"); toErr(err).Code != "GUARD_PATH_MISSING" {
		t.Errorf("agent skill install without a full path: %v, want GUARD_PATH_MISSING", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "settings.json")); err == nil {
		t.Error("agent skill install wrote a hook without a full path")
	}
	for _, h := range []string{"claude", "codex"} {
		if p := guardHookProblem(guardHookLine("komando", h)); !strings.Contains(p, "not a full path") {
			t.Errorf("%s: a hook naming komando bare: %q, want it flagged", h, p)
		}
	}
}

// doctor's agent_guard check fails when the hook names a komando that is
// not there, or uses the old line, which lets a call through then.
func TestClaudeGuardChecksTheProgram(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "settings.json")
	write := func(cmd string) {
		c, _ := json.Marshal(cmd) // a Windows path's \ is escaped, as agent skill install writes it
		os.WriteFile(p, []byte(`{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":`+string(c)+`}]}]}}`), 0o600)
	}
	self, _ := os.Executable()
	gone := filepath.Join(dir, "nonexistent", "komando")
	write(shellQuote(gone) + " guide guard")
	if found, problem := claudeGuard(p); !found || !strings.Contains(problem, gone+" does not exist") {
		t.Errorf("missing program: %v %q", found, problem)
	}
	write(shellQuote(self) + " guide guard")
	if found, problem := claudeGuard(p); !found || !strings.Contains(problem, "old hook line") {
		t.Errorf("this program, old line: %v %q", found, problem)
	}
	write(guardHookLine(self, "claude"))
	if found, problem := claudeGuard(p); !found || problem != "" {
		t.Errorf("this program: %v %q", found, problem)
	}
	write("komando-nowhere-here guide guard")
	// a bare name is found through PATH, where an agent could put its own
	if _, problem := claudeGuard(p); !strings.Contains(problem, "not a full path") {
		t.Errorf("a bare name: %q", problem)
	}
	if found, _ := claudeGuard(filepath.Join(dir, "none.json")); found {
		t.Error("no file: no guard")
	}
	for in, want := range map[string]string{
		"'/My Apps/komando' guide guard":     "/My Apps/komando",
		`'/it'\''s/komando' guide guard`:     "/it's/komando",
		"/usr/local/bin/komando guide guard": "/usr/local/bin/komando",
	} {
		if got := firstWord(in); got != want {
			t.Errorf("firstWord(%q) = %q", in, got)
		}
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"":                         "''",
		"root":                     "root",
		"/usr/local/bin/k":         "/usr/local/bin/k",
		"a b":                      "'a b'",
		"x;rm -rf ~":               "'x;rm -rf ~'",
		"it's":                     `'it'\''s'`,
		"$(id)":                    "'$(id)'",
		"a\nb":                     "'a\nb'",
		"credential:web1-pass,x=1": "credential:web1-pass,x=1",
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

// dirNames are the names in dir, so a test sees a copy or a backup that
// was or was not made.
func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

func agentHookNamed(t *testing.T, name string) func(map[string]any, string) {
	t.Helper()
	for _, h := range agentHooks {
		if h.name == name {
			return h.add
		}
	}
	t.Fatalf("no agent hook %q", name)
	return nil
}

func readJSONFile(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %v\n%s", path, err, b)
	}
	return m
}

// installAgentHook writes Cursor's three hooks (the matcher only on the
// tool hook), keeps what the file holds, and leaves a file that is not JSON
// or cannot be read exactly as it is.
func TestInstallAgentHookContent(t *testing.T) {
	add := agentHookNamed(t, "cursor")
	const cmd = "/opt/komando guide guard --for cursor"
	t.Run("a new file in a new folder", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, ".cursor", "hooks.json")
		f, err := installAgentHook(path, add, cmd, false)
		if err != nil || f.Action != "created" || f.Backup != "" {
			t.Fatalf("%+v, %v", f, err)
		}
		want := map[string]any{"version": float64(1), "hooks": map[string]any{
			"beforeShellExecution": []any{map[string]any{"command": cmd}},
			"beforeReadFile":       []any{map[string]any{"command": cmd}},
			"preToolUse":           []any{map[string]any{"command": cmd, "matcher": "Write|Grep|Delete"}},
		}}
		if got := readJSONFile(t, path); !reflect.DeepEqual(got, want) {
			t.Errorf("hooks file:\n%v\nwant\n%v", got, want)
		}
		if names := dirNames(t, filepath.Dir(path)); !reflect.DeepEqual(names, []string{"hooks.json"}) {
			t.Errorf("a new file leaves a copy of nothing: %v", names)
		}
	})
	t.Run("an empty file", func(t *testing.T) {
		for _, old := range []string{"", " \n\t\n"} {
			path := filepath.Join(t.TempDir(), "hooks.json")
			if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
				t.Fatal(err)
			}
			f, err := installAgentHook(path, add, cmd, false)
			if err != nil || f.Action != "updated" {
				t.Fatalf("%q: %+v, %v", old, f, err)
			}
			if readJSONFile(t, path)["version"] != float64(1) {
				t.Errorf("%q: the hooks are not written", old)
			}
		}
	})
	t.Run("a file that is not JSON is left alone", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "hooks.json")
		const old = "{ not json"
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := installAgentHook(path, add, cmd, false); err == nil || !strings.Contains(err.Error(), "not valid JSON") || !strings.Contains(err.Error(), path) {
			t.Fatalf("error %v", err)
		}
		if b, _ := os.ReadFile(path); string(b) != old {
			t.Errorf("the file was changed: %q", b)
		}
		if names := dirNames(t, dir); len(names) != 1 {
			t.Errorf("a copy was made: %v", names)
		}
	})
	t.Run("a path that cannot be read", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "hooks.json")
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := installAgentHook(path, add, cmd, false)
		if err == nil || strings.Contains(err.Error(), "not valid JSON") {
			t.Fatalf("a folder in the file's place: %v", err)
		}
		if f.Action != "created" || f.Backup != "" {
			t.Errorf("%+v", f)
		}
	})
	t.Run("an update keeps the person's settings and a copy of the old file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "hooks.json")
		const old = `{"theme":"dark"}`
		if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := installAgentHook(path, add, cmd, false)
		if err != nil || f.Action != "updated" || f.Backup == "" {
			t.Fatalf("%+v, %v", f, err)
		}
		if b, err := os.ReadFile(f.Backup); err != nil || string(b) != old {
			t.Errorf("backup %q: %q, %v", f.Backup, b, err)
		}
		if got := readJSONFile(t, path); got["theme"] != "dark" || got["version"] != float64(1) {
			t.Errorf("%v", got)
		}
	})
	t.Run("a second install changes nothing", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "hooks.json")
		if _, err := installAgentHook(path, add, cmd, false); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(path)
		names := dirNames(t, dir)
		f, err := installAgentHook(path, add, cmd, false)
		if err != nil || f.Action != "unchanged" || f.Backup != "" {
			t.Fatalf("%+v, %v", f, err)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(before, after) || !reflect.DeepEqual(dirNames(t, dir), names) {
			t.Errorf("a second install wrote: %v", dirNames(t, dir))
		}
	})
	t.Run("a dry run writes nothing", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "sub", "hooks.json")
		if f, err := installAgentHook(path, add, cmd, true); err != nil || f.Action != "created" {
			t.Fatalf("%+v, %v", f, err)
		}
		if _, err := os.Stat(filepath.Dir(path)); err == nil {
			t.Error("a dry run made the folder")
		}
		path = filepath.Join(dir, "hooks.json")
		const old = `{"theme":"dark"}`
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := installAgentHook(path, add, cmd, true)
		if err != nil || f.Action != "updated" || f.Backup == "" {
			t.Fatalf("%+v, %v", f, err)
		}
		if b, _ := os.ReadFile(path); string(b) != old {
			t.Errorf("a dry run changed the file: %q", b)
		}
		if _, err := os.Lstat(f.Backup); err == nil {
			t.Error("a dry run wrote the copy")
		}
	})
}

// installGuardHook does the same for Claude Code's settings file: other
// tools' hooks stay, a file that is not JSON or cannot be read is left
// alone, a second install and a dry run write nothing, and a new file
// gets no copy.
func TestInstallGuardHookRefusals(t *testing.T) {
	const prog = "/opt/komando"
	t.Run("a new file in a new folder", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, ".claude", "settings.json")
		f, err := installGuardHook(path, prog, false)
		if err != nil || f.Action != "created" || f.Backup != "" {
			t.Fatalf("%+v, %v", f, err)
		}
		if names := dirNames(t, filepath.Dir(path)); !reflect.DeepEqual(names, []string{"settings.json"}) {
			t.Errorf("a new file leaves a copy of nothing: %v", names)
		}
		v := readJSONFile(t, path)
		if got := guardHookCommands(v); !reflect.DeepEqual(got, []string{guardHookLine(prog, "claude")}) {
			t.Errorf("hook lines %q", got)
		}
	})
	t.Run("a file that is not JSON is left alone", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "settings.json")
		const old = "{ not json"
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := installGuardHook(path, prog, false); err == nil || !strings.Contains(err.Error(), "not valid JSON") || !strings.Contains(err.Error(), path) {
			t.Fatalf("error %v", err)
		}
		if b, _ := os.ReadFile(path); string(b) != old {
			t.Errorf("the file was changed: %q", b)
		}
		if names := dirNames(t, dir); len(names) != 1 {
			t.Errorf("a copy was made: %v", names)
		}
	})
	t.Run("a path that cannot be read", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "settings.json")
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := installGuardHook(path, prog, false)
		if err == nil || strings.Contains(err.Error(), "not valid JSON") {
			t.Fatalf("a folder in the file's place: %v", err)
		}
		if f.Action != "created" || f.Backup != "" {
			t.Errorf("%+v", f)
		}
	})
	t.Run("other hooks and other settings stay", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "settings.json")
		const old = `{"theme":"dark","hooks":{"PostToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"fmt"}]}],"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"mine"}]}]}}`
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := installGuardHook(path, prog, false)
		if err != nil || f.Action != "updated" || f.Backup == "" {
			t.Fatalf("%+v, %v", f, err)
		}
		if b, err := os.ReadFile(f.Backup); err != nil || string(b) != old {
			t.Errorf("backup %q: %q, %v", f.Backup, b, err)
		}
		got := readJSONFile(t, path)
		hooks, _ := got["hooks"].(map[string]any)
		if got["theme"] != "dark" || hooks["PostToolUse"] == nil {
			t.Errorf("the person's settings are gone: %v", got)
		}
		if pre, _ := hooks["PreToolUse"].([]any); len(pre) != 2 || !strings.Contains(jsonStr(pre[0]), `"mine"`) || !strings.Contains(hookText(jsonStr(pre[1])), "guide guard") {
			t.Errorf("PreToolUse %v", hooks["PreToolUse"])
		}
	})
	t.Run("a second install changes nothing", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "settings.json")
		if _, err := installGuardHook(path, prog, false); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(path)
		names := dirNames(t, dir)
		f, err := installGuardHook(path, prog, false)
		if err != nil || f.Action != "unchanged" || f.Backup != "" {
			t.Fatalf("%+v, %v", f, err)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(before, after) || !reflect.DeepEqual(dirNames(t, dir), names) {
			t.Errorf("a second install wrote: %v", dirNames(t, dir))
		}
	})
	t.Run("a dry run writes nothing", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "sub", "settings.json")
		if f, err := installGuardHook(path, prog, true); err != nil || f.Action != "created" {
			t.Fatalf("%+v, %v", f, err)
		}
		if _, err := os.Stat(filepath.Dir(path)); err == nil {
			t.Error("a dry run made the folder")
		}
		path = filepath.Join(dir, "settings.json")
		const old = `{"theme":"dark"}`
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := installGuardHook(path, prog, true)
		if err != nil || f.Action != "updated" || f.Backup == "" {
			t.Fatalf("%+v, %v", f, err)
		}
		if b, _ := os.ReadFile(path); string(b) != old {
			t.Errorf("a dry run changed the file: %q", b)
		}
		if _, err := os.Lstat(f.Backup); err == nil {
			t.Error("a dry run wrote the copy")
		}
	})
}

// The doctor chain of an installed hook: the line's program, the hook
// lines found in a settings file, what is wrong with one, and what is wrong
// with its program. Each answer has its own row here.
func TestHookLineProgram(t *testing.T) {
	was := hookOS
	hookOS = "linux"
	t.Cleanup(func() { hookOS = was })
	for _, c := range []struct {
		name, line, prog string
		wrapped          bool
	}{
		{"the wrapped line", guardHookLine("/opt/komando", "claude"), "/opt/komando", true},
		{"the wrapped line, a path with a space", guardHookLine("/My Apps/komando", "codex"), "/My Apps/komando", true},
		{"the old line", "/opt/komando guide guard", "/opt/komando", false},
		{"the old line, quoted", "'/My Apps/komando' guide guard --for cursor", "/My Apps/komando", false},
		{"a sh line of another shape", "/bin/sh -c 'echo hi' /opt/komando", "/bin/sh", false},
		{"a sh line with too few words", "/bin/sh -c script", "/bin/sh", false},
		{"one word", "komando", "komando", false},
	} {
		if prog, wrapped := hookLineProgram(c.line); prog != c.prog || wrapped != c.wrapped {
			t.Errorf("%s: %q gives %q, %v; want %q, %v", c.name, c.line, prog, wrapped, c.prog, c.wrapped)
		}
	}
}

func TestFirstWordOfAHookLine(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "",
		"komando":                    "komando",
		"  /opt/komando guide guard": "/opt/komando",
		"/opt/komando\tguide":        "/opt/komando",
		`"/My Apps/k" x`:             "/My Apps/k",
		`/My\ Apps/k x`:              "/My Apps/k",
		`'/it'\''s/k' x`:             "/it's/k",
		`/opt/komando\`:              `/opt/komando\`,
	} {
		if got := firstWord(in); got != want {
			t.Errorf("firstWord(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGuardHookCommandsAreFoundAnywhere(t *testing.T) {
	var v any
	if err := json.Unmarshal([]byte(`{
		"b": [{"command": "/b/komando guide guard"}, {"command": "ls"}, {"command": 7}],
		"a": {"hooks": [{"command": "/a/komando guide guard --for cursor"}]},
		"command": "/top/komando guide guard",
		"text": "komando guide guard"}`), &v); err != nil {
		t.Fatal(err)
	}
	want := []string{"/top/komando guide guard", "/a/komando guide guard --for cursor", "/b/komando guide guard"}
	if got := guardHookCommands(v); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := guardHookCommands(nil); len(got) != 0 {
		t.Errorf("nothing: %q", got)
	}
	if got := guardHookCommands("komando guide guard"); len(got) != 0 {
		t.Errorf("a bare string is no hook entry: %q", got)
	}
}

func TestGuardProgramProblem(t *testing.T) {
	unixOnly(t, "program checks read Unix modes")
	dir := t.TempDir()
	mk := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	folder := filepath.Join(dir, "folder")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, prog, want string }{
		{"a bare name", "komando", "its command komando is not a full path"},
		{"a relative path", "bin/komando", "its command bin/komando is not a full path"},
		{"a path that is gone", filepath.Join(dir, "gone"), "does not exist"},
		{"a folder", folder, "is not a program"},
		{"a file with no execute bit", mk("plain", 0o644), "is not a program"},
		{"a program every user may write", mk("open", 0o777), "may be changed by every user of this computer"},
		{"a good program", mk("good", 0o755), ""},
	} {
		got := guardProgramProblem(c.prog)
		switch {
		case c.want == "" && got != "", c.want != "" && !strings.Contains(got, c.want):
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		case c.want != "" && !strings.Contains(got, c.prog):
			t.Errorf("%s: %q does not name the program", c.name, got)
		}
	}
}

func TestGuardHookProblemPerForm(t *testing.T) {
	unixOnly(t, "program checks read Unix modes")
	good := fakeKomando(t, t.TempDir(), "komando", "exit 0")
	gone := filepath.Join(t.TempDir(), "gone")
	was := hookOS
	t.Cleanup(func() { hookOS = was })
	for _, c := range []struct {
		name, os, line, want string
	}{
		{"wrapped, program gone", "linux", guardHookLine(gone, "claude"), "so the agent's every tool call is refused"},
		{"old line, program gone", "linux", gone + " guide guard", "so the agent goes on without the guard"},
		{"old line, program there", "linux", good + " guide guard", "it uses the old hook line, which lets a call through when komando is missing"},
		{"wrapped, program there", "linux", guardHookLine(good, "codex"), ""},
		{"old line on Windows", "windows", good + " guide guard", "it uses the old hook line, which lets a call through when komando is missing"},
	} {
		hookOS = c.os
		line := c.line
		if c.os == "linux" && strings.HasPrefix(c.name, "wrapped") { // the wrapped form is the Unix one
			line = c.line
		}
		got := guardHookProblem(line)
		if c.want == "" && got != "" || c.want != "" && !strings.HasSuffix(got, c.want) {
			t.Errorf("%s: %q, want it to end with %q", c.name, got, c.want)
		}
	}
}

// claudeGuard reads a settings file: no file, a file that is not JSON, one
// with no guard, and one with guard lines, of which the first problem is
// the one reported.
func TestClaudeGuardReadsSettingsFiles(t *testing.T) {
	unixOnly(t, "program checks read Unix modes")
	was := hookOS
	hookOS = "linux"
	t.Cleanup(func() { hookOS = was })
	dir := t.TempDir()
	good := fakeKomando(t, dir, "komando", "exit 0")
	gone := filepath.Join(dir, "gone")
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	entry := func(line string) string { b, _ := json.Marshal(line); return `{"command":` + string(b) + `}` }
	for _, c := range []struct {
		name, path string
		found      bool
		problem    string // a part of it, "" for none
	}{
		{"no file", filepath.Join(dir, "none.json"), false, ""},
		{"not JSON, no guard", write("a.json", "{ nope"), false, "a.json is not valid JSON, so the agent reads no hooks from it"},
		{"not JSON, with the guard's words", write("b.json", `{ "x": komando guide guard`), true, "b.json is not valid JSON"},
		{"JSON, no guard", write("c.json", `{"hooks":{"PreToolUse":[`+entry("fmt")+`]}}`), false, ""},
		{"a good wrapped line", write("d.json", `{"hooks":{"PreToolUse":[`+entry(guardHookLine(good, "claude"))+`]}}`), true, ""},
		{"the first problem is kept", write("e.json", `{"hooks":{"A":[`+entry(guardHookLine(gone, "claude"))+`],"B":[`+entry(good+" guide guard")+`]}}`), true, "does not exist"},
		{"a good line after a problem", write("f.json", `{"hooks":{"A":[`+entry(good+" guide guard")+`],"B":[`+entry(guardHookLine(gone, "claude"))+`]}}`), true, "old hook line"},
	} {
		found, problem := claudeGuard(c.path)
		if found != c.found || c.problem == "" && problem != "" || !strings.Contains(problem, c.problem) {
			t.Errorf("%s: found %v, problem %q; want found %v, problem with %q", c.name, found, problem, c.found, c.problem)
		}
	}
}

// A line that names the settings file of a moved agent folder is found
// whichever agent's variable it is: the first folder's pattern not
// matching does not end the search. Claude's variable comes first in the
// order the patterns are tried, so only the second folder's file is named.
func TestGuardFileNamedInFindsALaterMovedFolder(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", filepath.Join(root, "home"))
	claude, codex := filepath.Join(root, "claude-cfg"), filepath.Join(root, "codex-cfg")
	t.Setenv("CLAUDE_CONFIG_DIR", claude)
	t.Setenv("CODEX_HOME", codex)
	t.Setenv("GEMINI_CLI_HOME", "")
	t.Setenv("CURSOR_CONFIG_DIR", "")
	for line, want := range map[string]string{
		"echo x > " + filepath.ToSlash(filepath.Join(claude, "settings.json")):     "settings.json",
		"echo x > " + filepath.ToSlash(filepath.Join(codex, "hooks.json")):         "hooks.json",
		"echo x > " + filepath.ToSlash(filepath.Join(codex, "config.toml")) + " ;": "config.toml",
		"cat " + filepath.ToSlash(filepath.Join(codex, "hooks", "a.sh")):           "hooks",
	} {
		if got := guardFileNamedIn(line); got == "" || !strings.Contains(got, want) {
			t.Errorf("%s: found %q, want a name with %q", line, got, want)
		}
	}
	if got := guardFileNamedIn("echo x > " + filepath.ToSlash(filepath.Join(root, "other", "hooks.json"))); got != "" {
		t.Errorf("a file in a folder no variable names: found %q", got)
	}
}

// With two agents' settings folders moved, a line that changes a file in
// the second one is refused as it is in the first (the pattern of Claude's
// folder not matching does not end the reading).
func TestGuardRefusesTheSecondMovedAgentFolder(t *testing.T) {
	home, _ := guardLineHome(t)
	cc, cx := filepath.ToSlash(filepath.Join(home, "cc1")), filepath.ToSlash(filepath.Join(home, "cx1"))
	t.Setenv("CLAUDE_CONFIG_DIR", cc)
	t.Setenv("CODEX_HOME", cx)
	t.Setenv("GEMINI_CLI_HOME", "")
	t.Setenv("CURSOR_CONFIG_DIR", "")
	checkLines(t, home, home, []string{
		`python3 -c "open('` + cx + `/config.toml','w')"`,
		`echo x > ` + cx + `/hooks.json`,
		`sed -i s/a/b/ ` + cx + `/hooks.json`,
		`python3 -c "open('` + cc + `/settings.json','w')"`,
	}, true)
}

// agent skill install in a project uses the project's own folder, whatever
// a variable says; for the home it follows the variable. Every file of the
// home is listed once when no variable moves a folder, and the moved one
// is listed beside the default one when a variable does.
func TestHookFolderAndHomeHookFiles(t *testing.T) {
	root := t.TempDir()
	home, base := filepath.Join(root, "home"), filepath.Join(root, "proj")
	moved := filepath.Join(root, "cc-cfg")
	t.Setenv("HOME", home)
	for _, e := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME", "CURSOR_CONFIG_DIR"} {
		t.Setenv(e, "")
	}
	files := homeHookFiles(home)
	seen := map[string]int{}
	for _, f := range files {
		seen[f]++
	}
	if len(files) != len(seen) || len(files) == 0 {
		t.Errorf("no variable set: homeHookFiles lists %v, want each file once", files)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", moved)
	if got, want := hookFolder(".claude", base, true), filepath.Join(base, ".claude"); got != want {
		t.Errorf("project hookFolder = %s, want %s", got, want)
	}
	if got := hookFolder(".claude", home, false); got != moved {
		t.Errorf("home hookFolder = %s, want the moved folder %s", got, moved)
	}
	if got := homeHookFiles(home); !slices.Contains(got, filepath.Join(moved, "settings.json")) || !slices.Contains(got, filepath.Join(home, ".claude", "settings.json")) {
		t.Errorf("homeHookFiles with the variable set = %v, want the moved and the default settings file", got)
	}
}

// When the old copy of a settings file cannot be kept, the settings file
// is left as it was and the install fails: a backup name one character too
// long for the file system is the failing copy.
func TestGuardHookInstallStopsWhenTheBackupFails(t *testing.T) {
	const old = `{"env":{"A":"b"}}` + "\n"
	setup := func(t *testing.T) string {
		dir := t.TempDir()
		path := filepath.Join(dir, strings.Repeat("s", 246)+".json") // .bak fits, .bak.<time> does not
		for _, p := range []string{path, path + ".bak"} {
			if err := os.WriteFile(p, []byte(old), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	check := func(t *testing.T, path string, f skillFile, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("no error, backup %q", f.Backup)
		}
		if got, _ := os.ReadFile(path); string(got) != old {
			t.Errorf("the settings file was changed to %q", got)
		}
	}
	t.Run("claude", func(t *testing.T) {
		path := setup(t)
		f, err := installGuardHook(path, "/usr/local/bin/k", false)
		check(t, path, f, err)
	})
	t.Run("other agent", func(t *testing.T) {
		path := setup(t)
		f, err := installAgentHook(path, func(m map[string]any, c string) { m["hooks"] = c }, "k guide guard --for codex", false)
		check(t, path, f, err)
	})
}

// A settings file that holds only null has no settings yet: each install
// adds the guard and keeps the old file as a copy. A null inside the file
// is no reason to lose what else it holds.
func TestInstallHooksIntoNullSettings(t *testing.T) {
	const prog = "/opt/komando"
	installs := map[string]func(path string) (skillFile, error){
		"claude": func(path string) (skillFile, error) { return installGuardHook(path, prog, false) },
	}
	for _, h := range agentHooks {
		installs[h.name] = func(path string) (skillFile, error) {
			return installAgentHook(path, h.add, guardHookLine(prog, h.name), false)
		}
	}
	for name, install := range installs {
		for _, old := range []string{"null", " null\n", `{"hooks":null,"theme":"dark","list":[1,null]}`} {
			t.Run(name+" "+old, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "settings.json")
				if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
					t.Fatal(err)
				}
				f, err := install(path)
				if err != nil || f.Action != "updated" || f.Backup == "" {
					t.Fatalf("%+v, %v", f, err)
				}
				if b, err := os.ReadFile(f.Backup); err != nil || string(b) != old {
					t.Errorf("backup %q: %q, %v", f.Backup, b, err)
				}
				got := readJSONFile(t, path)
				if hooks, _ := got["hooks"].(map[string]any); len(hooks) == 0 {
					t.Errorf("no guard in %v", got)
				}
				if strings.Contains(old, "theme") && (got["theme"] != "dark" || !reflect.DeepEqual(got["list"], []any{float64(1), nil})) {
					t.Errorf("the person's settings are gone: %v", got)
				}
			})
		}
	}
}
