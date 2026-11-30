package cli

import (
	"reflect"
	"testing"
)

// Each harness sends its own hook input; guardCalls turns it into the Claude
// Code tool calls the guard checks, so a call of any harness is held to the
// same rules. Input it does not know gives none (it is let through). The
// file tools that change or remove a file give a Read and a Write call.
func TestGuardCallsPerAgentGaps(t *testing.T) {
	for _, c := range []struct {
		name, agent, in string
		want            []agentCall
	}{
		{"cursor shell", "cursor", `{"hook_event_name":"beforeShellExecution","command":"ls"}`,
			[]agentCall{{"Bash", map[string]any{"command": "ls"}}}},
		{"cursor read", "cursor", `{"hook_event_name":"beforeReadFile","file_path":"/a/b"}`,
			[]agentCall{{"Read", map[string]any{"file_path": "/a/b"}}}},
		{"cursor pre-tool Shell", "cursor", `{"tool_name":"Shell","tool_input":{"command":"ls -la"}}`,
			[]agentCall{{"Bash", map[string]any{"command": "ls -la"}}}},
		{"cursor pre-tool Write by path", "cursor", `{"tool_name":"Write","tool_input":{"path":"/a/p"}}`,
			[]agentCall{{"Read", map[string]any{"file_path": "/a/p"}}, {"Write", map[string]any{"file_path": "/a/p"}}}},
		{"cursor pre-tool Read by target_file", "cursor", `{"tool_name":"Read","tool_input":{"target_file":"/a/t"}}`,
			[]agentCall{{"Read", map[string]any{"file_path": "/a/t"}}}},
		{"cursor pre-tool Delete by file_path", "cursor", `{"tool_name":"Delete","tool_input":{"file_path":"/a/f","path":"/a/other"}}`,
			[]agentCall{{"Read", map[string]any{"file_path": "/a/f"}}, {"Write", map[string]any{"file_path": "/a/f"}}}},
		{"cursor pre-tool Grep", "cursor", `{"tool_name":"Grep","tool_input":{"path":"/a","glob":"*.go"}}`,
			[]agentCall{{"Grep", map[string]any{"path": "/a", "glob": "*.go"}}}},
		{"cursor unknown tool", "cursor", `{"tool_name":"Other","tool_input":{}}`, nil},
		{"cursor unknown event", "cursor", `{"hook_event_name":"afterFileEdit"}`, nil},
		{"gemini shell", "gemini", `{"tool_name":"run_shell_command","tool_input":{"command":"ls"}}`,
			[]agentCall{{"Bash", map[string]any{"command": "ls"}}}},
		{"gemini read", "gemini", `{"tool_name":"read_file","tool_input":{"file_path":"/a/b"}}`,
			[]agentCall{{"Read", map[string]any{"file_path": "/a/b"}}}},
		{"gemini write", "gemini", `{"tool_name":"write_file","tool_input":{"file_path":"/a/b"}}`,
			[]agentCall{{"Read", map[string]any{"file_path": "/a/b"}}, {"Write", map[string]any{"file_path": "/a/b"}}}},
		{"gemini read many", "gemini", `{"tool_name":"read_many_files","tool_input":{"paths":["/a","/b"],"include":["*.go"]}}`,
			[]agentCall{{"Grep", map[string]any{"path": "/a", "glob": "/a"}}, {"Grep", map[string]any{"path": "/b", "glob": "/b"}}, {"Grep", map[string]any{"path": "*.go", "glob": "*.go"}}}},
		{"gemini glob", "gemini", `{"tool_name":"glob","tool_input":{"path":"/a","pattern":"*.go"}}`,
			[]agentCall{{"Glob", map[string]any{"path": "/a", "glob": "*.go"}}}},
		{"gemini grep_search", "gemini", `{"tool_name":"grep_search","tool_input":{"path":"/a","include":"*.go"}}`,
			[]agentCall{{"Grep", map[string]any{"path": "/a", "glob": "*.go"}}}},
		{"gemini list_directory", "gemini", `{"tool_name":"list_directory","tool_input":{"dir_path":"/a"}}`,
			[]agentCall{{"Glob", map[string]any{"path": "/a"}}}},
		{"gemini unknown tool", "gemini", `{"tool_name":"web_fetch","tool_input":{"url":"x"}}`, nil},
		{"codex shell", "codex", `{"tool_name":"Bash","tool_input":{"command":"ls"}}`,
			[]agentCall{{"Bash", map[string]any{"command": "ls"}}}},
		{"codex patch", "codex", `{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Update File: /a/b\n*** Add File: /a/c\n*** End Patch"}}`,
			[]agentCall{{"Write", map[string]any{"file_path": "/a/b"}}, {"Write", map[string]any{"file_path": "/a/c"}}}},
		{"codex edit by file_path", "codex", `{"tool_name":"Edit","tool_input":{"file_path":"/a/e"}}`,
			[]agentCall{{"Write", map[string]any{"file_path": "/a/e"}}}},
		{"codex write with no file", "codex", `{"tool_name":"Write","tool_input":{}}`, nil},
		{"codex unknown tool", "codex", `{"tool_name":"Read","tool_input":{"file_path":"/a/b"}}`, nil},
		{"unknown agent", "other", `{"tool_name":"Bash","tool_input":{"command":"ls"}}`, nil},
		{"not json", "cursor", `not json`, nil},
		{"no tool input", "gemini", `{"tool_name":"glob"}`,
			[]agentCall{{"Glob", map[string]any{"path": "", "glob": ""}}}},
	} {
		got := guardCalls(c.agent, []byte(c.in))
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: guardCalls(%q) = %v, want %v", c.name, c.agent, got, c.want)
		}
	}
}
