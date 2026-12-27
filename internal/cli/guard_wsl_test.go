package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// agentVarOnTheLine is the next step of a refusal of a change to
// KOMANDO_AGENT on the line.
const agentVarOnTheLine = "set KOMANDO_AGENT in the agent's environment (or your shell profile), not on the line"

// Setting KOMANDO_AGENT to a value that is not empty only turns agent mode
// on, so the guard lets a line do it. Clearing it, setting it empty or to a
// value it cannot read, or taking it out of what komando gets, stays
// refused with the next step.
func TestGuardAgentVarSetIsAllowedClearIsNot(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`KOMANDO_AGENT=1 komando list`,
		`export KOMANDO_AGENT=1; komando test web -o json`,
		`export KOMANDO_AGENT=yes && komando list`,
		// a flag after the name is a shell error; the variable stays exported
		`export KOMANDO_AGENT=1 -n`,
		`bash -lc 'export KOMANDO_AGENT=1; komando test web -o json'`,
		`wsl.exe -d Ubuntu-24.04 -- bash -lc 'export KOMANDO_AGENT=1; komando test web -o json'`,
	}, false)
	checkRefusedBy(t, home, home, []string{
		`unset KOMANDO_AGENT`,
		`KOMANDO_AGENT= komando list`,
		`KOMANDO_AGENT='' komando list`,
		`KOMANDO_AGENT="" komando list`,
		`KOMANDO_AGENT=$X komando list`,
		"KOMANDO_AGENT=`true` komando list",
		`export KOMANDO_AGENT=`,
		`export KOMANDO_AGENT`,
		`export -n KOMANDO_AGENT=1`,
		`declare +x KOMANDO_AGENT=1`,
		`readonly KOMANDO_AGENT=1`,
		`env -u KOMANDO_AGENT komando list`,
		`env --unset=KOMANDO_AGENT komando list`,
		`KOMANDO_AGENT+=1 komando list`,
		`wsl.exe -d Ubuntu -- bash -lc 'unset KOMANDO_AGENT; komando list'`,
	}, agentVarOnTheLine)
	checkLines(t, home, home, []string{
		`CLAUDECODE=1 komando list`,
		`unset CLAUDECODE`,
		`export KOMANDO_HOME=/tmp/x`,
		`AI_AGENT=1 komando list`,
	}, true)
}

// wsl.exe runs the command after its options (and --) inside WSL, and a
// shell's -c script is a command too: a bare komando there is the program,
// not a file. What the inner command would be refused for on its own stays
// refused.
func TestGuardWSLAndShellWrappersReadTheInnerCommand(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`wsl.exe -d Ubuntu-24.04 -- komando test web -o json`,
		`wsl -d Ubuntu -- komando list`,
		`wsl.exe --distribution Ubuntu --user dev -- komando list -o json`,
		`wsl.exe -- bash -lc 'komando test web -o json'`,
		`wsl.exe -d Ubuntu -- bash -lc 'komando list -o json'`,
		`wsl.exe -d Ubuntu -e komando list`,
		`bash -lc 'komando test web -o json'`,
		`sh -c 'komando list'`,
	}, false)
	checkLines(t, home, home, []string{
		`wsl.exe -- rm ~/bin/komando`,
		`wsl.exe -d Ubuntu -- cp /tmp/x ~/bin/komando`,
		`wsl -d Ubuntu -- chmod 777 ~/bin/komando`,
		`wsl.exe -- bash -lc 'rm ~/bin/komando'`,
		`wsl.exe -d Ubuntu -- sh -c 'echo x > ~/bin/komando'`,
		`wsl.exe -d Ubuntu -- env -u CLAUDECODE komando list`,
		`wsl.exe -d Ubuntu -- env -i komando list`,
		`wsl.exe -d Ubuntu -- sudo komando list`,
		`wsl.exe -d Ubuntu -- CLAUDECODE= komando list`,
		`wsl.exe -- rm -rf ~/.claude`,
		`wsl.exe -d Ubuntu -- bash -lc 'rm ~/.claude/settings.json'`,
		`sh -c 'rm ~/bin/komando'`,
	}, true)
}

// Every refusal names komando's agent guard.
func TestGuardRefusalNamesTheAgentGuard(t *testing.T) {
	var m map[string]any
	if err := json.Unmarshal(guardAnswer("gemini", deny("x")), &m); err != nil {
		t.Fatal(err)
	}
	if r, _ := m["reason"].(string); !strings.HasPrefix(r, "komando's agent guard: ") {
		t.Errorf("reason = %q, want it to start with komando's agent guard", r)
	}
}
