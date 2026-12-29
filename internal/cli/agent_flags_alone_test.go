package cli

import (
	"fmt"
	"strings"
	"testing"
)

// agentNoPerson makes tcl an AI agent's call (by env, one of the agent
// markers) where nobody can allow anything: the approval window either
// cannot show (no screen) or the person says no. It returns the number of
// windows komando tried to open.
func agentNoPerson(t *testing.T, env string, shown bool) *int {
	t.Helper()
	noAgent(t)
	setCallerEnv(t, env, "1")
	n := new(int)
	saved := askOnScreen
	askOnScreen = func(*call, string) (bool, bool) { *n++; return false, shown }
	t.Cleanup(func() { askOnScreen = saved; resetApproval() })
	resetApproval()
	return n
}

// TestAgentFlagAloneOpensNothing: for an AI agent, --yes, --allow-dangerous
// and --reveal alone open nothing in any risk tier. With no screen, or a
// person who says no, the command stops with a policy exit, changes
// nothing, and its hint sends the agent to its person, never to the flag
// alone.
func TestAgentFlagAloneOpensNothing(t *testing.T) {
	all := []string{"--yes", "--allow-dangerous", "--reveal"}
	for _, env := range []string{"KOMANDO_AGENT", "CLAUDECODE"} {
		for _, shown := range []bool{false, true} {
			name := env + "/no-screen"
			if shown {
				name = env + "/person-says-no"
			}
			t.Run(name, func(t *testing.T) {
				invHome(t)
				noAgent(t)
				mustRun(t, "host", "ssh", "add", "web1", "u@10.0.0.9", "--protected")
				t.Setenv("KOMANDO_FLAGS_PW", "a-stored-password-123")
				mustRun(t, "credential", "password", "add", "p1", "--from-env", "KOMANDO_FLAGS_PW")

				for _, c := range []struct {
					tier string
					args []string
					host string // a host that must still be there, or must not be there
					kept bool
				}{
					{"protected", append([]string{"host", "ssh", "edit", "web1", "--user", "root"}, all...), "web1", true},
					{"protected+dangerous", append([]string{"host", "ssh", "remove", "web1"}, all...), "web1", true},
					{"safety", append([]string{"host", "ssh", "add", "w2", "u@10.0.0.6", "--proxy-command", "nc %h %p"}, all...), "w2", false},
					{"dangerous", append([]string{"host", "ssh", "add", "w3", "u@10.0.0.7", "--proxy-command", "rm -rf / ; nc %h %p"}, all...), "w3", false},
				} {
					agentNoPerson(t, env, shown)
					_, e := invRun(t, c.args...)
					if e == nil || e.Exit != 6 {
						t.Errorf("%s: %v ran for an agent with the flags alone: %+v", c.tier, c.args, e)
						continue
					}
					approvalHint(tcl, e) // as runCall does before the envelope
					if strings.Contains(e.Hint, "in a script") || !strings.Contains(e.Hint, "user") {
						t.Errorf("%s: the hint does not send the agent to its person: %q", c.tier, e.Hint)
					}
					noAgent(t)
					st, err := loadState()
					if err != nil {
						t.Fatal(err)
					}
					h, there := st.Hosts[c.host]
					if there != c.kept {
						t.Errorf("%s: host %s there=%v, want %v", c.tier, c.host, there, c.kept)
					}
					if c.host == "web1" && there && h.User != "u" {
						t.Errorf("%s: web1 changed: user %q", c.tier, h.User)
					}
				}

				// reveal: no window at all, even one a person could answer
				n := agentNoPerson(t, env, shown)
				d, e := invRun(t, append([]string{"credential", "password", "show", "p1"}, all...)...)
				if e == nil || e.Code != "REVEAL_NEEDS_TERMINAL" || *n != 0 {
					t.Errorf("credential password show --reveal: %+v, %d windows", e, *n)
				}
				if strings.Contains(fmt.Sprint(d), "a-stored-password-123") {
					t.Error("the agent read the password")
				}

				// person tier: no flag opens it
				agentNoPerson(t, env, shown)
				if _, e := invRun(t, append([]string{"credential", "password", "add", "p2"}, all...)...); e == nil || e.Code != "NEEDS_PERSON" {
					t.Errorf("credential password add with every flag: %+v", e)
				}
			})
		}
	}
}
