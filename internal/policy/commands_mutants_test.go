package policy

import (
	"slices"
	"testing"
)

// The tests in this file kill mutants that mutation testing (make mutation,
// docs/design/mutation-testing.md) found alive in commands.go: how the
// words of a line become commands, and how wrappers and container execs
// are peeled.

// A pipe feeds the next command only; any other separator starts afresh.
func TestSimpleCommandsUpstreamOnlyAcrossAPipe(t *testing.T) {
	for _, c := range []struct {
		line string
		up   [][]string // upstream of the last command
	}{
		{"cat f | docker exec web sh", [][]string{{"cat", "f"}}},
		{"cat f | grep x | docker exec web sh", [][]string{{"cat", "f"}, {"grep", "x"}}},
		{"cat f && docker exec web sh", nil},
		{"cat f ; docker exec web sh", nil},
		{"cat f || docker exec web sh", nil},
		{"cat f | grep x && docker exec web sh", nil},
	} {
		cmds, _ := simpleCommands(c.line)
		last := cmds[len(cmds)-1]
		if !slices.EqualFunc(last.upstream, c.up, slices.Equal[[]string]) || len(last.upstream) != len(c.up) {
			t.Errorf("%q: upstream = %v, want %v", c.line, last.upstream, c.up)
		}
	}
}

func TestRulesCommandLookupRunsNothing(t *testing.T) {
	runSteady(t, []carriedCase{
		{"command -v", "command -v rm /srv/x", ""},
		{"command -V", "command -V rm /srv/x", ""},
		{"command -p still runs", "command -p rm /srv/x", "rm-files"},
		{"command runs", "command rm /srv/x", "rm-files"},
	})
}

func TestRulesK3sOnlyWrapsKubectl(t *testing.T) {
	runSteady(t, []carriedCase{
		{"k3s with another word", "k3s rm /srv/x", ""},
		{"k3s alone", "k3s", ""},
		{"k3s kubectl exec", "k3s kubectl exec web -- rm /srv/x", "rm-files"},
		{"microk8s kubectl exec", "microk8s kubectl exec web -- rm /srv/x", "rm-files"},
	})
}

// A wrapper with nothing left to wrap, or fewer words than it skips, runs nothing and is no panic.
func TestRulesWrapperWithNothingToWrap(t *testing.T) {
	runSteady(t, []carriedCase{
		{"sudo with only an option", "sudo -n", ""},
		{"timeout alone", "timeout", ""},
		{"timeout with only a duration", "timeout 30", ""},
		{"timeout with the end of options and nothing after", "timeout --", ""},
		{"flock with the end of options and nothing after", "flock --", ""},
		{"chroot with the end of options and nothing after", "chroot --", ""},
		{"cmd without /c", "cmd echo hi", ""},
		{"cmd /c rm", "cmd /c del C:\\srv\\x", "rm-files"},
		{"docker exec with only options", "docker exec -it", ""},
		{"docker exec with only a container", "docker exec web", ""},
	})
}

// The options of docker exec and kubectl exec, with the value glued on or apart.
func TestRulesExecOptionValues(t *testing.T) {
	runSteady(t, []carriedCase{
		{"--user apart", "docker exec --user root web rm /srv/x", "rm-files"},
		{"--user glued", "docker exec --user=root web rm /srv/x", "rm-files"},
		{"-u apart", "docker exec -u root web rm /srv/x", "rm-files"},
		{"--workdir apart", "docker exec --workdir /srv web rm /srv/x", "rm-files"},
		{"compose --index apart", "docker compose exec --index 2 web rm /srv/x", "rm-files"},
		{"compose --index glued", "docker compose exec --index=2 web rm /srv/x", "rm-files"},
		{"kubectl old form", "kubectl exec web-0 rm /srv/x", "rm-files"},
		{"kubectl old form with namespace", "kubectl exec -n prod web-0 rm /srv/x", "rm-files"},
		{"kubectl old form with long namespace", "kubectl exec --namespace=prod web-0 rm /srv/x", "rm-files"},
	})
}
