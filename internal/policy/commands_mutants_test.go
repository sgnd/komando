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

// ValuedOptions lists the options of a wrapper that take the next word, short ones as "-u" and
// long ones as written, and is nil for a program the policy does not read as a wrapper.
func TestValuedOptionsOfAWrapper(t *testing.T) {
	for name, want := range map[string][]string{
		"env":     {"-u", "-C", "-S", "-a", "-P", "-L", "-U", "--unset", "--chdir", "--split-string", "--argv0"},
		"nice":    {"-n", "--adjustment"},
		"timeout": {"-s", "-k", "--signal", "--kill-after"},
		"doas":    {"-u", "-C", "-a"},
	} {
		got := ValuedOptions(name)
		if len(got) != len(want) {
			t.Errorf("%s: %d options %v, want %v", name, len(got), got, want)
		}
		for _, o := range want {
			if !got[o] {
				t.Errorf("%s: %s takes no value for the policy, want it to", name, o)
			}
		}
		for _, o := range []string{"-x", "-", "u", "--nope"} {
			if got[o] {
				t.Errorf("%s: %s takes a value for the policy, want it not to", name, o)
			}
		}
	}
	for _, name := range []string{"ls", "rm", "", "ENV"} {
		if got := ValuedOptions(name); got != nil {
			t.Errorf("%q is no wrapper, got %v", name, got)
		}
	}
	// a fresh map each time: a caller may change it
	a := ValuedOptions("env")
	delete(a, "-u")
	if !ValuedOptions("env")["-u"] {
		t.Error("ValuedOptions hands out a map the policy keeps")
	}
}

// A command whose first word only the branch's reading takes off
// ($X cd /srv: the branch reads cd, main reads $X) leaves the folder
// unknown, is not judged as cd, and is judged as main reads it.
func TestSimpleCommandsReadingsDisagreeOnCd(t *testing.T) {
	for _, line := range []string{"$X cd /srv", `"$X" cd /srv`, "$@ cd /srv"} {
		cmds, whole := simpleCommands(line + " && rm x")
		if !whole {
			t.Errorf("%q: not read whole", line)
		}
		if len(cmds) != 2 {
			t.Fatalf("%q: commands %v, want main's reading and rm", line, cmds)
		}
		if first := cmds[0]; first.name() == "cd" || len(first.args) != 3 || first.args[1] != "cd" || first.at.known {
			t.Errorf("%q: first command %q at %+v, want main's reading in an unknown folder", line, first.args, first.at)
		}
		if rm := cmds[1]; rm.name() != "rm" || rm.at.known {
			t.Errorf("%q: then %q at %+v, want rm in an unknown folder", line, rm.args, rm.at)
		}
	}
}

// Past wrapperLimit wrappers the program that runs is not known: both
// readings say the line is not whole, each on its own.
func TestReadingsPastWrapperLimitNotWhole(t *testing.T) {
	args := append(slices.Repeat([]string{"nice"}, wrapperLimit+1), "ls")
	if got, _, whole, _ := unwrapProgram(args); whole || slices.Equal(got, []string{"ls"}) {
		t.Errorf("unwrapProgram: %q whole=%v, want a wrapper in front and not whole", got, whole)
	}
	if got, _, whole := mainReading(args); whole || slices.Equal(got, []string{"ls"}) {
		t.Errorf("mainReading: %q whole=%v, want a wrapper in front and not whole", got, whole)
	}
	at := append(slices.Repeat([]string{"nice"}, wrapperLimit), "ls")
	if got, _, whole, _ := unwrapProgram(at); !whole || !slices.Equal(got, []string{"ls"}) {
		t.Errorf("unwrapProgram at the limit: %q whole=%v, want ls, whole", got, whole)
	}
	if got, _, whole := mainReading(at); !whole || !slices.Equal(got, []string{"ls"}) {
		t.Errorf("mainReading at the limit: %q whole=%v, want ls, whole", got, whole)
	}
}

func TestWrapperOperandsCount(t *testing.T) {
	for name, want := range map[string]int{"timeout": 1, "nice": 0, "ls": 0} {
		if got := WrapperOperands(name); got != want {
			t.Errorf("WrapperOperands(%q) = %d, want %d", name, got, want)
		}
	}
}
