package cli

import (
	"strings"
	"testing"
)

// lineScans is how many times one check of line read the whole line for
// what a command asks of it.
func lineScans(t *testing.T, home, line string) int {
	t.Helper()
	lookups.lastScans = -1
	checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
	if lookups.lastScans < 0 {
		t.Fatalf("%.40s: the check kept no count of its reads of the line (beginLookups)", line)
	}
	return lookups.lastScans
}

// What a check reads of the whole line (whether it runs komando, whether
// the name is a word of it) it reads once, not for each command of the
// line: the number of reads of the line a check makes is the same for one command and
// for 700, with the name in the line or not. Counted, not timed: reading
// the whole line for each command took 1.5 to 2.8 s for a line of 700
// short commands, where it took 0.7 s before, and a check that is not done
// in guardBudget is refused.
func TestGuardWholeLineReadsAreMadeOnce(t *testing.T) {
	home, _ := guardLineHome(t)
	units := map[string]string{
		"assignments":  "x=1; ",
		"echo":         "echo a > /tmp/out; ",
		"cd":           "cd /tmp; ",
		"a sh program": "bash -c 'echo a'; ",
	}
	for name, unit := range units {
		for _, tail := range []string{"echo b", "echo komando", "komando version"} {
			one, many := lineScans(t, home, unit+tail), lineScans(t, home, strings.Repeat(unit, 700)+tail)
			if one != many {
				t.Errorf("%s then %q: %d reads of the line for one command, %d for 700: want the same", name, tail, one, many)
			}
		}
	}
}

// A command whose program is a function the line defines asks whether the
// line names komando as a word (runsKomandoItself): that read of the whole
// line is made once too, for one call of the function and for 700.
func TestGuardFunctionCallsReadTheLineOnce(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, def := range []string{"f() { echo a; }; ", "function f { echo a; }; "} {
		for _, tail := range []string{"echo komando", "komando version"} {
			one, many := lineScans(t, home, def+"f; "+tail), lineScans(t, home, def+strings.Repeat("f; ", 700)+tail)
			if one != many {
				t.Errorf("%q then %q: %d reads of the line for one call, %d for 700: want the same", def, tail, one, many)
			}
		}
	}
}
