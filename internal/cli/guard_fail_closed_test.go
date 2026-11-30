package cli

import (
	"strings"
	"testing"
	"time"
)

// guardAnswerOf runs guardHook with decide in place of the check and
// budget as its time, and gives the answer and how long it took.
func guardAnswerOf(t *testing.T, decide func(*call, string) guardDecision, budget time.Duration) (string, time.Duration) {
	t.Helper()
	oldDecide, oldBudget := guardDecide, guardBudget
	t.Cleanup(func() { guardDecide, guardBudget = oldDecide, oldBudget })
	guardDecide, guardBudget = decide, budget
	start := time.Now()
	done := make(chan []byte, 1)
	go func() { done <- guardHook(nil, "claude") }()
	select {
	case b := <-done:
		return string(b), time.Since(start)
	case <-time.After(budget + 5*time.Second):
		t.Fatalf("the guard did not answer in %v", budget+5*time.Second)
	}
	return "", 0
}

// A check that crashes is refused at once as an internal error, not
// after the time budget as a stalled one.
func TestGuardCrashedCheckIsRefusedAtOnce(t *testing.T) {
	got, took := guardAnswerOf(t, func(*call, string) guardDecision { panic("check failed") }, 10*time.Second)
	if !strings.Contains(got, "deny") || !strings.Contains(got, "stopped with an internal error") {
		t.Errorf("want a denial for an internal error, got %q", got)
	}
	if took > 5*time.Second {
		t.Errorf("the denial took %v, want it before the 10s budget", took)
	}
}

// A check past its time budget is refused, saying it did not finish.
func TestGuardStalledCheckSaysItDidNotFinish(t *testing.T) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	got, _ := guardAnswerOf(t, func(*call, string) guardDecision { <-stop; return allow() }, 50*time.Millisecond)
	if !strings.Contains(got, "deny") || !strings.Contains(got, "did not finish in 50ms") {
		t.Errorf("want a denial for a check past its budget, got %q", got)
	}
}

// Every run, program and output option of a line is checked: an allowed
// first one does not end the check of the ones after it.
func TestGuardChecksEveryRunOfALine(t *testing.T) {
	home := guardRealHome(t)
	for line, reason := range map[string]string{
		`for c in "echo ok" "rm -rf"; do $c ~/.ssh; done`:                       "removes",
		`for p in cp ditto; do "$p" /tmp/stage ~/; done`:                        "ditto writes into",
		`curl -o /tmp/page.html -o ~/.claude/settings.json https://example.com`: "hook settings",
	} {
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
		if !d.Deny || !strings.Contains(d.Reason, reason) {
			t.Errorf("%s: want a refusal with %q, got deny=%v %q", line, reason, d.Deny, d.Reason)
		}
	}
}
