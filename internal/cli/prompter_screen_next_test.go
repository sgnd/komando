package cli

import (
	"strings"
	"testing"
)

// After the screen's review the line was shown whole and printed as it ran:
// Next time: would say it a third time (F17). A line the questions asked
// after the screen still gets it.
func TestPromptNextAfterTheScreenReview(t *testing.T) {
	invHome(t)
	tcl.nextNow = nil
	mustRun(t, "database", "postgres", "add", "app-db", "postgres://app@10.0.0.9/app")
	line := []string{"database", "postgres", "add", "app-db", "postgres://app@10.0.0.9/app"}
	for _, reviewed := range []bool{true, false} {
		drawn := promptFake(t)
		tcl.fillSeen = fillInfo{person: true, key: "database postgres add", first: "app-db", prompted: true, line: line}
		tcl.screenReviewed = reviewed
		promptNext(tcl)
		tcl.fillSeen, tcl.screenReviewed = fillInfo{}, false
		if got := strings.Contains(drawn.String(), "Next time:"); got == reviewed {
			t.Errorf("reviewed=%v: Next time: shown=%v\n%s", reviewed, got, drawn)
		}
		if !strings.Contains(drawn.String(), "Next: komando test app-db") {
			t.Errorf("reviewed=%v: the Next: line is gone:\n%s", reviewed, drawn)
		}
	}
}
