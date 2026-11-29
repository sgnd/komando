package policy

import (
	"slices"
	"strings"
	"testing"
)

// The readers stop at a fixed limit. Text they leave unread at that limit
// is refused as unreadable: what komando cannot read to the end it does
// not let through. The tests build the nesting around a harmless command,
// or around a delete when they check that the readers still see it.

// nestEval puts text under n levels of eval.
func nestEval(n int, text string) string { return strings.Repeat("eval ", n) + text }

// nestShell puts text under n levels of bash -c "...", each quoted for the
// next.
func nestShell(n int, text string) string {
	for range n {
		q := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(text)
		text = `bash -c "` + q + `"`
	}
	return text
}

var nests = []struct {
	name string
	nest func(n int, text string) string
}{{"eval", nestEval}, {"bash -c", nestShell}, {"here-document", nestHereDoc}, {"here-string", nestHereString},
	{"echo | bash", nestPipe}}

// wrapIn puts cmd behind n wrappers of one kind.
func wrapIn(n int, wrapper, cmd string) string { return strings.Repeat(wrapper+" ", n) + cmd }

var wrapperKinds = []string{"sudo", "nice", "docker exec c"}

func isUnreadable(r Rule) bool { return r.ID == checkFailedID && r.Reason == unreadable.Reason }

func refusedUnreadable(hits []Rule) bool { return slices.ContainsFunc(hits, isUnreadable) }

func TestNestedTextPastTheReadingLimitIsRefused(t *testing.T) {
	for _, k := range nests {
		for _, n := range []int{readingDepth + 1, 12} {
			cmd := k.nest(n, "uptime")
			if hits := Check(cmd, nil); !refusedUnreadable(hits) {
				t.Errorf("%s under %d levels: hits %v, want the unreadable refusal", k.name, n, hits)
			}
			if hits := CheckScript(cmd, nil); !refusedUnreadable(hits) {
				t.Errorf("%s under %d levels (CheckScript): hits %v, want the unreadable refusal", k.name, n, hits)
			}
		}
	}
}

func TestNestedTextAtTheReadingLimitIsReadWhole(t *testing.T) {
	for _, k := range nests {
		for _, n := range []int{1, readingDepth - 1, readingDepth} {
			if hits := Check(k.nest(n, "uptime"), nil); len(hits) != 0 {
				t.Errorf("%s under %d levels: hits %v, want none", k.name, n, hits)
			}
			// the command reader still sees the delete at the limit
			if ids := hitIDs(k.nest(n, "rm /srv/x")); !slices.Contains(ids, "rm-files") || slices.Contains(ids, checkFailedID) {
				t.Errorf("%s under %d levels: hits %v, want rm-files and no refusal as unreadable", k.name, n, ids)
			}
			// the line reader (Plain) still sees it too: the backslash hides
			// the word from the text as written
			if ids := hitIDs(k.nest(n, `r\m -rf /etc`)); !slices.Contains(ids, "rm-system-dir") {
				t.Errorf("%s under %d levels: hits %v, want rm-system-dir", k.name, n, ids)
			}
		}
	}
}

// Both readers of nested text stop at the same level, so the refusal the
// command reader gives also covers what the line reader left unread.
func TestBothReadersStopAtTheSameLevel(t *testing.T) {
	for _, k := range nests {
		at, past := k.nest(readingDepth, "uptime --marker"), k.nest(readingDepth+1, "uptime --marker")
		// the inner text is a line of Plain's only when Plain read it (a
		// line that ends in a here-document ends in its own ;)
		readByPlain := func(cmd string) bool {
			return slices.ContainsFunc(strings.Split(Plain(cmd), ";"), func(l string) bool { return strings.TrimSpace(l) == "uptime --marker" })
		}
		if !readByPlain(at) {
			t.Errorf("%s: Plain does not read the text at the limit", k.name)
		}
		if readByPlain(past) {
			t.Errorf("%s: Plain reads past the limit, the command reader does not", k.name)
		}
		if _, whole := simpleCommands(at); !whole {
			t.Errorf("%s: the command reader says the text at the limit is not read whole", k.name)
		}
		if _, whole := simpleCommands(past); whole {
			t.Errorf("%s: the command reader says the text past the limit is read whole", k.name)
		}
	}
}

func TestReadingLimitCountsLevelsNotWords(t *testing.T) {
	// many evals side by side are one level
	if hits := Check(strings.Repeat("eval uptime; ", 20), nil); len(hits) != 0 {
		t.Errorf("twenty evals side by side: hits %v, want none", hits)
	}
	// command substitutions are read whole, at any level
	cmd := "uptime"
	for range 12 {
		cmd = "echo $(" + cmd + ")"
	}
	if hits := Check(cmd, nil); len(hits) != 0 {
		t.Errorf("twelve levels of substitution: hits %v, want none", hits)
	}
	// an empty script at the limit leaves nothing unread
	if hits := Check(nestEval(readingDepth, `bash -c ""`), nil); len(hits) != 0 {
		t.Errorf("an empty script at the limit: hits %v, want none", hits)
	}
}

// PowerShell's reading of the line (backticks removed) is held to the same
// limit.
func TestNestedTextPastTheLimitInThePowerShellReadingIsRefused(t *testing.T) {
	cmd := strings.Repeat("e`v`al ", readingDepth+1) + "uptime"
	if hits := Check(cmd, nil); !refusedUnreadable(hits) {
		t.Errorf("evals that only the PowerShell reading sees: hits %v, want the unreadable refusal", hits)
	}
	if hits := Check(strings.Repeat("e`v`al ", readingDepth)+"uptime", nil); refusedUnreadable(hits) {
		t.Errorf("evals at the limit in the PowerShell reading: hits %v, want no unreadable refusal", hits)
	}
}

func TestCommandPastTheWrapperLimitIsRefused(t *testing.T) {
	for _, w := range wrapperKinds {
		for _, n := range []int{wrapperLimit + 1, wrapperLimit + 4} {
			cmd := wrapIn(n, w, "uptime")
			if hits := Check(cmd, nil); !refusedUnreadable(hits) {
				t.Errorf("uptime behind %d of %q: hits %v, want the unreadable refusal", n, w, hits)
			}
			if hits := CheckScript(cmd, nil); !refusedUnreadable(hits) {
				t.Errorf("uptime behind %d of %q (CheckScript): hits %v, want the unreadable refusal", n, w, hits)
			}
		}
	}
}

func TestCommandAtTheWrapperLimitIsReadWhole(t *testing.T) {
	for _, w := range wrapperKinds {
		if hits := Check(wrapIn(wrapperLimit, w, "uptime"), nil); len(hits) != 0 && !(w == "docker exec c" && onlyContainerShell(hits)) {
			t.Errorf("uptime behind %d of %q: hits %v, want none", wrapperLimit, w, hits)
		}
		if ids := hitIDs(wrapIn(wrapperLimit, w, "rm /srv/x")); !slices.Contains(ids, "rm-files") || slices.Contains(ids, checkFailedID) {
			t.Errorf("rm behind %d of %q: hits %v, want rm-files and no refusal as unreadable", wrapperLimit, w, ids)
		}
	}
}

// A find -exec reads its command through the same wrappers: past the
// limit it counts as a delete, never as a command that deletes nothing.
func TestFindExecPastTheWrapperLimitCountsAsADelete(t *testing.T) {
	at := "find /srv -exec " + wrapIn(wrapperLimit-1, "sudo", `rm {} \;`)
	past := "find /srv -exec " + wrapIn(wrapperLimit+1, "sudo", `uptime {} \;`)
	if !slices.Contains(hitIDs(at), "rm-files") {
		t.Errorf("find -exec rm behind wrappers at the limit: hits %v, want rm-files", hitIDs(at))
	}
	if ids := hitIDs(past); !slices.Contains(ids, "rm-files") {
		t.Errorf("find -exec behind wrappers past the limit: hits %v, want rm-files", ids)
	}
}

// onlyContainerShell: docker exec alone may hit the rule for a shell in a
// container, which is not what these tests are about.
func onlyContainerShell(hits []Rule) bool {
	return !slices.ContainsFunc(hits, func(r Rule) bool { return r.ID != "container-shell" })
}

// The refusal says why and what to do.
func TestUnreadableRefusalSaysWhatToDo(t *testing.T) {
	if !strings.Contains(unreadable.Reason, "cannot check") || !strings.Contains(unreadable.Reason, "your own terminal") {
		t.Errorf("the refusal %q does not say why and what to do", unreadable.Reason)
	}
}

// The approval window joins the reasons of the hit rules with "; " and
// splits them again to match them to the rule ids. A reason that holds "; "
// itself breaks that match and shows the raw line.
func TestNoRuleReasonHoldsTheJoinSeparator(t *testing.T) {
	reasons := []string{unreadable.Reason, checkFailed.Reason}
	for _, r := range Rules() {
		reasons = append(reasons, r.Reason)
	}
	for _, reason := range reasons {
		if strings.Contains(reason, "; ") {
			t.Errorf("reason %q holds the join separator \"; \"", reason)
		}
	}
}
