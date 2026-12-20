package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// guardWorkLines are long lines that hand text on, by name: about 10 KB
// each.
func guardWorkLines() map[string]string {
	text := strings.Repeat("echo a > /tmp/out; ", 500)
	nestC, nestS, nestO := text, text, strings.Repeat("echo $(echo a) > /tmp/out; ", 350)
	for range guardDepth {
		nestC = "bash -c '" + strings.ReplaceAll(nestC, "'", `'\''`) + "'"
		nestS = "bash <<< '" + strings.ReplaceAll(nestS, "'", `'\''`) + "'"
		nestO = "bash <<< '" + strings.ReplaceAll(nestO, "'", `'\''`) + " $(echo b)'"
	}
	return map[string]string{
		"pipes into a shell":            strings.Repeat("echo 'echo a > /tmp/out' | sh; ", 330),
		"here-strings":                  strings.Repeat("bash <<< 'echo a > /tmp/out'; ", 330),
		"bash -c to the limit":          nestC,
		"here-strings to the limit":     nestS,
		"command outputs at each level": nestO,
		"filled arguments":              "sh -c '" + strings.Repeat("$@", 3000) + "' _" + strings.Repeat(" a", 2000),
		"printf repeating":              "printf '" + strings.Repeat("u", 1000) + "%s\\n'" + strings.Repeat(" a", 5000) + " | sh",
		"cd and variables":              strings.Repeat("cd /tmp; x=1; ", 700) + "bash <<< 'echo a > $x'",
	}
}

// The guard reads handed-on text in proportion to the line: each long
// line is checked within the guard's budget for a call (guardBudget, 3 s)
// and with under 400 MB allocated, or refused. The counted tests below
// hold the same on every system; this one is the net for time.
//
// Once a check read the same few paths from the system for every word
// (lookups): the Windows runner took 8.7 to 35 s and up to 1.2 GB for
// these lines, about 40 KB and a millisecond for each path it followed.
// Each path once, the lines took at most 0.68 s and 77 MB on this Mac
// under a load of 5, where they took 0.72 s and 167 MB before. The line
// the guard refuses at once (printf repeating) took 17 ms there and 15 ms
// here, so the Windows runner is not slower at the guard's own work.
func TestGuardHandedTextWorkIsBounded(t *testing.T) {
	home, _ := guardLineHome(t)
	for name, line := range guardWorkLines() {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		alloc := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s (%d bytes): %v, %d KB, deny=%v %.80s", name, len(line), took, alloc>>10, d.Deny, d.Reason)
		if took > guardBudget || alloc > 400<<20 {
			t.Errorf("%s (%d bytes): took %v and %d MB, want under %v and 400 MB", name, len(line), took, alloc>>20, guardBudget)
		}
	}
}

// A line whose reading costs more than the hook's budget (here-documents
// that each hold a command output, which the guard reads one by one) is
// still answered in time: refused once the budget runs out. The budget is
// the bound on that cost, whatever the line; the budget here is a quarter
// of what the full check of the line took.
func TestGuardCostlyLineIsRefusedWithinTheBudget(t *testing.T) {
	home, _ := guardLineHome(t)
	line := strings.Repeat("cat <<E\na $(echo a)\nE\n", 80)
	start := time.Now()
	checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
	full := time.Since(start)
	oldDecide, oldBudget := guardDecide, guardBudget
	finished := make(chan struct{})
	t.Cleanup(func() { <-finished; guardDecide, guardBudget = oldDecide, oldBudget })
	guardBudget = max(full/4, time.Millisecond)
	guardDecide = func(cl *call, _ string) guardDecision {
		defer close(finished) // the check goes on after the answer: wait for it before the next test
		return checkTool(cl, "Bash", map[string]any{"command": line}, home, home)
	}
	start = time.Now()
	b := guardHook(tcl, "claude")
	took := time.Since(start)
	t.Logf("the full check took %v; the hook answered in %v with a budget of %v", full, took, guardBudget)
	if !strings.Contains(string(b), "deny") {
		t.Errorf("want a refusal once the budget ran out, got %q", b)
	}
	if took > guardBudget+time.Second {
		t.Errorf("the hook answered in %v, want at most the budget %v and a second", took, guardBudget)
	}
}

// guardWorkUnits are commands that long lines repeat, by name.
var guardWorkUnits = map[string]string{
	"plain":            "echo a > /tmp/out; ",
	"pipe into sh":     "echo 'echo a > /tmp/out' | sh; ",
	"here-string":      "bash <<< 'echo a > /tmp/out'; ",
	"bash -c":          "bash -c 'echo a > /tmp/out'; ",
	"cd and variables": "cd /tmp; x=1; ",
	"command outputs":  "echo $(echo a) > /tmp/out; ",
	// a path with .. is followed part by part, at each place it names
	"a .. in a path": "echo a > /tmp/../tmp/out; cat src/../bin/x; ",
}

// systemReads is how many reads of the system (links followed, files
// looked up, the komando programs) one check of line makes.
func systemReads(t *testing.T, home, line string) int {
	t.Helper()
	lookups.last = -1
	checkTool(tcl, "Bash", map[string]any{"command": line}, home, home)
	if lookups.last < 0 {
		t.Fatalf("%.40s: the check kept no count of its reads (beginLookups)", line)
	}
	return lookups.last
}

// A check reads each path from the system once, however often the line
// names it: the count is the same for one command and for a hundred, and
// grows by the same amount for each new file name. Counted, not timed, so
// it holds on every system; on Windows each read opens every part of the
// path, and the guard read the same few paths for every word.
func TestGuardSystemReadsDoNotGrowWithTheLine(t *testing.T) {
	home, _ := guardLineHome(t)
	for name, unit := range guardWorkUnits {
		one, many := systemReads(t, home, unit), systemReads(t, home, strings.Repeat(unit, 100))
		if one != many {
			t.Errorf("%s: %d reads for one command, %d for a hundred: want the same", name, one, many)
		}
	}
	names := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "echo a > /tmp/out%d; ", i)
		}
		return b.String()
	}
	r1, r2, r100 := systemReads(t, home, names(1)), systemReads(t, home, names(2)), systemReads(t, home, names(100))
	if per := r2 - r1; r100 != r1+99*per {
		t.Errorf("reads for 1, 2 and 100 file names: %d, %d, %d; want %d for 100 (%d for each new name)", r1, r2, r100, r1+99*per, per)
	}
	// each cd goes one folder deeper, below one that does not exist: each
	// new folder is read once, not with every folder above it again (as
	// `cd /tmp` was read on Windows, where /tmp names no drive). && joins
	// them: after a cd joined by ; the guard reads both folders
	deeper := func(n int) string { return strings.Repeat("cd ./tmp && x=1 && ", n) + "true" }
	d1, d2, d100 := systemReads(t, home, deeper(1)), systemReads(t, home, deeper(2)), systemReads(t, home, deeper(100))
	if per := d2 - d1; d100 != d1+99*per {
		t.Errorf("reads for 1, 2 and 100 cd into a new folder: %d, %d, %d; want %d for 100 (%d for each)", d1, d2, d100, d1+99*per, per)
	}
}

// The handed-on text of a line is read with work in proportion to the
// line: ten times the commands make at most 11 times the allocations,
// counted (testing.AllocsPerRun), so it holds on every system.
func TestGuardHandedTextWorkIsLinear(t *testing.T) {
	home, _ := guardLineHome(t)
	allocs := func(line string) float64 {
		return testing.AllocsPerRun(3, func() {
			end := beginLookups()
			defer end()
			checkHandedText(tcl, line, home, home, 0, lineVars{}, nil)
		})
	}
	for name, unit := range guardWorkUnits {
		few, many := allocs(strings.Repeat(unit, 50)), allocs(strings.Repeat(unit, 500))
		t.Logf("%s: %.0f allocations for 50 commands, %.0f for 500", name, few, many)
		if many > 11*few {
			t.Errorf("%s: %.0f allocations for 50 commands, %.0f for 500: want at most 11 times", name, few, many)
		}
	}
}

// What a check reads it keeps only while it runs: a link made after one
// check is followed by the next.
func TestGuardLookupsLastOneCheck(t *testing.T) {
	home, _ := guardLineHome(t)
	link := filepath.Join(home, "notes")
	line := "echo x > " + filepath.ToSlash(link) + "/state.json"
	checkLines(t, home, home, []string{line}, false)
	if err := os.MkdirAll(filepath.Join(home, ".komando"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".komando"), link); err != nil {
		t.Skipf("no link here: %v", err)
	}
	checkRefusedBy(t, home, home, []string{line}, keptAway)
}

// A deep path that does not exist (d/d/.../f) costs work in proportion to
// its length: ten times the length makes at most 15 times the bytes a
// check allocates, and the same reads of the system. Counted, so it holds
// on every system. Each missing folder's whole path was kept once, which
// cost memory in the square of the length (2.1 GB for 64 KB).
func TestGuardDeepMissingPathCostsItsLength(t *testing.T) {
	home, _ := guardLineHome(t)
	cost := func(tool string, kb int) (uint64, int) {
		deep := filepath.Join(home, strings.Repeat("d/", kb*512)+"f")
		in := map[string]any{"file_path": deep, "content": "x"}
		if tool == "Bash" {
			in = map[string]any{"command": "echo x > " + deep}
		}
		var a, b runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&a)
		lookups.last = -1
		checkTool(tcl, tool, in, home, home)
		runtime.ReadMemStats(&b)
		return b.TotalAlloc - a.TotalAlloc, lookups.last
	}
	for _, tool := range []string{"Write", "Bash"} {
		small, r4 := cost(tool, 4)
		big, r40 := cost(tool, 40)
		t.Logf("%s: %d KB allocated for a 4 KB path, %d KB for 40 KB; %d and %d reads", tool, small>>10, big>>10, r4, r40)
		if big > 15*small || r40 != r4 {
			t.Errorf("%s: %d KB allocated for a 4 KB path, %d KB for 40 KB, %d and %d reads: want at most 15 times and the same reads", tool, small>>10, big>>10, r4, r40)
		}
	}
}

// Each link reading of the system is counted, and a check reads a path
// once: an existing path costs one read, the same path again none, a
// missing path two (itself, and the first folder below the one already
// read: the folders below that are missing without a read), and one more
// level of it one, not one for each folder above it.
func TestGuardLinkReadsAreCounted(t *testing.T) {
	home, _ := guardLineHome(t)
	end := beginLookups()
	defer end()
	reads := func(p string) int {
		before := lookups.reads
		realPath(p)
		return lookups.reads - before
	}
	if n := reads(home); n != 1 {
		t.Errorf("an existing folder: %d reads, want 1", n)
	}
	if n := reads(home); n != 0 {
		t.Errorf("the same folder again: %d reads, want 0", n)
	}
	if n := reads(filepath.Join(home, "missing", "a", "b")); n != 2 {
		t.Errorf("a missing path below it: %d reads, want 2", n)
	}
	if n := reads(filepath.Join(home, "missing", "a", "b", "c")); n != 1 {
		t.Errorf("a missing path one deeper: %d reads, want 1", n)
	}
}
