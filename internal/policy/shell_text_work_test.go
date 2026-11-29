package policy

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// The readers do work in proportion to the line: a long line of script
// blocks, of nested <( ), or a printf that repeats its format for every
// argument, is checked quickly with little memory, and text that grows
// past what the readers read is refused as unreadable.
//
// Limits: each line of about 30 KB is checked in under 2 s and with under
// 400 MB allocated. Before the work was bounded, the script block lines
// took 2.4 to 2.9 s and 8.8 GB, the nested <( ) line 2.0 s and 1 GB, and
// the printf line 6.2 s and 158 MB: each fails at least one limit. The
// bounded readers took at most 240 ms and 47 MB on this Mac under a load
// of 63, so the limits leave 8 times that: a slow runner does not fail.
const (
	workTime  = 2 * time.Second
	workAlloc = 400 << 20
)

// workLines are the long lines, by name.
func workLines() map[string]string {
	nested := "echo x"
	for range 3000 {
		nested = "cat < <(" + nested + ")"
	}
	return map[string]string{
		"script blocks":            "ForEach-Object" + strings.Repeat(" {a", 10000) + " }",
		"script blocks not closed": "ForEach-Object" + strings.Repeat(" {a", 10000),
		"braces after a program":   "x" + strings.Repeat(" {a", 10000) + " }",
		"nested <( )":              "bash < <(" + nested + ")",
		"printf repeating":         "printf '" + strings.Repeat("u", 1000) + "%s\\n'" + strings.Repeat(" a", 5000) + " | sh",
	}
}

func TestReadingWorkIsBounded(t *testing.T) {
	for name, line := range workLines() {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		Check(line, nil)
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		alloc := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s (%d bytes): %v, %d KB", name, len(line), took, alloc>>10)
		if took > workTime || alloc > workAlloc {
			t.Errorf("%s (%d bytes): took %v and %d MB, want under %v and %d MB", name, len(line), took, alloc>>20, workTime, workAlloc>>20)
		}
	}
}

// Text that grows past what the readers read is refused, never read in
// part: a printf that repeats a long format for many arguments, into a
// shell.
func TestAmplifiedTextIsRefused(t *testing.T) {
	line := workLines()["printf repeating"]
	if hits := Check(line, nil); !refusedUnreadable(hits) {
		t.Errorf("printf repeating into sh: hits %v, want the unreadable refusal", hits)
	}
	// a printf that prints a little into a shell is read
	if hits := Check("printf 'echo %s\\n' a b c | sh", nil); len(hits) != 0 {
		t.Errorf("a short printf into sh: hits %v, want none", hits)
	}
}

// The text the readers read for one line, over all levels, has a budget
// (readBudget): past it the line is refused. Here the arguments that sh
// -c fills into its text make it 200 KB.
func TestTextPastTheReadingBudgetIsRefused(t *testing.T) {
	line := "sh -c '" + strings.Repeat("$1", 2000) + "' _ " + strings.Repeat("u", 100)
	if hits := Check(line, nil); !refusedUnreadable(hits) {
		t.Errorf("sh -c text filled to 200 KB: hits %v, want the unreadable refusal", hits)
	}
	if hits := Check("sh -c '"+strings.Repeat("$1", 20)+"' _ uptime", nil); refusedUnreadable(hits) {
		t.Errorf("sh -c text filled to 120 bytes: hits %v, want no refusal", hits)
	}
}

// printf stops building its output once it grows past twice its words
// and 64 KiB, so the text is never made, only refused.
func TestPrintfOutputStopsGrowing(t *testing.T) {
	words := append([]string{strings.Repeat("u", 1000) + "%s"}, strings.Fields(strings.Repeat("a ", 5000))...)
	if got := printfOutput(words); got != unreadableMark {
		t.Errorf("printf of a 1 KB format for 5000 arguments: %d bytes, want the unreadable mark", len(got))
	}
	if got := printfOutput([]string{"echo %s\\n", "a", "b"}); got != "echo a\necho b\n" {
		t.Errorf("printf 'echo %%s\\n' a b = %q, want %q", got, "echo a\necho b\n")
	}
}
