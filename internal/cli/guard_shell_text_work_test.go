package cli

import (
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
// and with under 400 MB allocated, or refused.
//
// On this Mac under a load of 3 to 4, the lines took at most 0.76 s and
// 167 MB; the same lines before handed-on text was read took at most
// 0.79 s and 166 MB (the slowest, cd and variables and bash -c to the
// limit, cost the same both times). Reading the text of bash -c twice,
// once by the guard's own reader and once as handed-on text, doubles the
// work at each level: about 3.5 times the memory at guardDepth.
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
