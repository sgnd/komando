package policy

import "testing"

// The tests in this file kill mutants that mutation testing (make mutation,
// docs/design/mutation-testing.md) found alive in powershell.go: the edges
// of a script (empty statements, a trailing pipe, a block never closed).

func TestPSScriptEdges(t *testing.T) {
	psReads(t, "Get-Date;", "Get-Date;; Get-Date", "; Get-Date", "Get-Date ; ; Get-Date")
	psBypass(t,
		"Get-Date |",
		"Get-Date | ",
		"Get-Date ;|",
		"| Get-Date",
		"Get-Date || Get-Date",
	)
}

func TestPSBlockNeedsItsClosingBrace(t *testing.T) {
	why := PSReadOnly("Get-Process | Where-Object { Name")
	if why == "" {
		t.Fatal("a script block that never closes must be refused")
	}
	if PSOnlyReads("Get-Process | Where-Object { Name") {
		t.Error("a script block that never closes is not known to only read")
	}
}
