package cli

import (
	"fmt"
	"strings"
)

// What the engine returns and the stop before it changes protected entries.
// The engine is in rename_engine.go; each noun's own rename command calls it.

// renameResult is what the engine returns; mvFromRename turns it into what the rename commands print.
type renameResult struct {
	Action    string                  `json:"action"`    // renamed | would_rename | unchanged
	Count     int                     `json:"count"`     // entries renamed
	Renamed   map[string][]renamePair `json:"renamed"`   // by kind
	Protected []string                `json:"protected"` // protected servers and conns it changes ("host NAME", old names)
	Updated   []renameRef             `json:"updated"`   // references that follow
}

// guardRenameProtected asks once for every protected server and conn a
// rename changes: --yes (for an AI agent, a person's "Allow once" in
// komando's window), or a yes at the terminal.
func guardRenameProtected(cl *call, what string, prot []string) error {
	hosts := 0
	names := make([]string, len(prot))
	for i, p := range prot {
		kind, name, _ := strings.Cut(p, " ")
		if kind == "host" {
			hosts++
		}
		names[i] = name
	}
	conns := len(prot) - hosts
	var count string
	switch {
	case hosts == 1 && conns == 0:
		count = "1 protected server"
	case hosts == 0 && conns == 1:
		count = "1 protected conn"
	case conns == 0:
		count = fmt.Sprintf("%d protected servers", hosts)
	case hosts == 0:
		count = fmt.Sprintf("%d protected conns", conns)
	default:
		count = fmt.Sprintf("%d protected entries (%d %s, %d %s)", len(prot), hosts, nouns(hosts, "server"), conns, nouns(conns, "conn"))
	}
	shown := names
	more := ""
	if len(shown) > 8 { // the window stays short; --dry-run lists them all
		shown, more = shown[:8], fmt.Sprintf(" and %d more", len(names)-8)
	}
	why := fmt.Sprintf("%s changes %s in one step: %s%s", what, count, strings.Join(shown, ", "), more)
	if cl.yesOK(why) || confirmYes(cl, why+". Continue?") {
		return nil
	}
	return cl.policyStop(approvalErr(cl, "PROTECTED_TARGET", fmt.Sprintf("%s changes %s (one yes covers all of them): %s", what, count, strings.Join(names, ", "))))
}
