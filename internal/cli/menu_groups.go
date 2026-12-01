package cli

import (
	"slices"

	"github.com/spf13/cobra"
)

// menuGroup is a heading of the commands: the one list that `komando
// --help` and the first screen of the interactive mode both read, so the
// two show the same groups with the same commands. text is the group's one
// sentence on the first screen (the only text of its own: a command's is
// its short help); words are the commands in it, in the order the screen
// shows them (help sorts them by name).
type menuGroup struct {
	id, title, text string
	words           []string
}

var menuGroups = []menuGroup{
	{"servers", "Servers", "Add servers, copy files, run saved commands", []string{"host", "copy", "snippet"}},
	{"data", "Data", "Databases, caches, queues and buckets", []string{"database", "cache", "queue", "storage"}},
	{"platform", "Platform", "Kubernetes, Docker Swarm and container registries", []string{"cluster", "registry"}},
	{"access", "Access", "Passwords, keys, tokens, VPNs and cloud logins", []string{"credential", "vpn", "login", "logout"}},
	{"inventory", "Inventory", "See, group, bring in and save what komando knows", []string{"list", "group", "import", "export"}},
	{"overview", "Overview", "Check that things answer, are safe and what was done", []string{"test", "status", "doctor", "audit"}},
	{"setup", "Setup", "Settings, safety rules, AI agents and updates", []string{"config", "policy", "agent", "update"}},
}

// menuOutside are the commands in no group of the first screen: for shells,
// scripts and agents, so a person looks for them by search. `komando
// --help` keeps them under Setup. docker, fs, logs and pkg leave in
// v0.19.0 and are in no group either; the screen's search still finds
// them while they are there.
var menuOutside = []string{"completion", "guide", "schema", "ssh-gate", "version"}

// helpGroups are the headings of `komando --help`, in the groups' order.
func helpGroups() []cobra.Group {
	var gs []cobra.Group
	for _, g := range menuGroups {
		gs = append(gs, cobra.Group{ID: g.id, Title: g.title + ":"})
	}
	return gs
}

// menuGroupOf is the id of the group that holds the command word, or "".
func menuGroupOf(word string) string {
	for _, g := range menuGroups {
		if slices.Contains(g.words, word) {
			return g.id
		}
	}
	return ""
}
