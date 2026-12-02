package capability

import "slices"

// The fates below exist only until the v0.18.0 cut: with Leaf.Today and
// Leaf.Carries they prove that every command of today has a v2.7 fate.
// The cut deletes them.

// Gone is a command of today that no leaf carries.
type Gone struct {
	Today string // command ID of v0.17, as in testdata/v0_17_ids.txt (deleted after the v0.18.0 release)
	Why   string // the decision
	Lost  string // the function that goes on purpose, or "none" (TestGoneHasLostAndChangelog)
}

// Internal is a hidden command of today that komando runs itself, and the
// leaf it serves. A Key with an empty Provider means every provider.
type Internal struct {
	Today string
	For   Key
}

// LostNone is the Lost text of a removed command that loses nothing.
const LostNone = "none"

// Gones returns the commands of today that no leaf carries.
func Gones() []Gone { return slices.Clone(gone) }

// Internals returns today's hidden commands and the leaf each serves.
func Internals() []Internal { return slices.Clone(internals) }

// CobraOwn are command IDs cobra makes itself; they stay outside the table.
func CobraOwn() []string { return slices.Clone(cobraOwn) }

// Groups are command IDs of today that only hold other commands (db.user):
// their fate is their children's. Each keeps a key in todayOnlyKeys.
func Groups() []string { return slices.Clone(groups) }

// gone are today's commands that no leaf carries, with the decision.
var gone = []Gone{
	{Today: "conn.kinds", Why: "the URL schemes move to each provider's --help and schema", Lost: LostNone},
	{Today: "environment", Why: "help topics become docs articles", Lost: LostNone},
	{Today: "exit-codes", Why: "help topics become docs articles", Lost: LostNone},
	{Today: "output", Why: "help topics become docs articles", Lost: LostNone},
	{Today: "safety", Why: "help topics become docs articles", Lost: LostNone},
	{Today: "help", Why: "help is only --help at each level", Lost: LostNone},
	{Today: "guide", Why: "the agent rules live in the skill file", Lost: LostNone},
	{Today: "login", Why: "a server login is kept by test NAME (the person step, cut plan C325); login stays only as the group of the cloud logins (login aws)",
		Lost: "a kept login for a server that needs no person step (test NAME keeps one only for a code, a typed password or a login ask), and login --dry-run"},
	{Today: "logout", Why: "a server login ends with test NAME --end; logout stays only as the group of the cloud logouts (logout aws)", Lost: LostNone},
	{Today: "rename", Why: "each provider and noun has its own rename", Lost: "bulk rename (--starts-with, --in-notes, --in-labels): open"},
	{Today: "host.ssh-command", Why: "removed with no replacement", Lost: "a key in ssh-agent for an hour for plain ssh, scp, git"},
	{Today: "secret.check", Why: "removed", Lost: "comparing a typed value with a stored one"},
	{Today: "host.ca.revoke", Why: "certificate remove drops the CA; revoke keeps it and refuses one signed key",
		Lost: "revoking one signed key without dropping the CA, as a command of its own (owner, 2026-11-24: \"Catat hilang\")"},
	{Today: "secret.cp", Why: "removed", Lost: "a copy of a saved value under a second name: credential password rename moves the one"},
	{Today: "cert", Why: "moves to paid monitoring in komando-cloud", Lost: "cert check in the CLI until monitoring exists"},
	{Today: "cert.check", Why: "moves to paid monitoring in komando-cloud", Lost: "cert check in the CLI until monitoring exists"},
}

// internals are hidden commands komando runs itself.
var internals = []Internal{
	{Today: "tunnel.serve", For: Key{Type: "host", Provider: "ssh", Area: "tunnel", Verb: "start"}},
	{Today: "vpn.serve", For: Key{Type: "vpn", Verb: "start"}},
	{Today: "login-holder", For: Key{Type: "host", Provider: "ssh", Verb: "test"}},
	{Today: "guide.guard", For: Key{Type: "agent", Area: "skill", Verb: "install"}},
}

// cobraOwn: the root and cobra's completion commands.
var cobraOwn = []string{"komando", "completion", "completion.bash", "completion.fish", "completion.powershell", "completion.zsh"}

// groups: today's parents with no leaf of their own.
var groups = []string{
	"cache", "cluster", "cluster.helm", "config", "conn", "cron", "db", "db.user", "docker",
	"fs", "group", "host", "host.ca", "job", "key", "net", "pkg", "policy", "queue",
	"recipe", "registry", "secret", "storage", "svc", "tunnel", "user", "vpn",
}
