// Package capability is komando's command tree as data: every command of
// the v2.7 grammar (TYPE PROVIDER [AREA] VERB, or NOUN [KIND] VERB) with
// its options, tier rows and the facts the safety checks need. The cobra
// tree, `komando schema`, help and the person's questions are built from
// it. It imports no cobra and no komando state, so tests and tools can
// read it whole.
//
// Until the v0.18.0 cut internal/cli reads only TodayKeys from it, the
// keys of its safety tables; the fields marked "pre-cut" tie today's
// command IDs to their v2.7 home and go in the cut.
package capability

import (
	"slices"
	"strings"
)

// Key names one leaf. Type is "" for a top-level action (list, copy, ...);
// Provider is "" for komando's own nouns; Area is "" when the verb sits on
// the provider or noun. For komando's nouns a credential kind or a config
// part (vault, skill, recording) is the Area.
type Key struct{ Type, Provider, Area, Verb string }

// targetTypes are the types of things komando connects to. Their words
// are TYPE PROVIDER AREA VERB; komando's own nouns put the area first
// (credential store vault add).
var targetTypes = []string{"host", "database", "cache", "queue", "storage", "cluster", "registry", "site", "vpn", "cloud"}

// Path is the words a person types, without NAME and flags.
func (k Key) Path() []string {
	words := []string{k.Type, k.Provider, k.Area, k.Verb}
	if !slices.Contains(targetTypes, k.Type) {
		words = []string{k.Type, k.Area, k.Provider, k.Verb}
	}
	p := make([]string, 0, len(words))
	for _, w := range words {
		if w != "" {
			p = append(p, w)
		}
	}
	return p
}

func (k Key) String() string { return strings.Join(k.Path(), " ") }

// State says whether a leaf is built. A New leaf is in the plan only: the
// builder leaves it out of the cobra tree, help and schema.
type State uint8

const (
	Built State = iota
	New
)

// Output says whose data a leaf prints. TargetData is read from a server or
// resource: secrets and personal data in it are hidden from AI agents.
type Output uint8

const (
	OwnData Output = iota
	TargetData
)

// OptKind is how an option's value is read.
type OptKind uint8

const (
	String OptKind = iota
	Bool
	Int
	Duration
	Bytes
	Enum
	Credential // the name of a credential
	Entry      // the name of an entry in komando's list
	File       // a path on this computer
)

// Option is one flag of a leaf. Global flags (-o, --dry-run, --yes, ...)
// are not here.
type Option struct {
	Name      string
	Short     string // the one-letter form (-n)
	Kind      OptKind
	Enum      []string
	Default   string
	Required  bool
	Repeat    bool
	Pairs     bool     // each value is KEY=VALUE
	List      bool     // the values may be given comma-separated, one flag or many
	Sensitive bool     // never echoed, never in the audit text
	Generated bool     // komando makes the value at 256 bits; a person never types it
	Pattern   string   // the value must match before any use
	Needs     []string // options this one works only with
	Conflicts []string // options it cannot be used with
	Help      string
	Ask       string // the question a person sees when it is missing
}

// Arg is one positional argument.
type Arg struct {
	Name     string // NAME, ITEM, NEW, ...
	Selector bool   // takes @group, tag:x, label:k=v, all
	Many     bool
	Optional bool
	Dash     bool // typed after `--`: words for another program
}

// Leaf is one command a person or an agent can run.
type Leaf struct {
	Key
	Args       []Arg
	Options    []Option
	Short      string
	Example    string
	State      State
	Output     Output
	LocalRead  bool     // runs when the store cannot be written
	LeavesHome bool     // run as root it never touches ~/.komando
	Synonyms   []string // plain words people type for the verb (ls)
	// Entry is set on the seven verbs that keep an entry's own record (add,
	// edit, list, remove, rename, show, test), made by inventory.leaves.
	// Connects is set on every other leaf of a type of saved entries (a
	// database, a cache, a queue, a bucket, a registry, a cluster): the command
	// connects to the saved entry its first argument names. The ssh-gate reads
	// its target from it, so a command added to those tables is checked for a
	// target on this computer without a line of its own.
	Entry    bool
	Connects bool
	// Local says why a leaf of such a table connects to no entry: it works on
	// komando's own records (the tunnels it keeps). Never set it for a command
	// that reaches a server.
	Local string
	Stops []string // the in-command stops it runs, by function name

	// Today (pre-cut) are today's command IDs whose safety key (cmdKeys in internal/cli) is
	// this leaf's (type, area, verb). Carries (pre-cut) are today's IDs
	// whose job this leaf does under another key: exec, raw or query in
	// place of a removed command, or one ID that splits into kinds.
	Today   []string
	Carries []string
}

// Option returns the leaf's option with this name.
func (l Leaf) Option(name string) (Option, bool) {
	for _, o := range l.Options {
		if o.Name == name {
			return o, true
		}
	}
	return Option{}, false
}

// All returns every leaf. The slice is a copy; the slices inside each
// leaf are shared with the table, so callers must not change them.
func All() []Leaf { return append([]Leaf(nil), leaves...) }

// Find returns the leaf with this key. Its slices are shared with the
// table, as in All.
func Find(k Key) (Leaf, bool) {
	for _, l := range leaves {
		if l.Key == k {
			return l, true
		}
	}
	return Leaf{}, false
}

// Children returns the distinct next words under path, in table order:
// the types at the top, the providers of a type, and so on.
func Children(path ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range leaves {
		p := l.Path()
		if len(p) <= len(path) || !hasPrefix(p, path) {
			continue
		}
		if w := p[len(path)]; !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

func hasPrefix(p, prefix []string) bool {
	for i, w := range prefix {
		if p[i] != w {
			return false
		}
	}
	return true
}

// leaves is the whole table, in the order help lists it.
var leaves = concat(
	builtinLeaves,
	hostLeaves,
	databaseLeaves,
	cacheLeaves,
	queueLeaves,
	storageLeaves,
	clusterLeaves,
	registryLeaves,
	siteLeaves,
	vpnLeaves,
	cloudLeaves,
	ownLeaves,
	keptUntilPhone,
)

func concat(parts ...[]Leaf) []Leaf {
	var all []Leaf
	for _, p := range parts {
		all = append(all, p...)
	}
	return all
}
