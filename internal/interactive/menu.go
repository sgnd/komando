package interactive

import (
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/cli/kit/term"
)

// Menu is the first screen: the command tree of the capability table as
// nested lists, one level per word a person types. Enter on a word opens
// the words after it; Enter on a whole command takes it.
type Menu struct {
	open    []*node                    // the opened words, from the top
	list    *List                      // the level shown
	banner  []string                   // drawn above the top level only
	width   int                        // the window's width, when it is known (Resize)
	height  int                        // the window's height, when it is known (Resize)
	text    func(path []string) string // what each word says, from the command's own help
	groups  []Group                    // the first screen's groups, when it has them (SetGroups)
	outside []*node                    // commands in no group, found by search (SetGroups)
}

// Group is a heading of the first screen: a name, one sentence of what it
// is for, and the first words of the commands in it, in the order they are
// shown. A word the menu has no command for is left out, and a group left
// with none is not shown.
type Group struct {
	Name, Text string
	Words      []string
}

// node is one word of the tree: a whole command (leaf), or words after it.
// A group node holds the commands of a group, in its order; it is no word
// of a command line.
type node struct {
	word    string
	leaf    *capability.Leaf
	kids    []*node
	group   bool // a heading of the first screen: no word of a line
	ordered bool // kids stay in the order given, not by name
}

// groupPrefix starts the value of the first screen's row for the group called
// name; no command word starts with it.
const groupPrefix = "group:"

// NewMenu is the tree of the built leaves, at its top level.
func NewMenu(leaves []capability.Leaf) *Menu {
	root := &node{}
	for i := range leaves {
		if leaves[i].State != capability.Built {
			continue
		}
		n := root
		for _, w := range leaves[i].Key.Path() {
			n = n.child(w)
		}
		n.leaf = &leaves[i]
	}
	m := &Menu{open: []*node{root}}
	m.show()
	return m
}

// child is n's node for word, made when it is not there yet.
func (n *node) child(word string) *node {
	if k := n.kid(word); k != nil {
		return k
	}
	k := &node{word: word}
	n.kids = append(n.kids, k)
	return k
}

// SetBanner puts the name and what komando does above the top level, in
// the order given.
func (m *Menu) SetBanner(lines ...string) {
	m.banner = lines
	m.show()
}

// SetText gives the menu the words each row says beside it: text(path) is
// the short help of the command (or group of commands) at path, the one
// source of that text. A menu with none draws rows with no text.
func (m *Menu) SetText(text func(path []string) string) {
	m.text = text
	m.show()
}

// SetGroups puts the first screen's commands under groups: the first screen
// lists the groups, a group opens its commands, and a search on the first
// screen looks through every command, in a group or not. outside are
// commands that belong to no group (they are for shells and scripts, or
// leave soon): a search finds them, the help names them, and Enter on one
// takes just that word. The commands the menu offers that are in neither
// list are found by search too.
func (m *Menu) SetGroups(groups []Group, outside []string) {
	m.groups, m.outside = groups, nil
	root := m.open[0]
	for _, w := range outside {
		if root.kid(w) == nil {
			m.outside = append(m.outside, &node{word: w})
		}
	}
	m.open = m.open[:1]
	m.show()
}

// Fit fits the level shown, and every level after it, to a window of
// height rows.
func (m *Menu) Fit(height int) { m.Resize(0, height) }

// Resize fits the level shown, and every level after it, to a window of
// width columns and height rows.
func (m *Menu) Resize(width, height int) {
	m.width, m.height = width, height
	m.list.Resize(width, height)
}

// List is the level shown, for Draw.
func (m *Menu) List() *List { return m.list }

// Key applies one key. Take comes with the leaf taken.
func (m *Menu) Key(k term.Key) (Result, capability.Leaf) {
	r, v := m.list.Key(k)
	switch r {
	case Take:
		if v == thisCommand {
			return Take, *m.top().leaf
		}
		n := m.pick(v)
		if n == nil {
			return Stay, capability.Leaf{}
		}
		switch {
		case n.leaf == nil && len(n.kids) == 0: // a command outside every group: just its word
			return Take, capability.Leaf{Key: capability.Key{Verb: n.word}}
		case len(n.kids) == 0:
			return Take, *n.leaf
		}
		m.open = append(m.open, n)
		m.show()
	case Back:
		if len(m.open) == 1 {
			return Back, capability.Leaf{}
		}
		m.open = m.open[:len(m.open)-1]
		m.show()
	case Leave:
		return Leave, capability.Leaf{}
	case Quit:
		return Quit, capability.Leaf{}
	}
	return Stay, capability.Leaf{}
}

func (m *Menu) top() *node { return m.open[len(m.open)-1] }

// pick is the node a taken value stands for: a group of the first screen,
// a command found by search there, or a word of the level shown.
func (m *Menu) pick(v string) *node {
	if name, ok := strings.CutPrefix(v, groupPrefix); ok && len(m.open) == 1 {
		return m.groupNode(name)
	}
	if n := m.top().kid(v); n != nil {
		return n
	}
	for _, n := range m.outside {
		if n.word == v {
			return n
		}
	}
	return nil
}

// groupNode is the node of the group called name, its commands in the order
// the group gives.
func (m *Menu) groupNode(name string) *node {
	for _, g := range m.groups {
		if g.Name == name {
			return m.groupOf(g)
		}
	}
	return nil
}

// groupOf is g as a node: the commands of g that the menu has, in g's order.
func (m *Menu) groupOf(g Group) *node {
	n := &node{word: g.Name, group: true, ordered: true}
	for _, w := range g.Words {
		if k := m.open[0].kid(w); k != nil {
			n.kids = append(n.kids, k)
		}
	}
	return n
}

// thisCommand is the value of the row for the opened word's own command;
// no word of the tree is empty.
const thisCommand = ""

func (n *node) kid(word string) *node {
	for _, k := range n.kids {
		if k.word == word {
			return k
		}
	}
	return nil
}

// show makes the list of the opened level: the groups on the first screen
// when it has them, else its words in alphabetical order (a group's, in its
// own order), each with what the command at that word says of itself.
func (m *Menu) show() {
	n := m.top()
	here := m.path()
	var rows, search []Row
	switch {
	case len(m.open) == 1 && m.groups != nil:
		rows, search = m.groupRows()
	default:
		kids := slices.Clone(n.kids)
		if !n.ordered {
			slices.SortFunc(kids, func(a, b *node) int { return strings.Compare(a.word, b.word) })
		}
		if n.leaf != nil { // a command that also has words after it
			rows = append(rows, Row{Value: thisCommand, Label: "this command", Detail: m.say(here)})
		}
		for _, k := range kids {
			rows = append(rows, Row{Value: k.word, Label: k.word, Detail: m.say(append(slices.Clone(here), k.word))})
		}
	}
	page := MaxRows
	if m.list != nil {
		page = m.list.page
	}
	m.list = NewList("", m.helpText(), rows, false)
	m.list.page = page
	m.list.Numbered = true
	m.list.SearchRows = search
	if len(m.open) == 1 {
		m.list.EscQuits, m.list.Banner = true, m.banner
	} else {
		m.list.Crumbs = m.crumbs()
	}
	if m.height > 0 {
		m.list.Resize(m.width, m.height)
	}
}

// groupRows are the rows of the first screen, one per group that has a
// command, and the rows a search there looks through: every command of
// every group with its group's name beside it, then the commands in no
// group.
func (m *Menu) groupRows() (rows, search []Row) {
	seen := map[string]bool{}
	for _, g := range m.groups {
		n := m.groupOf(g)
		if len(n.kids) == 0 {
			continue
		}
		rows = append(rows, Row{Value: groupPrefix + g.Name, Label: g.Name, Detail: g.Text})
		for _, k := range n.kids {
			seen[k.word] = true
			search = append(search, Row{Value: k.word, Label: k.word, Detail: m.say([]string{k.word}), Tag: g.Name})
		}
	}
	rest := slices.Clone(m.open[0].kids)
	slices.SortFunc(rest, func(a, b *node) int { return strings.Compare(a.word, b.word) })
	for _, k := range rest {
		if !seen[k.word] {
			search = append(search, Row{Value: k.word, Label: k.word, Detail: m.say([]string{k.word})})
		}
	}
	for _, k := range m.outside {
		search = append(search, Row{Value: k.word, Label: k.word, Detail: m.say([]string{k.word})})
	}
	return rows, search
}

// crumbs is the heading of the level shown below the first: komando, then
// each word opened, a group by its name.
func (m *Menu) crumbs() []string {
	c := []string{"komando"}
	for _, o := range m.open[1:] {
		c = append(c, o.word)
	}
	return c
}

// helpText is the text of ? on a menu: the keys, in the order of the key
// line, and the commands that sit outside the groups.
func (m *Menu) helpText() string {
	h := menuHelp
	if len(m.outside) > 0 {
		var words []string
		for _, o := range m.outside {
			words = append(words, o.word)
		}
		h += " Found by search, in no group: " + strings.Join(words, ", ") + "."
	}
	return h
}

// menuHelp is the text of ? on a menu: the keys, in the order of the key line.
const menuHelp = "The arrows move, Enter opens a row, a number jumps to its row, Esc goes back, and q leaves; Ctrl-C stops. Type to narrow the list, or press / first to search for a word that starts with q. A search on the first screen looks through every command."

// path is the words of the level shown, from the top.
func (m *Menu) path() []string {
	var words []string
	for _, o := range m.open[1:] {
		if !o.group {
			words = append(words, o.word)
		}
	}
	return words
}

// say is what the command at path says of itself, or nothing when the menu
// was given no text.
func (m *Menu) say(path []string) string {
	if m.text == nil {
		return ""
	}
	return m.text(path)
}
