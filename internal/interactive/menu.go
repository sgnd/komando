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
	note    string                     // under the first screen's groups (SetNote)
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

// Place is where a person was in the menu: the words opened from the top (a
// group by its name, after groupPrefix), the text typed in the search and
// the highlighted row. Restore takes it back.
type Place struct {
	Open      []string
	Search    string
	Searching bool // the search was started with / (every key is text)
	Cur       int
	// Form, when set, is the form of the command that was taken from here,
	// with the answers given: Build opens it again on its last field, so a
	// command that stopped can be changed and run again without the answers
	// being typed again. The caller clears it to go back to the menu.
	Form *FormPlace
}

// FormPlace is a form as the person left it: the words of its command and
// the answers given. A secret is never an answer, so it holds none.
type FormPlace struct {
	Path        []string
	Text, Taken map[string]string
}

// Place is where the person is now.
func (m *Menu) Place() Place {
	p := Place{Search: m.list.search, Searching: m.list.searching, Cur: m.list.cur}
	for _, o := range m.open[1:] {
		if o.group {
			p.Open = append(p.Open, groupPrefix+o.word)
		} else {
			p.Open = append(p.Open, o.word)
		}
	}
	return p
}

// Restore goes back to p: as far along the words as the menu has them, the
// search typed again and the row highlighted, if it is still there.
func (m *Menu) Restore(p Place) {
	m.open = m.open[:1]
	for _, w := range p.Open {
		var n *node
		if name, ok := strings.CutPrefix(w, groupPrefix); ok && len(m.open) == 1 {
			n = m.groupNode(name)
		} else {
			n = m.top().kid(w)
		}
		if n == nil {
			break
		}
		m.open = append(m.open, n)
	}
	m.show()
	if len(m.open)-1 == len(p.Open) { // the whole way: the search and the row too
		m.list.setSearch(p.Search)
		m.list.searching = p.Searching
		for i := 0; i < p.Cur && i < len(m.list.Shown())-1; i++ {
			m.list.move(1, len(m.list.Shown()))
		}
		m.list.fit()
	}
}

// SetNote puts one sentence under the groups of the first screen: what to do
// first when nothing is saved yet. "" is none.
func (m *Menu) SetNote(note string) {
	m.note = note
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
		if strings.HasPrefix(v, pathPrefix) {
			return m.takePath(m.pickPath(v))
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

// takePath is Enter on a row found by search: a whole command is taken, a
// word with words after it opens that place, one level below the one before.
func (m *Menu) takePath(chain []*node) (Result, capability.Leaf) {
	if len(chain) == 0 {
		return Stay, capability.Leaf{}
	}
	n := chain[len(chain)-1]
	switch {
	case n.leaf == nil && len(n.kids) == 0: // a command in no group: just its word
		return Take, capability.Leaf{Key: capability.Key{Verb: n.word}}
	case len(n.kids) == 0:
		return Take, *n.leaf
	}
	m.open = append(m.open[:1], chain...)
	m.show()
	return Stay, capability.Leaf{}
}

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
	var rows []Row
	switch {
	case len(m.open) == 1 && m.groups != nil:
		rows = m.groupRows()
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
	m.list = NewList("", m.helpText(), rows, false)
	m.list.Numbered = true
	if len(m.open) == 1 && m.groups != nil {
		m.list.SearchFunc = m.treeRows
	}
	if len(m.open) == 1 {
		m.list.EscQuits, m.list.Banner, m.list.Note = true, m.banner, m.note
	} else {
		m.list.Crumbs = m.crumbs()
	}
	if m.height > 0 {
		m.list.Resize(m.width, m.height)
	}
}

// groupRows are the rows of the first screen, one per group that has a
// command.
func (m *Menu) groupRows() []Row {
	var rows []Row
	for _, g := range m.groups {
		if n := m.groupOf(g); len(n.kids) > 0 {
			rows = append(rows, Row{Value: groupPrefix + g.Name, Label: g.Name, Detail: g.Text})
		}
	}
	return rows
}

// pathPrefix starts the value of a row found by search: the words of its
// path, with a space between them.
const pathPrefix = "go:"

// treeRows are the rows a search on the first screen looks through: every
// level of the tree, each as its path from the top (database postgres add),
// with what that command says of itself. They are the groups, then the
// commands of each group in the group's order with the words under each, then the
// commands in no group, by name, then the commands outside every group.
func (m *Menu) treeRows() []Row {
	var rows []Row
	seen := map[string]bool{}
	var walk func(n *node, path []string, group string)
	walk = func(n *node, path []string, group string) {
		here := append(slices.Clone(path), n.word)
		rows = append(rows, Row{Value: pathPrefix + strings.Join(here, " "), Label: strings.Join(here, " › "), Detail: m.say(here), Tag: group, Path: strings.Join(here, " ")})
		kids := slices.Clone(n.kids)
		slices.SortFunc(kids, func(a, b *node) int { return strings.Compare(a.word, b.word) })
		for _, k := range kids {
			walk(k, here, "")
		}
	}
	for _, g := range m.groups {
		n := m.groupOf(g)
		if len(n.kids) == 0 {
			continue
		}
		rows = append(rows, Row{Value: groupPrefix + g.Name, Label: g.Name, Detail: g.Text})
		for _, k := range n.kids {
			seen[k.word] = true
			walk(k, nil, g.Name)
		}
	}
	rest := slices.Clone(m.open[0].kids)
	slices.SortFunc(rest, func(a, b *node) int { return strings.Compare(a.word, b.word) })
	for _, k := range rest {
		if !seen[k.word] {
			walk(k, nil, "")
		}
	}
	for _, k := range m.outside {
		rows = append(rows, Row{Value: pathPrefix + k.word, Label: k.word, Detail: m.say([]string{k.word}), Path: k.word})
	}
	return rows
}

// pickPath is the nodes a row found by search stands for: the words of its
// path from the top, each below the one before. A command in no group is a
// node of its own, with no words.
func (m *Menu) pickPath(v string) []*node {
	words := strings.Fields(strings.TrimPrefix(v, pathPrefix))
	var chain []*node
	n := m.open[0]
	for _, w := range words {
		k := n.kid(w)
		if k == nil && len(chain) == 0 {
			for _, o := range m.outside {
				if o.word == w {
					k = o
				}
			}
		}
		if k == nil {
			return nil
		}
		chain, n = append(chain, k), k
	}
	return chain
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
const menuHelp = "The arrows move, Enter opens a row, a number jumps to its row, Esc goes back (on the first screen it leaves, as q does); Ctrl-C stops. Type to narrow the list, or press / first to search for a word that starts with q. A search on the first screen looks through every command."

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
