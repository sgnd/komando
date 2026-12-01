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
	open   []*node                    // the opened words, from the top
	list   *List                      // the level shown
	banner []string                   // drawn above the top level only
	height int                        // the window's height, when it is known (Fit)
	text   func(path []string) string // what each word says, from the command's own help
}

// node is one word of the tree: a whole command (leaf), or words after it.
type node struct {
	word string
	leaf *capability.Leaf
	kids []*node
}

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

// Fit fits the level shown, and every level after it, to a window of
// height rows.
func (m *Menu) Fit(height int) {
	m.height = height
	m.list.Fit(height)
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
		n := m.top().kid(v)
		if len(n.kids) == 0 {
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
	case Quit:
		return Quit, capability.Leaf{}
	}
	return Stay, capability.Leaf{}
}

func (m *Menu) top() *node { return m.open[len(m.open)-1] }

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

// show makes the list of the opened level: its words in alphabetical
// order, each with what the command at that word says of itself.
func (m *Menu) show() {
	n := m.top()
	kids := slices.Clone(n.kids)
	slices.SortFunc(kids, func(a, b *node) int { return strings.Compare(a.word, b.word) })
	here := m.path()
	var rows []Row
	if n.leaf != nil { // a command that also has words after it
		rows = append(rows, Row{Value: thisCommand, Label: "this command", Detail: m.say(here)})
	}
	for _, k := range kids {
		rows = append(rows, Row{Value: k.word, Label: k.word, Detail: m.say(append(slices.Clone(here), k.word))})
	}
	q := "" // the first screen has no question: the logo and the rows say it
	if len(here) > 0 {
		q = "komando " + strings.Join(here, " ") + ":"
	}
	page := MaxRows
	if m.list != nil {
		page = m.list.page
	}
	m.list = NewList(q, menuHelp, rows, false)
	m.list.page = page
	m.list.Numbered = true
	if len(m.open) == 1 {
		m.list.EscQuits, m.list.Banner = true, m.banner
	}
	if m.height > 0 {
		m.list.Fit(m.height)
	}
}

// menuHelp is the text of ? on a menu: the keys, in the order of the key line.
const menuHelp = "The arrows move, Enter opens a row, and a number jumps to its row. Type to narrow the list, or press / first to search for a word that starts with q. Esc goes back, and leaves at the top; q leaves at the top too."

// path is the words of the level shown, from the top.
func (m *Menu) path() []string {
	var words []string
	for _, o := range m.open[1:] {
		words = append(words, o.word)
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
