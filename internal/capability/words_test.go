package capability

import "testing"

// Each part of the words comes from the most exact entry that has it: the
// type and area, then the type, then the name alone; an option's own Ask
// and Help go before the table.
func TestWordsForMostExactFirst(t *testing.T) {
	was := words
	t.Cleanup(func() { words = was })
	words = map[string]Words{
		"queue message limit": {Ask: "Show at most how many messages?"},
		"queue limit":         {Example: "20"},
		"limit":               {Ask: "Show at most how many?", Help: "table help", Example: "50"},
	}
	l := Leaf{Key: Key{Type: "queue", Provider: "kafka", Area: "message", Verb: "list"},
		Options: []Option{{Name: "limit", Help: "the option's own help"}}}
	got := l.WordsFor("limit")
	want := Words{Ask: "Show at most how many messages?", Help: "the option's own help", Example: "20"}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got := (Leaf{Key: Key{Type: "host"}}).WordsFor("limit"); got.Ask != "Show at most how many?" || got.Help != "table help" {
		t.Errorf("the name alone: %+v", got)
	}
	if got := l.WordsFor(""); got != (Words{}) {
		t.Errorf("no name: %+v", got)
	}
}
