package loginq

import (
	"strings"
	"testing"
)

// What the parent takes from serve's pipe is only what is on its lists: a
// line that is not an event, a kind or a type it does not know, or a question
// with no content, is dropped; the server is the VPN's own.
func TestReadEventsTakesOnlyWhatIsOnTheLists(t *testing.T) {
	in := strings.Join([]string{
		`not json`,
		`{"t":"ask","q":{"kind":"weird","text":"x"}}`,
		`{"t":"ask"}`,
		`{"t":"other"}`,
		`{"t":"needs","kind":"weird"}`,
		`{"t":"ask","q":{"kind":"password","text":"Enter your Mac password\u001b[2J","server":"evil.example"}}`,
		`{"t":"wait"}`,
		`{"t":"needs","kind":"code"}`,
	}, "\n") + "\n"
	events := make(chan Event, 16)
	ReadEvents(strings.NewReader(in), events, "vpn.example", noControls)
	var got []Event
	for ev := range events {
		got = append(got, ev)
	}
	if len(got) != 3 || got[0].Type != EventAsk || got[1].Type != EventWait || got[2].Type != EventNeeds || got[2].Kind != Code {
		t.Fatalf("got %+v", got)
	}
	if q := got[0].Question; q.Kind != Password || q.Server != "vpn.example" || strings.ContainsRune(q.Text, 0x1b) {
		t.Errorf("the question: %+v", q)
	}
}

func noControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
