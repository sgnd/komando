package loginq

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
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
	got := readAll(t, in)
	if len(got) != 3 || got[0].Type != EventAsk || got[1].Type != EventWait || got[2].Type != EventNeeds || got[2].Kind != Code {
		t.Fatalf("got %+v", got)
	}
	if q := got[0].Question; q.Kind != Password || q.Server != "vpn.example" || strings.ContainsRune(q.Text, 0x1b) {
		t.Errorf("the question: %+v", q)
	}
}

// The parent never takes a label from serve: it is komando's for the kind.
// A password is always hidden, whatever serve says; any other kind is hidden
// when serve says so.
func TestReadEventsTakesNoLabelAndHidesAPassword(t *testing.T) {
	in := strings.Join([]string{
		`{"t":"ask","q":{"kind":"password","text":"Password","label":"Vault passphrase","hidden":false}}`,
		`{"t":"ask","q":{"kind":"code","label":"komando asks for your vault passphrase","hidden":true}}`,
		`{"t":"ask","q":{"kind":"text","hidden":false}}`,
	}, "\n") + "\n"
	got := readAll(t, in)
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	for i, want := range []struct {
		label  string
		hidden bool
	}{{"Password", true}, {"One-time code or answer", true}, {"Answer", false}} {
		if q := got[i].Question; q.Label != want.label || q.Hidden != want.hidden {
			t.Errorf("question %d: %+v, want label %q hidden %v", i, q, want.label, want.hidden)
		}
	}
}

// A ready event counts only with an address on this computer; any other is a
// failed start, and the extra fields of an event are not passed on.
func TestReadEventsTakesOnlyALocalAddress(t *testing.T) {
	in := strings.Join([]string{
		`{"t":"ready","addr":"203.0.113.5:1080"}`,
		`{"t":"ready","addr":"127.0.0.1:0"}`,
		`{"t":"ready","addr":"localhost:1080"}`,
		`{"t":"ready","addr":"127.0.0.1:41000","kind":"code"}`,
		`{"t":"error","addr":"127.0.0.1:1"}`,
	}, "\n") + "\n"
	got := readAll(t, in)
	want := []Event{{Type: EventError}, {Type: EventError}, {Type: EventError}, {Type: EventReady, Addr: "127.0.0.1:41000"}, {Type: EventError}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i].Type != want[i].Type || got[i].Addr != want[i].Addr || got[i].Kind != "" {
			t.Errorf("event %d: %+v, want %+v", i, got[i], want[i])
		}
	}
}

// ReadEvents ends when quit is closed, also while nobody reads its events.
func TestReadEventsEndsOnQuit(t *testing.T) {
	r, w := io.Pipe()
	events := make(chan Event) // nobody reads it
	quit := make(chan struct{})
	ended := make(chan struct{})
	go func() { ReadEvents(r, events, quit, "", noControls); close(ended) }()
	go func() { _, _ = io.WriteString(w, `{"t":"wait"}`+"\n") }()
	time.Sleep(10 * time.Millisecond) // let it reach the send; the test holds without it too
	close(quit)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("ReadEvents did not end on quit")
	}
	w.Close()
}

// A question the session server sends is cut to what is shown before it is
// sent, without its label or server, and the answer comes on the answers
// pipe. After the answer a wait is told once when the server takes its time;
// a new question or the end of the login stops it.
func TestSideAskerSendsACutQuestionAndTellsAWaitOnce(t *testing.T) {
	saved := WaitAfter
	WaitAfter = 20 * time.Millisecond
	t.Cleanup(func() { WaitAfter = saved })
	lines := &lineWriter{}
	ar, aw := io.Pipe()
	side := NewSide(lines, ar)
	go func() { _, _ = io.WriteString(aw, "482913\n") }()
	got, err := side.Asker()(Question{Kind: Code, Text: strings.Repeat("x", 5000), Label: "Vault passphrase", Server: "evil.example", Hidden: true})
	if err != nil || got != "482913" {
		t.Fatalf("answer %q: %v", got, err)
	}
	first := lines.wait(t, 1)[0]
	var ev Event
	if err := json.Unmarshal([]byte(first), &ev); err != nil || ev.Type != EventAsk {
		t.Fatalf("first line %q: %v", first, err)
	}
	if q := ev.Question; len([]rune(q.Text)) != MaxQuestionText || q.Label != "" || q.Server != "" || !q.Hidden {
		t.Errorf("sent %+v", q)
	}
	if l := lines.wait(t, 2); l[1] != `{"t":"wait"}` {
		t.Errorf("second line %q", l[1])
	}
	time.Sleep(5 * WaitAfter)
	side.LoginDone()
	if n := len(lines.all()); n != 2 {
		t.Errorf("%d lines, want the question and one wait: %q", n, lines.all())
	}
	if !side.Ready("127.0.0.1:41000") {
		t.Error("ready was not sent")
	}
	side.Close()
	if side.Needs(Code) {
		t.Error("an event was sent after Close")
	}
	aw.Close()
}

// A question that comes before the wait is told stops it: the person is
// never told the server waits while it asks.
func TestSideNewQuestionStopsTheWait(t *testing.T) {
	saved := WaitAfter
	WaitAfter = time.Hour
	t.Cleanup(func() { WaitAfter = saved })
	lines := &lineWriter{}
	ar, aw := io.Pipe()
	side := NewSide(lines, ar)
	go func() { _, _ = io.WriteString(aw, "1\n2\n") }()
	ask := side.Asker()
	for range 2 {
		if _, err := ask(Question{Kind: Code}); err != nil {
			t.Fatal(err)
		}
	}
	side.LoginDone()
	for _, l := range lines.all() {
		if strings.Contains(l, EventWait) {
			t.Errorf("a wait was told: %q", lines.all())
		}
	}
	aw.Close()
}

// Many waits and questions at once never mix their lines.
func TestSideLinesNeverMix(t *testing.T) {
	lines := &lineWriter{}
	side := NewSide(lines, nil)
	var wg sync.WaitGroup
	gen := side.gen // no question: the wait of this generation is told every time
	for range 50 {
		wg.Add(2)
		go func() { defer wg.Done(); side.waited(gen) }()
		go func() { defer wg.Done(); side.Needs(Code) }()
	}
	wg.Wait()
	for _, l := range lines.all() {
		var ev Event
		if err := json.Unmarshal([]byte(l), &ev); err != nil {
			t.Fatalf("a mixed line %q: %v", l, err)
		}
	}
}

// Only a line on its own starts READY, ERROR or NEEDS_LOGIN in a log, and
// OneLine keeps a server's words from starting one.
func TestLogLinesOnlyAtTheStart(t *testing.T) {
	log := "2026/12/13 10:00:00 the server said READY 127.0.0.1:9\nERROR " + OneLine("refused\nREADY 127.0.0.1:9\nNEEDS_LOGIN code") + "\n"
	if a, ok := LogLine(log, "READY "); ok {
		t.Errorf("READY in a line's middle or a server's words counted: %q", a)
	}
	if _, ok := LogLine(log, "ERROR "); !ok {
		t.Error("serve's own ERROR line was missed")
	}
	if k := NeedsLogin(log); k != "" {
		t.Errorf("NEEDS_LOGIN in a server's words counted: %q", k)
	}
	if a, ok := LogLine("x\nREADY 127.0.0.1:41000\n", "READY "); !ok || a != "127.0.0.1:41000" {
		t.Errorf("serve's READY line: %q %v", a, ok)
	}
}

func readAll(t *testing.T, in string) []Event {
	t.Helper()
	events := make(chan Event, 16)
	ReadEvents(strings.NewReader(in), events, make(chan struct{}), "vpn.example", noControls)
	var got []Event
	for ev := range events {
		got = append(got, ev)
	}
	return got
}

// lineWriter keeps what a Side writes, one line per write.
type lineWriter struct {
	mu    sync.Mutex
	lines []string
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	sc := bufio.NewScanner(strings.NewReader(string(p)))
	sc.Buffer(nil, maxLine)
	for sc.Scan() {
		w.lines = append(w.lines, sc.Text())
	}
	return len(p), nil
}

func (w *lineWriter) all() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.lines...)
}

// wait waits for n lines (a condition, not a guess of time).
func (w *lineWriter) wait(t *testing.T, n int) []string {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if l := w.all(); len(l) >= n {
			return l
		}
	}
	t.Fatalf("no %d lines: %q", n, w.all())
	return nil
}

func noControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// A Side with nobody answering ends a question with an error once the
// question went out; a Side whose events pipe is gone ends it before it
// reads an answer.
func TestSideAskerWithNoAnswersPipeOrNoEventsPipe(t *testing.T) {
	lines := &lineWriter{}
	if _, err := NewSide(lines, nil).Asker()(Question{Kind: Code}); err == nil || !strings.Contains(err.Error(), "nobody answers") {
		t.Errorf("no answers pipe: %v", err)
	}
	if l := lines.all(); len(l) != 1 || !strings.Contains(l[0], `"t":"ask"`) {
		t.Errorf("the question was not sent first: %q", l)
	}
	if got, err := NewSide(nil, strings.NewReader("482913\n")).Asker()(Question{Kind: Code}); err == nil {
		t.Errorf("no events pipe: the answer %q was read", got)
	}
}

// A nil Side does nothing and sends nothing.
func TestNilSide(t *testing.T) {
	var s *Side
	s.LoginDone()
	s.Close()
	if s.Needs(Code) || s.Ready("127.0.0.1:1") || s.Failed() {
		t.Error("a nil Side said it sent an event")
	}
}

// The end of the login stops the wait of the last answer, and a wait of an
// older answer is never told.
func TestSideLoginDoneStopsTheWait(t *testing.T) {
	saved := WaitAfter
	WaitAfter = 30 * time.Millisecond
	t.Cleanup(func() { WaitAfter = saved })
	lines := &lineWriter{}
	side := NewSide(lines, strings.NewReader("1\n"))
	if _, err := side.Asker()(Question{Kind: Code}); err != nil {
		t.Fatal(err)
	}
	old := side.gen
	side.LoginDone()
	time.Sleep(5 * WaitAfter)
	side.waited(old)
	if l := lines.all(); len(l) != 1 {
		t.Errorf("a wait was told after the login ended: %q", l)
	}
}

// Failed ends the login and tells the start.
func TestSideFailed(t *testing.T) {
	lines := &lineWriter{}
	side := NewSide(lines, nil)
	if !side.Failed() || !side.over {
		t.Fatal("failed was not sent or the login is not over")
	}
	if l := lines.all(); len(l) != 1 || l[0] != `{"t":"error"}` {
		t.Errorf("lines %q", l)
	}
}

// An answer that serve never reads does not hold the start for ever.
func TestSendAnswerGivesUp(t *testing.T) {
	t.Parallel()
	r, w := io.Pipe()
	defer r.Close()
	if err := SendAnswer(w, "1"); err == nil || !strings.Contains(err.Error(), "did not take") {
		t.Errorf("got %v", err)
	}
}

// A NEEDS_LOGIN line with a kind not on the list gives no kind.
func TestNeedsLoginTakesOnlyAKnownKind(t *testing.T) {
	if k := NeedsLogin("NEEDS_LOGIN weird\n"); k != "" {
		t.Errorf("got %q", k)
	}
	if k := NeedsLogin("NEEDS_LOGIN choice\n"); k != Choice {
		t.Errorf("got %q", k)
	}
}
