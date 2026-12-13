package loginq

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// A VPN's own client (IPsec, OpenVPN) logs in inside `komando vpn serve`, a
// background process with no terminal. When the server asks a question while
// it logs in (a one-time code, an answer, a challenge), the two processes
// talk over two anonymous pipes, which no other process can write to:
//
//   - serve to `vpn start`: descriptor 3 of serve, one JSON line per event
//     (an Event): a question, "the server has not answered for a while", or
//     "a question nobody could answer". Nothing of it is in the log or in a
//     file;
//   - `vpn start` to serve: serve's stdin, which stays open until the VPN is
//     up: the answer to a question, one line, after the lines serve was
//     started with.
//
// serve gets RelayFlag (the pipe) always where the system has one, and
// AskFlag only when a person is there to answer. Without AskFlag a question
// ends the login with VPN_LOGIN_REQUIRED, and its reason says which kind of
// question it was (never the server's words). A system with no pipe for a
// child (Windows, see Supported) has no relay: serve then says the same in
// its log (NeedsLoginLine), and a question is never asked there.
//
// What the parent shows is what it trusts: the kind from the fixed list, the
// server's words cleaned and cut, the server named by the VPN's own saved
// address. What serve says about itself it does not take.

// The flags of `komando vpn serve` for the relay, and the one line a serve
// with no relay puts in its log.
const (
	AskFlag        = "--ask"
	RelayFlag      = "--relay"
	NeedsLoginLine = "NEEDS_LOGIN "
)

// The types of Event.
const (
	EventAsk   = "ask"   // Question holds a question; the answer comes on stdin
	EventWait  = "wait"  // the server has not answered for WaitAfter since the last answer
	EventNeeds = "needs" // a question and no person: Kind says which kind
)

// WaitAfter is how long the server may hold the last answer before the
// person is told (a variable for the tests).
var WaitAfter = 3 * time.Second

// Event is one line serve sends `vpn start`.
type Event struct {
	Type     string    `json:"t"`
	Question *Question `json:"q,omitempty"`
	Kind     Kind      `json:"kind,omitempty"`
}

// Kinds are the kinds of question a parent takes from serve.
var Kinds = []Kind{Password, Code, Text, Choice, Notice}

// Side is what serve does with the relay: the pipe it writes events to, and
// its stdin, where the answers come. One question at a time.
type Side struct {
	mu   sync.Mutex
	w    io.Writer
	in   *bufio.Reader
	done <-chan struct{}
}

// NewSide is serve's end: w is the pipe (nil: none), in is serve's stdin, and
// done is closed when the login is over, so nobody is told the server is
// waiting after that.
func NewSide(w io.Writer, in *bufio.Reader, done <-chan struct{}) *Side {
	return &Side{w: w, in: in, done: done}
}

// Close closes the pipe, when the login is over (a nil Side has nothing to close).
func (s *Side) Close() {
	if c, ok := s.writer().(io.Closer); ok {
		c.Close()
	}
}

func (s *Side) writer() io.Writer {
	if s == nil {
		return nil
	}
	return s.w
}

func (s *Side) send(ev Event) error {
	if s.w == nil {
		return errors.New("there is no pipe to the start")
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = s.w.Write(append(b, '\n'))
	return err
}

// Asker is the Ask of a serve process started with AskFlag: it sends the
// question and waits for the answer on stdin. When the server has not
// answered by WaitAfter after the answer went out, it says so once, for the
// person to approve on a phone, for instance. It never sends a request again
// for that: waiting is the person's to ask for, not the client's to repeat.
func (s *Side) Asker() Ask {
	return func(q Question) (string, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		q.Server = "" // the parent says who asks
		if err := s.send(Event{Type: EventAsk, Question: &q}); err != nil {
			return "", err
		}
		line, err := s.in.ReadString('\n')
		if err != nil {
			return "", errors.New("no answer came from the person who started the VPN")
		}
		go func() {
			select {
			case <-time.After(WaitAfter):
				_ = s.send(Event{Type: EventWait})
			case <-s.done:
			}
		}()
		return strings.TrimRight(line, "\r\n"), nil
	}
}

// Needs tells `vpn start` that a question of this kind ended the login and
// nobody could answer it. It reports whether there was a pipe to tell it on.
func (s *Side) Needs(kind Kind) bool {
	return s != nil && s.send(Event{Type: EventNeeds, Kind: kind}) == nil
}

// ReadEvents reads serve's events until its pipe closes (serve ended) and
// sends the good ones on events, which it closes. A line that is not an
// event, or one with a kind or a type that is not on the list, is dropped.
// The question's server is server, the VPN's own; clean makes a server's
// words fit to show.
func ReadEvents(r io.Reader, events chan<- Event, server string, clean func(string) string) {
	defer close(events)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
	for sc.Scan() {
		var ev Event
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		switch ev.Type {
		case EventAsk:
			if ev.Question == nil || !slices.Contains(Kinds, ev.Question.Kind) {
				continue
			}
			q := Clean(*ev.Question, clean)
			q.Server = Clean(Question{Text: server}, clean).Text
			ev.Question = &q
		case EventNeeds:
			if !slices.Contains(Kinds, ev.Kind) {
				continue
			}
		case EventWait:
		default:
			continue
		}
		events <- ev
	}
}

// SendAnswer writes a person's answer, one line, to serve's stdin. A serve
// that is gone does not take it: it does not wait for ever.
func SendAnswer(w *io.PipeWriter, answer string) error {
	if strings.ContainsAny(answer, "\r\n") {
		return errors.New("the answer has more than one line, so it was not sent")
	}
	done := make(chan error, 1)
	go func() { _, err := io.WriteString(w, answer+"\n"); done <- err }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		return errors.New("the VPN's server did not take the answer")
	}
}

// NeedsLogin is the kind a serve with no relay gave in its log when a
// question ended its login without a person ("" when it gave none).
func NeedsLogin(logText string) Kind {
	for _, l := range strings.Split(logText, "\n") {
		if w, ok := strings.CutPrefix(strings.TrimRight(l, "\r"), NeedsLoginLine); ok {
			if k := Kind(strings.TrimSpace(w)); slices.Contains(Kinds, k) {
				return k
			}
		}
	}
	return ""
}
