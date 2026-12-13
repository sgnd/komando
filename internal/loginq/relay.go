package loginq

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// A VPN's own client (IPsec, OpenVPN) logs in inside `komando vpn serve`, a
// background process with no terminal. The start that began it (`vpn
// start`) and serve talk over anonymous pipes, which no other process can
// write to:
//
//   - serve to the start: descriptor 3 of serve, one JSON line per event (an
//     Event): a question, "the server has not answered for a while", "a
//     question nobody could answer", "up at this address", "failed". Nothing
//     of it is in the log or in a file;
//   - the start to serve: descriptor 4 of serve, only when a person is there
//     to answer: the answer to a question, one line. serve's stdin keeps its
//     one job (the lines it is started with, up to its end).
//
// serve gets RelayFlag (descriptor 3) always where the system has pipes for a
// child, and AskFlag (descriptor 4) only when a person is there to answer.
// Without AskFlag a question ends the login with VPN_LOGIN_REQUIRED, and its
// reason says which kind of question it was (never the server's words). A
// system with no pipe for a child (Windows, see Supported) has no relay:
// serve then says the same in its log (NeedsLoginLine, at the start of a
// line), and a question is never asked there.
//
// What the parent shows is what it trusts: the kind from the fixed list,
// hidden at least as the kind needs, komando's own label for the kind, the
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
	EventAsk   = "ask"   // Question holds a question; the answer comes on descriptor 4
	EventWait  = "wait"  // the server has not answered for WaitAfter since the last answer
	EventNeeds = "needs" // a question and no person: Kind says which kind
	EventReady = "ready" // the VPN is up: Addr is serve's SOCKS address
	EventError = "error" // the start failed; its words are in the log
)

// WaitAfter is how long the server may hold the last answer before the
// person is told (a variable for the tests).
var WaitAfter = 3 * time.Second

// Event is one line serve sends the start.
type Event struct {
	Type     string    `json:"t"`
	Question *Question `json:"q,omitempty"`
	Kind     Kind      `json:"kind,omitempty"`
	Addr     string    `json:"addr,omitempty"`
}

// Kinds are the kinds of question a parent takes from serve.
var Kinds = []Kind{Password, Code, Text, Choice, Notice}

// maxLine is the longest event line the parent reads. A question cut by Cut
// fits, even with every character escaped.
const maxLine = 1 << 20

// Side is what serve does with the relay: the pipe it writes events to, and
// the pipe the answers come on. One question at a time, and one writer.
type Side struct {
	asking  sync.Mutex // one question at a time
	mu      sync.Mutex // the writer, and the wait for the server below
	w       io.Writer
	answers *bufio.Reader
	wait    *time.Timer // the wait after the last answer; nil when none runs
	gen     int         // which answer the running wait belongs to
	over    bool        // the login is over: no more waits
}

// NewSide is serve's end: w is the events pipe (nil: none), answers the
// pipe the answers come on (nil: nobody answers).
func NewSide(w io.Writer, answers io.Reader) *Side {
	s := &Side{w: w}
	if answers != nil {
		s.answers = bufio.NewReader(answers)
	}
	return s
}

// LoginDone says the login is over: nobody is told the server is waiting
// after it (a nil Side has nothing to do).
func (s *Side) LoginDone() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.over = true
	s.stopWait()
}

// Close closes the pipes, when serve is done with them.
func (s *Side) Close() {
	if s == nil {
		return
	}
	s.LoginDone()
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.w.(io.Closer); ok {
		c.Close()
	}
	s.w = nil
}

// stopWait stops a wait that runs (s.mu held).
func (s *Side) stopWait() {
	if s.wait != nil {
		s.wait.Stop()
		s.wait = nil
	}
	s.gen++
}

func (s *Side) send(ev Event) error {
	if s == nil {
		return errors.New("there is no pipe to the start")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write(ev)
}

// write sends one event (s.mu held, so lines never mix).
func (s *Side) write(ev Event) error {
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
// question, cut to what is shown, and waits for the answer. When the server
// has not answered by WaitAfter after the answer went out, it says so once,
// for the person to approve on a phone, for instance. It never sends a
// request again for that: waiting is the person's to ask for, not the
// client's to repeat. The question's label and server are the start's to
// say, so they are not sent.
func (s *Side) Asker() Ask {
	return func(q Question) (string, error) {
		s.asking.Lock()
		defer s.asking.Unlock()
		s.mu.Lock()
		s.stopWait()
		s.mu.Unlock()
		q.Server, q.Label = "", ""
		q = Cut(q)
		if err := s.send(Event{Type: EventAsk, Question: &q}); err != nil {
			return "", err
		}
		if s.answers == nil {
			return "", errors.New("nobody answers this session server's questions")
		}
		line, err := s.answers.ReadString('\n')
		if err != nil {
			return "", errors.New("no answer came from the person who started the VPN")
		}
		s.mu.Lock()
		if !s.over {
			gen := s.gen
			s.wait = time.AfterFunc(WaitAfter, func() { s.waited(gen) })
		}
		s.mu.Unlock()
		return strings.TrimRight(line, "\r\n"), nil
	}
}

// waited tells the start the server holds the answer of gen, unless a newer
// question or the end of the login came first.
func (s *Side) waited(gen int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over || gen != s.gen {
		return
	}
	s.wait = nil
	_ = s.write(Event{Type: EventWait})
}

// Needs tells the start that a question of this kind ended the login and
// nobody could answer it. It reports whether there was a pipe to tell it on.
func (s *Side) Needs(kind Kind) bool {
	return s.send(Event{Type: EventNeeds, Kind: kind}) == nil
}

// Ready tells the start the VPN is up and serve's SOCKS address. It reports
// whether there was a pipe to tell it on.
func (s *Side) Ready(addr string) bool {
	s.LoginDone()
	return s.send(Event{Type: EventReady, Addr: addr}) == nil
}

// Failed tells the start the VPN did not come up; the words are in the log.
// It reports whether there was a pipe to tell it on.
func (s *Side) Failed() bool {
	s.LoginDone()
	return s.send(Event{Type: EventError}) == nil
}

// ReadEvents reads serve's events until its pipe closes (serve ended) or quit
// is closed, and sends the good ones on events, which it closes. A line that
// is not an event, or one with a kind or a type that is not on the list, is
// dropped. Of a question it takes the kind, whether it is hidden (at least
// as hidden as the kind needs) and the server's words, cleaned and cut by
// clean; its label is komando's for the kind and its server is server, the
// VPN's own. A ready event's address must be a port on this computer; any
// other is a failed start.
func ReadEvents(r io.Reader, events chan<- Event, quit <-chan struct{}, server string, clean func(string) string) {
	defer close(events)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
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
			q.Label = KindLabel(q.Kind)
			q.Hidden = q.Hidden || q.Kind == Password
			ev = Event{Type: EventAsk, Question: &q}
		case EventNeeds:
			if !slices.Contains(Kinds, ev.Kind) {
				continue
			}
			ev = Event{Type: EventNeeds, Kind: ev.Kind}
		case EventReady:
			if !LocalAddr(ev.Addr) {
				ev = Event{Type: EventError}
				break
			}
			ev = Event{Type: EventReady, Addr: ev.Addr}
		case EventWait, EventError:
			ev = Event{Type: ev.Type}
		default:
			continue
		}
		select {
		case events <- ev:
		case <-quit:
			return
		}
	}
}

// LocalAddr says whether addr is a port on this computer (a loopback
// address and a port), the only place serve listens.
func LocalAddr(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Addr().IsLoopback() && ap.Port() != 0
}

// SendAnswer writes a person's answer, one line, to serve's answers pipe. A
// serve that is gone does not take it: it does not wait for ever.
func SendAnswer(w io.Writer, answer string) error {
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

// NeedsLogin is the kind a serve with no relay gave in its log, at the start
// of a line, when a question ended its login without a person ("" when it
// gave none).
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

// LogLine is the rest of the first line of logText that starts with word
// ("READY ", "ERROR "), for a serve with no relay; false when no line does.
// serve writes its own lines whole (OneLine), so text of a server inside
// another line cannot start one.
func LogLine(logText, word string) (string, bool) {
	for _, l := range strings.Split(logText, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimRight(l, "\r"), word); ok {
			return strings.TrimSpace(rest), true
		}
	}
	return "", false
}

// OneLine is s on one line: line breaks become spaces, so a server's words
// in it cannot start a line of serve's log.
func OneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
