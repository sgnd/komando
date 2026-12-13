package loginq

import (
	"bufio"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
)

// A sign-in through the desktop app (komando vpn KIND start
// --sign-in-to-app) hands the VPN server's questions to the app on the
// channel the app passed, one JSON line each, and reads one answer line
// back. What the app is shown is komando's to say, as at the terminal: the
// kind, whether the answer is hidden, the label and the host the answer
// goes to; the server's words are cleaned, cut and sent apart.

// AppQuestion is a question on the app's channel.
type AppQuestion struct {
	Type    string   `json:"type"` // "question"
	VPN     string   `json:"vpn"`
	Step    int      `json:"step"`
	Round   int      `json:"round"`
	Kind    string   `json:"kind"`   // password, code, text, choice or notice
	Server  string   `json:"server"` // the host that asks; the answer goes only to it
	Text    string   `json:"text"`   // the server's words, cleaned and cut; "" when komando asks in its own words
	Label   string   `json:"label"`  // komando's fixed words
	Hidden  bool     `json:"hidden"` // the answer is typed hidden and never shown
	Options []string `json:"options,omitempty"`
}

// AppWaiting tells the app the server holds the last answer (a push
// approval looks like this from the client).
type AppWaiting struct {
	Type   string `json:"type"` // "waiting"
	VPN    string `json:"vpn"`
	Server string `json:"server"`
}

// The limits of the questions of one sign-in through the app.
var (
	// AppRounds is how many questions one server step may ask (a variable
	// for the tests).
	AppRounds = 8
)

// The most a sign-in through the app takes: two server steps (the portal or
// the VPN's one server, then a gateway) and 4 KiB per answer.
const (
	AppSteps     = 2
	AppAnswerMax = 4 << 10
)

// Fault is why a question or a page through the app ends the login: the
// text, and a fixed word an app reads instead (see the VPN docs).
type Fault struct{ Why, Reason string }

// Steps counts the server steps and the questions of one sign-in through
// the app.
type Steps struct {
	step   int
	server string
	paged  bool
	round  int
}

// Of is the step of a message from server: a new host, or a second browser
// page of the same host, starts the next step. False when that would be a
// step past AppSteps.
func (s *Steps) Of(server string, page bool) (int, bool) {
	if s.step == 0 || server != s.server || page && s.paged {
		if s.step == AppSteps {
			return 0, false
		}
		s.step, s.server, s.paged, s.round = s.step+1, server, false, 0
	}
	if page {
		s.paged = true
	}
	return s.step, true
}

// Round is the next question's round in its step; false past AppRounds.
func (s *Steps) Round() (int, bool) {
	s.round++
	return s.round, s.round <= AppRounds
}

// Server is the host of the current step.
func (s *Steps) Server() string { return s.server }

// AppShown is q as the app is shown it: the kind's label when q has none of
// komando's, hidden at least as its kind needs, and the server's words
// passed through clean (one line of them made fit to show; a notice keeps
// its lines) and cut. The options keep their order, so an answer maps back
// to the server's own.
func AppShown(q Question, clean func(string) string) Question {
	raw := q
	q = Clean(q, clean)
	lines := strings.Split(strings.ReplaceAll(raw.Text, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lines[i] = clean(l)
	}
	q.Text = Cut(Question{Kind: q.Kind, Text: strings.TrimSpace(strings.Join(lines, "\n"))}).Text
	if q.Label == "" {
		q.Label = KindLabel(q.Kind)
	}
	q.Hidden = q.Hidden || q.Kind == Password
	return q
}

// AppAskable says why q cannot be put to the app as one clear question,
// before anything is sent: a kind komando does not show, or a choice
// without options or with two that look the same once shown.
func AppAskable(q, shown Question) *Fault {
	if !slices.Contains(Kinds, q.Kind) {
		return &Fault{"the VPN asked a kind of question komando does not show", "bad_server_choice"}
	}
	if q.Kind != Choice {
		return nil
	}
	if len(shown.Options) == 0 {
		return &Fault{"the VPN offered a choice without options", "bad_server_choice"}
	}
	for i, o := range shown.Options {
		if slices.Contains(shown.Options[:i], o) {
			return &Fault{"two of the VPN's choices look the same once shown, so komando cannot tell which is meant", "bad_server_choice"}
		}
	}
	return nil
}

// AppAnswer is what the login takes for the app's line to q (shown as
// shown): the line for a password, a code or a text; the server's own
// option for a choice, whose line must be one of the options as shown;
// Accept for a notice, whose line is accept or decline.
func AppAnswer(q, shown Question, line string) (string, *Fault) {
	switch q.Kind {
	case Choice:
		i := slices.Index(shown.Options, line)
		if i < 0 {
			return "", &Fault{"the app's answer is not one of the VPN's choices", "bad_answer"}
		}
		return q.Options[i], nil
	case Notice:
		switch line {
		case Accept:
			return Accept, nil
		case Decline:
			return "", &Fault{"the sign-in notice was declined", "declined"}
		}
		return "", &Fault{"the app's answer to a notice is not accept or decline", "bad_answer"}
	}
	return line, nil
}

// ReadAppLine reads one line of the app: it ends with a line feed (a part
// followed by the channel's end is not taken), is at most max bytes long
// and holds no control character. late is the text of a read past its
// deadline.
func ReadAppLine(r *bufio.Reader, max int, late string) (string, *Fault) {
	var b []byte
	for {
		chunk, err := r.ReadSlice('\n')
		b = append(b, chunk...)
		if len(b) > max+2 {
			return "", &Fault{"the app's answer is too long", "bad_answer"}
		}
		if err == nil {
			break
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			return "", &Fault{"the app closed the sign-in", "closed"}
		case errors.Is(err, os.ErrDeadlineExceeded):
			return "", &Fault{late, "timeout"}
		}
		return "", &Fault{"the app's channel failed", "closed"}
	}
	line := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if len(line) > max {
		return "", &Fault{"the app's answer is too long", "bad_answer"}
	}
	for _, r := range line {
		if r < 0x20 || r == 0x7f {
			return "", &Fault{"the app's answer holds a control character", "bad_answer"}
		}
	}
	return line, nil
}
