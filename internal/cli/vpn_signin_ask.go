package cli

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/loginq"
)

// The app answers the VPN server's questions on the channel of a sign-in
// through the app (--sign-in-to-app), on the trust rules of the terminal:
// komando sets the question's kind, whether it is hidden, its label and
// the server that asks; the server's words are cleaned, cut and sent apart
// from komando's, marked as the server's. One line comes back per question.

// The limits of a question through the app (variables for the tests).
var (
	// appAnswerWait is how long the app may take to answer one question.
	appAnswerWait = 5 * time.Minute
	// appRoundsPerStep is how many questions one server step may ask: a
	// GlobalProtect portal and its gateway are two steps.
	appRoundsPerStep = 8
)

// appAnswerMax is the longest answer to a question, in bytes.
const appAnswerMax = 4 << 10

// appSteps is how many server steps one sign-in has at most: the portal (or
// the VPN's one server), then a gateway.
const appSteps = 2

// appQuestion is a question komando hands to the app.
type appQuestion struct {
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

// appWaiting tells the app the server holds the last answer (a push
// approval looks like this from the client).
type appWaiting struct {
	Type   string `json:"type"` // "waiting"
	VPN    string `json:"vpn"`
	Server string `json:"server"`
}

// stepOf is the server step of a message from server: a new host, or a
// second browser page of the same host, starts the next step (the portal,
// then a gateway). False when that would be a third step.
func (a *signInApp) stepOf(server string, page bool) (int, bool) {
	if a.step == 0 || server != a.server || page && a.paged {
		if a.step == appSteps {
			return 0, false
		}
		a.step, a.server, a.paged, a.round = a.step+1, server, false, 0
	}
	if page {
		a.paged = true
	}
	return a.step, true
}

// send writes one message line; false when the app did not take it in
// signInWriteWait or the channel ended. A waiting message no longer
// belongs once something else is sent.
func (a *signInApp) send(msg any) bool {
	b, err := json.Marshal(msg)
	if err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.waitOK = false
	_ = a.conn.SetWriteDeadline(time.Now().Add(signInWriteWait))
	_, err = a.conn.Write(append(b, '\n'))
	return err == nil
}

// waiting tells the app, once per answer, that the server holds it. A
// waiting that comes after the next question or page went out is dropped.
func (a *signInApp) waiting() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.waitOK {
		return
	}
	a.waitOK = false
	b, _ := json.Marshal(appWaiting{Type: "waiting", VPN: a.vpn, Server: a.server})
	_ = a.conn.SetWriteDeadline(time.Now().Add(signInWriteWait))
	_, _ = a.conn.Write(append(b, '\n')) // an app that is gone shows at the next read
}

// readLine reads one line of the app: it ends with a line feed (a part
// followed by the channel's end is not taken), is at most max bytes long
// and holds no control character. late is the text of a read past its
// deadline.
func (a *signInApp) readLine(max int, late string) (string, signInFault) {
	var b []byte
	for {
		chunk, err := a.r.ReadSlice('\n')
		b = append(b, chunk...)
		if len(b) > max+2 {
			return "", signInFault{"the app's answer is too long", "bad_answer"}
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return "", signInFault{"the app closed the sign-in", "closed"}
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return "", signInFault{late, "timeout"}
		}
		return "", signInFault{"the app's channel failed", "closed"}
	}
	line := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if len(line) > max {
		return "", signInFault{"the app's answer is too long", "bad_answer"}
	}
	for _, r := range line {
		if r < 0x20 || r == 0x7f {
			return "", signInFault{"the app's answer holds a control character", "bad_answer"}
		}
	}
	return line, signInFault{}
}

// appShown is q as the app is shown it: the kind's label when q has none of
// komando's, hidden at least as its kind needs, and the server's words
// cleaned (control, direction and invisible characters out; a notice keeps
// its lines) and cut.
func appShown(q loginq.Question) loginq.Question {
	raw := q
	q = loginq.Clean(q, shownWords)
	lines := strings.Split(strings.ReplaceAll(raw.Text, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lines[i] = shownWords(l)
	}
	q.Text = loginq.Cut(loginq.Question{Kind: q.Kind, Text: strings.TrimSpace(strings.Join(lines, "\n"))}).Text
	q.Label = cmp.Or(q.Label, loginq.KindLabel(q.Kind))
	q.Hidden = q.Hidden || q.Kind == loginq.Password
	return q
}

// ask puts a question of the VPN's server to the app and returns its
// answer: the line for a password, a code or a text; the server's own
// option for a choice; loginq.Accept for a notice. Every failure ends the
// login (VPN_LOGIN_FAILED, with its reason): a kind komando does not know,
// a choice whose options cannot be told apart once cleaned, a question
// past appRoundsPerStep or from a third server, a line before the
// question, the app not taking it, the channel's end, no answer in
// appAnswerWait, an answer too long or with a control character, a choice
// not among the options sent, a declined notice. Nothing is asked again.
func (a *signInApp) ask(q loginq.Question) (string, error) {
	if !slices.Contains(loginq.Kinds, q.Kind) {
		return "", a.cancelled(signInFault{"the VPN asked a kind of question komando does not show", "bad_server_choice"})
	}
	shown := appShown(q)
	if q.Kind == loginq.Choice {
		if len(shown.Options) == 0 {
			return "", a.cancelled(signInFault{"the VPN offered a choice without options", "bad_server_choice"})
		}
		for i, o := range shown.Options {
			if slices.Contains(shown.Options[:i], o) {
				return "", a.cancelled(signInFault{"two of the VPN's choices look the same once shown, so komando cannot tell which is meant", "bad_server_choice"})
			}
		}
	}
	step, ok := a.stepOf(shown.Server, false)
	if !ok {
		return "", a.cancelled(signInFault{"the VPN asked from a third server", "bad_answer"})
	}
	if a.round++; a.round > appRoundsPerStep {
		return "", a.cancelled(signInFault{"the VPN asked too many questions", "bad_answer"})
	}
	if f := a.early(); f.why != "" {
		return "", a.cancelled(f)
	}
	msg := appQuestion{Type: "question", VPN: a.vpn, Step: step, Round: a.round, Kind: string(shown.Kind),
		Server: shown.Server, Text: shown.Text, Label: shown.Label, Hidden: shown.Hidden, Options: shown.Options}
	if !a.send(msg) {
		return "", a.cancelled(signInFault{"the app did not take the question", "not_taken"})
	}
	_ = a.conn.SetReadDeadline(time.Now().Add(appAnswerWait))
	stop := context.AfterFunc(a.ctx, func() { _ = a.conn.SetReadDeadline(time.Now()) })
	line, f := a.readLine(appAnswerMax, "no answer came within "+humanAge(appAnswerWait))
	stop()
	_ = a.conn.SetReadDeadline(time.Time{})
	if f.why != "" {
		if a.ctx.Err() != nil {
			f = signInFault{"the command was stopped", "stopped"}
		}
		return "", a.cancelled(f)
	}
	answer := line
	switch q.Kind {
	case loginq.Choice:
		i := slices.Index(shown.Options, line)
		if i < 0 {
			return "", a.cancelled(signInFault{"the app's answer is not one of the VPN's choices", "bad_answer"})
		}
		answer = q.Options[i] // the server's own option, as it sent it
	case loginq.Notice:
		switch line {
		case loginq.Accept:
		case loginq.Decline:
			return "", a.cancelled(signInFault{"the sign-in notice was declined", "declined"})
		default:
			return "", a.cancelled(signInFault{"the app's answer to a notice is not accept or decline", "bad_answer"})
		}
	}
	if shown.Hidden {
		a.hide(answer) // a server that repeats it in an error never gets it printed
	}
	a.mu.Lock()
	a.waitOK = true
	a.asked = append(a.asked, string(q.Kind))
	a.mu.Unlock()
	return answer, nil
}
