// Package loginq is the question a login puts to a person: a VPN server
// asking for a one-time code, a SSH server for a password, a portal for a
// realm. Whoever shows the question (the terminal, an app's sheet) gets it
// as one Question and gives back one answer line. The package imports
// nothing of komando, so every client and every caller can use it.
package loginq

import (
	"strconv"
	"strings"
)

// Kind is what a question asks for. It comes from the protocol's state
// only, never from the words the server sends.
type Kind string

const (
	Password Kind = "password" // a password
	Code     Kind = "code"     // a one-time code, a token, an answer to a challenge
	Text     Kind = "text"     // a user name or another free field
	Choice   Kind = "choice"   // one of Options
	Notice   Kind = "notice"   // a text to accept (the answer is Accept or Decline)
	// Browser is not a question: a browser sign-in nobody is there to do.
	// It only names why a login stopped; nothing asks it, so it is not in
	// Kinds.
	Browser Kind = "browser"
)

// The values of Question.NewSecret.
const (
	NewPassword = "password"
	NewPIN      = "pin"
)

// The answers to a Notice.
const (
	Accept  = "accept"
	Decline = "decline"
)

// Question is one question. Text holds the server's words as they came and
// Label komando's own; whoever shows a Question cleans the server's words
// (Clean) and shows them as the server's, apart from the label.
type Question struct {
	Kind    Kind     `json:"kind"`
	Text    string   `json:"text,omitempty"`    // the server's words (a label, a challenge, a notice); "" when komando asks in its own words
	Label   string   `json:"label,omitempty"`   // komando's fixed words only ("Password for ana", "One-time code"); never server text
	Hidden  bool     `json:"hidden,omitempty"`  // the answer is typed hidden; from the field's type or the protocol's flag, never from the server's words
	Options []string `json:"options,omitempty"` // a choice's options, as sent
	Server  string   `json:"server,omitempty"`  // the host that asks (a portal's, then a gateway's; an OpenVPN remote; an IPsec peer)
	// NewSecret: the field asks for a new secret or its confirmation, by
	// the protocol's name of the field, never by the server's words:
	// NewPassword (an expired password being changed) or NewPIN (a token's
	// new PIN or secondary password). Whoever must not set a secret behind
	// the person's back stops at it. "" for any other question.
	NewSecret string `json:"new_secret,omitempty"`
}

// Ask puts a Question to a person and returns the answer, one line. It owns
// its time limits. An error ends the login; it is returned unchanged.
type Ask func(Question) (string, error)

// The most of a server's words that is shown: a question and a notice.
const (
	MaxQuestionText = 200
	MaxNoticeText   = 2000
	MaxOptions      = 50
)

// labels are komando's fixed words for a question of each kind.
var labels = map[Kind]string{
	Password: "Password",
	Code:     "One-time code or answer",
	Text:     "Answer",
	Choice:   "Choice",
	Notice:   "Notice",
}

// KindLabel is komando's fixed label for a question of kind k: for a
// question that has none of its own, and for every question that comes from
// another process, whose own label is never taken.
func KindLabel(k Kind) string { return labels[k] }

// Clean is q with the server's words made fit to show: each text passes
// through clean (the caller's cleaner of control and direction characters)
// and is cut (Cut). Label is komando's and stays.
func Clean(q Question, clean func(string) string) Question {
	q.Text = clean(q.Text)
	q.Server = clean(q.Server)
	if q.Options != nil {
		opts := make([]string, min(len(q.Options), MaxOptions))
		for i := range opts {
			opts[i] = clean(q.Options[i])
		}
		q.Options = opts
	}
	return Cut(q)
}

// Cut is q with the server's words cut to what is shown: Text to
// MaxQuestionText characters (MaxNoticeText for a notice), Server and each
// option to MaxQuestionText, and at most MaxOptions options. The slice of
// options is a new one: q's caller keeps its own.
func Cut(q Question) Question {
	q.Text = cut(q.Text, TextLimit(q.Kind))
	q.Server = cut(q.Server, MaxQuestionText)
	if q.Options != nil {
		opts := make([]string, min(len(q.Options), MaxOptions))
		for i := range opts {
			opts[i] = cut(q.Options[i], MaxQuestionText)
		}
		q.Options = opts
	}
	return q
}

// TextLimit is the most of a server's words a question of kind k shows.
func TextLimit(k Kind) int {
	if k == Notice {
		return MaxNoticeText
	}
	return MaxQuestionText
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// Pick finds the option a person meant: its number in the list, its name,
// or its name in other upper and lower case when only one option has it. It
// returns the option's index.
func Pick(options []string, v string) (int, bool) {
	v = strings.TrimSpace(v)
	if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= len(options) {
		return n - 1, true
	}
	folded := -1
	for i, o := range options {
		if o == v {
			return i, true
		}
		if strings.EqualFold(o, v) {
			if folded >= 0 {
				folded = -2 // more than one: none is meant
			} else if folded == -1 {
				folded = i
			}
		}
	}
	if folded >= 0 {
		return folded, true
	}
	return -1, false
}
