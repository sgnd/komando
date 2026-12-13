package sslvpn

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/loginq"
)

// The questions a Pulse login asks a person: which realm or region, and
// whether they accept the sign-in notice. How they are shown (the numbered
// list, [y/N]) is the caller's: it gets a choice with its options, or a
// notice, and answers with one of the options or Accept.

// choose picks one of the server's choices: the only one, or a person's.
// The person answers with one of the options exactly; the one who shows the
// question takes the number or the name and asks again when it is none of
// them. An empty choice means the server takes free text.
func (s *pulseSession) choose(what string, options []string) (string, error) {
	if len(options) == 1 && options[0] != "" {
		return options[0], nil
	}
	if options[0] == "" {
		v, err := s.o.ask(loginq.Question{Kind: loginq.Text, Label: what})
		return strings.TrimSpace(v), err
	}
	v, err := s.o.ask(loginq.Question{Kind: loginq.Choice, Label: what, Options: options})
	if err != nil {
		return "", err
	}
	if !slices.Contains(options, v) {
		return "", &LoginError{Msg: fmt.Sprintf("%q is not one of the VPN's choices (%s)", strings.TrimSpace(v), strings.Join(options, ", "))}
	}
	return v, nil
}

// banner: a sign-in notice the server wants acknowledged; a person reads it.
func (s *pulseSession) banner(text string) ([]byte, error) {
	v, err := s.o.ask(loginq.Question{Kind: loginq.Notice, Text: strings.TrimSpace(text)})
	if err != nil {
		return nil, err
	}
	if v != loginq.Accept {
		return nil, &LoginError{Msg: "the sign-in notice was not accepted"}
	}
	return jnpAVP(nil, avpBannerOK, binary.BigEndian.AppendUint32(nil, 1)), nil
}
