package sslvpn

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sgnd/komando/internal/loginq"
)

// AnyConnect speaks the Cisco AnyConnect protocol (as ocserv and Cisco ASA
// serve it): XML "aggregate auth" to log in, then CSTP frames over TLS,
// and DTLS over UDP where the server offers it (anyconnect_dtls.go).

const acUserAgent = "AnyConnect Linux_64 4.10.07061"

type acForm struct {
	XMLName xml.Name `xml:"config-auth"`
	Type    string   `xml:"type,attr"`
	Opaque  *struct {
		Inner []byte `xml:",innerxml"`
	} `xml:"opaque"`
	Auth struct {
		Error *struct {
			Text string `xml:",chardata"`
		} `xml:"error"`
		Form struct {
			Action  string     `xml:"action,attr"`
			Inputs  []acInput  `xml:"input"`
			Selects []acSelect `xml:"select"`
		} `xml:"form"`
	} `xml:"auth"`
	SessionToken string `xml:"session-token"`
}

// acInput is a field of a login form.
type acInput struct {
	Type  string `xml:"type,attr"`
	Name  string `xml:"name,attr"`
	Label string `xml:"label,attr"`
	Value string `xml:"value,attr"`
}

// acSelect is a list a login form offers, such as the group to sign in to
// (group_list): each option's value goes back to the server, its text is
// what a person reads.
type acSelect struct {
	Name    string `xml:"name,attr"`
	Label   string `xml:"label,attr"`
	Options []struct {
		Value string `xml:"value,attr"`
		Text  string `xml:",chardata"`
	} `xml:"option"`
}

// acGroupList is the name of the select that lists the groups to sign in to.
const acGroupList = "group_list"

// acChoose picks the option of a form's list: for the group list with a
// saved group (o.Group), that group, also when the list has one option
// only; otherwise the only option, or the one a person chooses. With nobody
// to ask it is ErrNeedsPerson, of kind Choice: komando never takes the
// first group silently.
func acChoose(o Options, s acSelect) (string, error) {
	if len(s.Options) == 0 {
		return "", nil
	}
	names := make([]string, len(s.Options))
	for i, opt := range s.Options {
		names[i] = cmp.Or(strings.TrimSpace(opt.Text), opt.Value)
	}
	group := strings.EqualFold(s.Name, acGroupList)
	if group && o.Group != "" {
		return acSavedGroup(o.Group, s, names)
	}
	if len(s.Options) == 1 {
		return s.Options[0].Value, nil
	}
	q := loginq.Question{Kind: loginq.Choice, Text: s.Label, Options: names}
	if group {
		q.Label = "Group"
	}
	v, err := o.ask(q)
	if err != nil {
		return "", err
	}
	for i, n := range names {
		if n == v {
			return s.Options[i].Value, nil
		}
	}
	return "", &LoginError{Msg: fmt.Sprintf("%q is not one of the VPN's choices (%s)", strings.TrimSpace(v), strings.Join(names, ", "))}
}

// acSavedGroup finds the saved group in the group list: by an option's
// value first, then by the text a person reads, which must name one option
// only (a server cannot put an option whose text is the saved value ahead
// of the real one). A saved group the list does not hold ends the login;
// the message does not repeat the server's words.
func acSavedGroup(saved string, s acSelect, names []string) (string, error) {
	for _, opt := range s.Options {
		if opt.Value == saved {
			return opt.Value, nil
		}
	}
	found := -1
	for i, n := range names {
		if n != saved {
			continue
		}
		if found >= 0 {
			return "", &LoginError{Msg: "the VPN lists the saved group (--auth-group) under more than one value, so komando cannot tell which is meant; save the group's value instead"}
		}
		found = i
	}
	if found < 0 {
		return "", &LoginError{Msg: "the VPN does not offer the saved group (--auth-group); clear it with --unset auth-group and choose a group at `komando vpn anyconnect start`"}
	}
	return s.Options[found].Value, nil
}

// acLists is the answer to each list of a form (acChoose), as the fields
// of an auth-reply.
func acLists(o Options, sels []acSelect) (string, error) {
	var b strings.Builder
	for _, sel := range sels {
		v, err := acChoose(o, sel)
		if err != nil {
			return "", err
		}
		b.WriteString("<" + sel.Name + ">" + xmlEscape(v) + "</" + sel.Name + ">")
	}
	return b.String(), nil
}

func acXML(typ string, inner string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="` + typ + `" aggregate-auth-version="2">
<version who="vpn">v9.0</version>
<device-id>linux-64</device-id>
` + inner + `
</config-auth>`)
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// AnyConnectLogin logs in (asking o.Prompt for what a person must answer)
// and returns the session cookie the tunnel needs.
func AnyConnectLogin(ctx context.Context, o Options) (string, error) {
	o = o.withHeld()
	u, err := portalURL(o.Portal)
	if err != nil {
		return "", err
	}
	portal := *u
	hc, err := httpClient(o, u.Hostname())
	if err != nil {
		return "", err
	}
	post := func(body []byte) (*acForm, *http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("User-Agent", acUserAgent)
		req.Header.Set("X-Transcend-Version", "1")
		req.Header.Set("X-Aggregate-Auth", "1")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := hc.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			return nil, resp, fmt.Errorf("the portal answered %s", resp.Status)
		}
		var f acForm
		if err := xml.Unmarshal(b, &f); err != nil {
			return nil, resp, fmt.Errorf("the portal did not answer like AnyConnect: %w", err)
		}
		return &f, resp, nil
	}
	f, _, err := post(acXML("init", "<group-access>"+xmlEscape(u.String())+"</group-access>"))
	if err != nil {
		return "", err
	}
	usedPassword := false
	sent := map[string]bool{} // password fields already answered
	for round := 0; round < 8; round++ {
		switch f.Type {
		case "complete":
			return acCookie(hc, u, f.SessionToken)
		case "auth-request":
		default:
			return "", fmt.Errorf("unexpected AnyConnect answer %q", f.Type)
		}
		if f.Auth.Error != nil && strings.TrimSpace(f.Auth.Error.Text) != "" {
			return "", &LoginError{Msg: "the VPN refused the login: " + strings.TrimSpace(f.Auth.Error.Text)}
		}
		if f.Auth.Form.Action != "" {
			a, err := u.Parse(f.Auth.Form.Action)
			if err != nil {
				return "", fmt.Errorf("the portal's login form sends to an address komando cannot use: %q", f.Auth.Form.Action)
			}
			// the login (with the stored password) goes only to the portal
			// itself, over https
			if !samePortal(portal, a) {
				return "", fmt.Errorf("the portal asked komando to send the login to %s://%s; komando only sends it to https://%s", a.Scheme, a.Host, portal.Host)
			}
			u = a
		}
		lists, err := acLists(o, f.Auth.Form.Selects) // the group is chosen before any code is asked
		if err != nil {
			return "", err
		}
		var fields strings.Builder
		for _, in := range f.Auth.Form.Inputs {
			v := in.Value
			switch {
			case in.Type == "submit" || in.Type == "hidden" && in.Name == "":
				continue
			case strings.EqualFold(in.Name, "username"):
				v = o.User
			case in.Type == "password" && sent[in.Name]:
				// the same field again: the answer was wrong
				return "", &LoginError{Msg: "the VPN refused the login (it asks for " + cmp.Or(in.Label, in.Name) + " again)"}
			case in.Type == "password" && !usedPassword:
				v, usedPassword = o.Password, true
			case in.Type == "password" || in.Type == "text":
				// a field after the password is the second factor: the type of the
				// field says whether it is hidden, never the words of its label
				if v, err = o.ask(acQuestion(in)); err != nil {
					return "", err
				}
			}
			if in.Type == "password" {
				sent[in.Name] = true
			}
			fields.WriteString("<" + in.Name + ">" + xmlEscape(v) + "</" + in.Name + ">")
		}
		fields.WriteString(lists)
		opaque := ""
		if f.Opaque != nil {
			opaque = "<opaque is-for=\"sg\">" + string(f.Opaque.Inner) + "</opaque>"
		}
		f, _, err = post(acXML("auth-reply", opaque+"<auth>"+fields.String()+"</auth>"))
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("the AnyConnect login did not finish")
}

// samePortal reports whether a is the portal p over https (same host and
// port; 443 when none is given).
func samePortal(p url.URL, a *url.URL) bool {
	port := func(u *url.URL) string {
		if u.Port() == "" {
			return "443"
		}
		return u.Port()
	}
	return a.Scheme == "https" && strings.EqualFold(a.Hostname(), p.Hostname()) && port(a) == port(&p)
}

type acTun struct {
	base
	c    *tls.Conn
	wmu  sync.Mutex
	dpd  time.Duration
	last time.Time
	lmu  sync.Mutex
	udp  atomic.Pointer[acDTLS] // the DTLS channel while it works
}

// CSTP frame: "STF" 0x01, length (2), type, 0
const (
	cstpData       = 0x00
	cstpDPDReq     = 0x03
	cstpDPDResp    = 0x04
	cstpDisconnect = 0x05
	cstpKeepalive  = 0x07
	cstpCompressed = 0x08
	cstpTerminate  = 0x09
)

func acCookie(hc *http.Client, u *url.URL, token string) (string, error) {
	cookie := token
	for _, ck := range hc.Jar.Cookies(u) {
		if ck.Name == "webvpn" {
			cookie = ck.Value
		}
	}
	if cookie == "" {
		return "", errors.New("the portal gave no session cookie")
	}
	return cookie, nil
}

// AnyConnectTunnel opens the CSTP tunnel with a session cookie.
func AnyConnectTunnel(ctx context.Context, o Options, cookie string) (Tunnel, error) {
	u, err := portalURL(o.Portal)
	if err != nil {
		return nil, err
	}
	keys := &tlsKeys{}
	c, err := dialTLSWith(ctx, o, u, keys)
	if err != nil {
		return nil, err
	}
	req := "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: " + u.Host + "\r\nUser-Agent: " + acUserAgent +
		"\r\nCookie: webvpn=" + cookie + "\r\nX-CSTP-Version: 1\r\nX-CSTP-Hostname: komando\r\nX-CSTP-Address-Type: IPv6,IPv4" +
		"\r\nX-CSTP-MTU: 1399\r\nX-CSTP-Base-MTU: 1500\r\nX-CSTP-Accept-Encoding: identity" + dtlsHeaders() + "\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("tunnel: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		c.Close()
		return nil, fmt.Errorf("the VPN refused the tunnel: %s", resp.Status)
	}
	t := &acTun{base: newBase(), c: c, last: time.Now()}
	h := resp.Header
	for _, a := range h.Values("X-CSTP-Address") {
		if ip, err := netip.ParseAddr(a); err == nil {
			t.addrs = append(t.addrs, ip)
		}
	}
	for _, a := range h.Values("X-CSTP-Address-IP6") {
		if p, err := netip.ParsePrefix(a); err == nil {
			t.addrs = append(t.addrs, p.Addr())
		}
	}
	for _, d := range h.Values("X-CSTP-DNS") {
		if ip, err := netip.ParseAddr(d); err == nil {
			t.dns = append(t.dns, ip)
		}
	}
	if n, err := strconv.Atoi(h.Get("X-CSTP-MTU")); err == nil && n > 576 {
		t.mtu = n
	}
	t.dpd = 30 * time.Second
	if d, ok := seconds(h.Get("X-CSTP-DPD"), 3600); ok {
		t.dpd = d
	}
	if len(t.addrs) == 0 {
		c.Close()
		return nil, errors.New("the VPN gave no address (X-CSTP-Address)")
	}
	addr, appID, dtlsDPD, useDTLS := dtlsOffer(h, u)
	if useDTLS && o.Dial == nil { // UDP goes direct; a tunnel through a jump host stays on TLS
		if n, err := strconv.Atoi(h.Get("X-DTLS-MTU")); err == nil && n > 576 && n < t.mtu {
			t.mtu = n // packets must fit either way
		}
	}
	t.closeFn = func() { c.Close() }
	go t.read(br)
	go t.keepalive()
	if useDTLS && o.Dial == nil {
		go t.startDTLS(c, keys, addr, appID, dtlsDPD, dtlsTimeout)
	}
	return t, nil
}

func (t *acTun) frame(typ byte, payload []byte) error {
	b := make([]byte, 8+len(payload))
	copy(b, "STF\x01")
	binary.BigEndian.PutUint16(b[4:], uint16(len(payload)))
	b[6] = typ
	copy(b[8:], payload)
	t.wmu.Lock()
	defer t.wmu.Unlock()
	_, err := t.c.Write(b)
	return err
}

func (t *acTun) WritePacket(p []byte) error {
	if d := t.udp.Load(); d != nil && d.send(cstpData, p) == nil {
		return nil
	}
	return t.frame(cstpData, p)
}

func (t *acTun) Close() error { t.end(net.ErrClosed); return nil }

func (t *acTun) read(br *bufio.Reader) {
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(br, hdr); err != nil {
			t.end(fmt.Errorf("connection to the VPN lost: %w", err))
			return
		}
		if string(hdr[:4]) != "STF\x01" {
			t.end(errors.New("the VPN sent a broken frame"))
			return
		}
		p := make([]byte, binary.BigEndian.Uint16(hdr[4:]))
		if _, err := io.ReadFull(br, p); err != nil {
			t.end(err)
			return
		}
		t.lmu.Lock()
		t.last = time.Now()
		t.lmu.Unlock()
		switch hdr[6] {
		case cstpData:
			t.deliver(p)
		case cstpDPDReq:
			t.frame(cstpDPDResp, nil)
		case cstpDisconnect, cstpTerminate:
			t.end(errors.New("the VPN ended the session"))
			return
		case cstpCompressed:
			t.end(errors.New("the VPN sent a compressed packet, which komando refuses"))
			return
		}
	}
}

func (t *acTun) keepalive() {
	tick := time.NewTicker(t.dpd)
	defer tick.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-tick.C:
		}
		t.lmu.Lock()
		idle := time.Since(t.last)
		t.lmu.Unlock()
		if idle > 3*t.dpd {
			t.end(errors.New("the VPN stopped answering (dead peer detection)"))
			return
		}
		t.frame(cstpDPDReq, nil)
	}
}

// fieldKind is the kind of question a form field asks, from its type: komando
// cannot tell a code in a text field, or in a second password field, from any
// other answer, and does not pretend to.
func fieldKind(typ string) loginq.Kind {
	if typ == "password" {
		return loginq.Password
	}
	return loginq.Text
}

// acQuestion is the question of a form's field after the password: the
// field's type says the kind and whether it is hidden, and a password
// field's name whether it asks for a new secret; the label is the
// server's words.
func acQuestion(in acInput) loginq.Question {
	q := loginq.Question{Kind: fieldKind(in.Type), Text: cmp.Or(in.Label, in.Name), Hidden: in.Type == "password"}
	if in.Type == "password" {
		q.NewSecret = acNewSecret(in.Name)
	}
	return q
}

// acNewSecret is what a password field of that name asks to set, or "":
// loginq.NewPIN for a token's new PIN or new secondary password (new_pin,
// verify_pin, new_secondary_password ...), loginq.NewPassword for a new
// password or its confirmation (an expired one being changed:
// new_password, verify_password, confirm-password ...). Only the field's
// name is read, never its label.
func acNewSecret(name string) string {
	n := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(name))
	if !strings.HasPrefix(n, "new") && !strings.HasPrefix(n, "verify") && !strings.HasPrefix(n, "confirm") {
		return ""
	}
	switch {
	case strings.Contains(n, "pin") || strings.Contains(n, "secondary"):
		return loginq.NewPIN
	case strings.Contains(n, "pass"):
		return loginq.NewPassword
	}
	return ""
}
