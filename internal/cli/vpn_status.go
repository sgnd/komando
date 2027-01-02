package cli

import (
	"cmp"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// vpnDialCheck is how long `vpn status` waits for an address to answer.
const vpnDialCheck = 1500 * time.Millisecond

// vpnNow is the clock of `vpn status`; tests set it.
var vpnNow = time.Now

// vpnReachable reports, for the kinds komando does not run itself (socks
// and system), whether the VPN answers right now, and how that was seen.
func vpnReachable(v *store.Vpn) (up bool, detail string) {
	addr, what := "", ""
	switch v.Kind {
	case "socks":
		addr, what = v.Address, "SOCKS proxy "+v.Address
	case "proxy":
		if u, err := netx.ProxyURL(v.Address); err == nil {
			addr = u.Host
			if u.Port() == "" {
				addr += map[bool]string{true: ":443", false: ":80"}[u.Scheme == "https"]
			}
		}
		what = "HTTP proxy " + v.Address
	case "system":
		if v.Check == "" {
			return false, "no --check address to test"
		}
		addr, what = v.Check, v.Check
	default:
		return false, ""
	}
	c, err := net.DialTimeout("tcp", addr, vpnDialCheck)
	if err != nil {
		return false, what + " does not answer"
	}
	c.Close()
	return true, what + " answers"
}

type vpnStatusData struct {
	Vpns []vpnStatusRow `json:"vpns"`
	kind string         // a provider's status: its own add command when none is saved
}

func (d vpnStatusData) Text() string {
	if len(d.Vpns) == 0 {
		if d.kind != "" {
			return term.NoneYet(d.kind+" VPNs", "vpn "+d.kind+" add NAME")
		}
		return term.NoneYet("VPNs", "vpn KIND add NAME", "kinds in `komando vpn --help`")
	}
	rows := [][]string{}
	for _, r := range d.Vpns {
		rows = append(rows, []string{r.Name, r.Kind, term.YesCell(r.Up), ageCell(r.Since), usedByText(r.UsedBy), r.Detail})
	}
	return textTable([]string{"name", "kind", "up", "since", "used by", "detail"}, rows)
}

// vpnStatusRows builds the status of the VPNs; the address checks run
// at the same time, so the command stays quick.
func vpnStatusRows(st *store.State, vpns []*store.Vpn) []vpnStatusRow {
	rows := make([]vpnStatusRow, len(vpns))
	var wg sync.WaitGroup
	for i, v := range vpns {
		r := vpnStatusRow{Name: v.Name, Kind: v.Kind, MFA: v.MFA, NeedsLogin: needsPersonLogin(v), UsedBy: vpnUsers(st, v.Name)}
		if s := st.Sessions[v.Name]; s != nil && netx.SessionAlive(s) {
			r.Up, r.Since, r.LastUsed, r.Socks = true, s.StartedAt, s.LastUsed, s.Socks
			r.Detail = "session running"
			if v.Kind == "wireguard" {
				hf, _ := readHandshake(cmp.Or(s.SharedWith, v.Name))
				wgHealth(&r, hf, s.StartedAt, vpnNow())
			}
		} else if v.Kind == "socks" || v.Kind == "proxy" || v.Kind == "system" {
			rows[i] = r // before the check fills it, not after (a lost answer read "no")
			wg.Add(1)
			go func(i int, v *store.Vpn) {
				defer wg.Done()
				rows[i].Up, rows[i].Detail = vpnReachable(v)
			}(i, v)
			continue
		} else if v.Kind == "wireguard" {
			r.Detail = "connects for each command"
		} else {
			r.Detail = "not connected"
			if r.NeedsLogin {
				r.Detail = "not connected; a person logs in with `komando vpn " + v.Kind + " start " + v.Name + "`"
			}
			r.LastEnd, r.LastLog = lastSessionEnd(v.Name, oneOf(v.Kind, "l2tp", "ipsec", "ikev2"))
		}
		rows[i] = r
	}
	wg.Wait()
	return rows
}

// lastSessionEnd is why the VPN's last background session ended or did
// not start, as its log says ("ENDED ..." or "ERROR ..."), cleaned for output.
// With tail, it also returns the log's last lines (only for kinds whose
// logs komando writes itself and keeps free of secrets).
func lastSessionEnd(name string, tail bool) (string, []string) {
	dir, err := vpnDir()
	if err != nil {
		return "", nil
	}
	b, err := os.ReadFile(filepath.Join(dir, name+".log"))
	if err != nil {
		return "", nil
	}
	last := ""
	var lines []string
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if i := strings.Index(line, "ENDED "); i >= 0 && (i == 0 || line[i-1] == ' ') {
			last = line[i+len("ENDED "):]
			if i > 0 { // the time it ended
				last = strings.TrimSpace(line[:i]) + ": " + last
			}
		} else if strings.HasPrefix(line, "ERROR ") {
			last = strings.TrimPrefix(line, "ERROR ")
		}
		if len(line) > 300 {
			line = line[:300]
		}
		lines = append(lines, term.CleanText(line))
	}
	if len(last) > 300 {
		last = last[:300]
	}
	if !tail || last == "" {
		lines = nil
	} else if len(lines) > 15 {
		lines = lines[len(lines)-15:]
	}
	return term.CleanText(last), lines
}

// refWarnings checks, at add time, that the secret references a VPN uses
// can be read here; the cheap kinds only (external managers may prompt).
func refWarnings(refs ...string) []string {
	var w []string
	for _, ref := range refs {
		if ref == "" || !(strings.HasPrefix(ref, "credential:") || strings.HasPrefix(ref, "env:") || strings.HasPrefix(ref, "file:")) {
			continue
		}
		if _, err := vault.Resolve(ref); err != nil {
			w = append(w, ref+" cannot be read yet ("+err.Error()+"); "+netx.SecretHint(ref))
		}
	}
	return w
}

// socksTunnel finds the `komando tunnel` that serves a SOCKS address.
func socksTunnel(st *store.State, addr string) string {
	_, port, _ := net.SplitHostPort(addr)
	for _, t := range st.Tunnels {
		if t.Kind == "dynamic" && (t.Spec == addr || t.Spec == port || strings.HasSuffix(t.Spec, ":"+port)) {
			return t.ID
		}
	}
	return ""
}

// vpnEditFlags are vpn edit's flags.
type vpnEditFlags struct {
	check, address, service, user, passwordRef, notes, server, pskRef, localID, remoteID, portal, ca, authGroup string
	addGroups, rmGroups, addTags, rmTags, labels, unset                                                         []string
	mfa, legacyCrypto, allowPAP, protected                                                                      bool
}

func (e *vpnEditFlags) bind(c *cobra.Command) {
	f := c.Flags()
	f.StringVar(&e.check, "check", "", "host:port reachable only through this VPN")
	f.StringVar(&e.address, "proxy-address", "", "SOCKS: host:port of the proxy; proxy: host:port or http(s)://host:port")
	f.StringVar(&e.service, "service", "", "System VPN: its name in your computer's settings")
	f.StringVar(&e.server, "server", "", "L2TP, IPsec, IKEv2: the VPN server")
	f.StringVar(&e.portal, "portal", "", "GlobalProtect, Fortinet, AnyConnect, Pulse, F5: the VPN server or portal")
	f.StringVar(&e.ca, "ca", "", "IKEv2: the CA certificate (PEM) that signed the server's certificate; \"\" for a public one")
	f.StringVar(&e.pskRef, "psk-ref", "", "L2TP, IPsec, IKEv2: the pre-shared key (IPsec: the group password)")
	f.StringVar(&e.localID, "id", "", "IPsec: the group name; IKEv2: your identity")
	f.StringVar(&e.remoteID, "remote-id", "", "IKEv2: the server's identity")
	f.StringVar(&e.authGroup, "auth-group", "", "AnyConnect: the group to sign in to, when the server offers more than one")
	f.StringVar(&e.user, "user", "", "user name for the VPN login")
	f.StringVar(&e.passwordRef, "password-ref", "", "password as credential:NAME (saved with komando credential password add NAME)")
	f.BoolVar(&e.mfa, "mfa", false, "the login needs a person (MFA, SSO)")
	f.BoolVar(&e.legacyCrypto, "legacy-crypto", false, "L2TP, IPsec: also offer 3DES and DH groups 2 and 5, for old servers (weak; turning it on needs a person's yes)")
	f.BoolVar(&e.allowPAP, "allow-pap", false, "L2TP: let the server pick a login that does not prove it is the server: PAP, which hands it your password itself, CHAP-MD5 or none (turning it on needs a person's yes)")
	f.StringVar(&e.notes, "notes", "", "free-form notes")
	f.StringSliceVar(&e.addGroups, "add-group", nil, "put it in these groups (comma-separated)")
	f.StringSliceVar(&e.rmGroups, "rm-group", nil, "take it out of these groups")
	f.StringSliceVar(&e.addTags, "add-tag", nil, "add these tags (comma-separated)")
	f.StringSliceVar(&e.rmTags, "rm-tag", nil, "remove these tags")
	shortAlias(f, "group", "g", "add-group")
	shortAlias(f, "tag", "t", "add-tag")

}

// vpnOptIns sets --legacy-crypto and --allow-pap on v (vpn add and edit).
// They weaken the VPN's login, so turning one on needs a person's yes
// (guardSafety); turning it off does not.
func vpnOptIns(cl *call, v *store.Vpn, changed func(string) bool, legacy, pap bool) error {
	for _, flag := range []string{"allow-pap", "legacy-crypto"} {
		if changed(flag) && !vpnTakes(v.Kind, flag) {
			return out.Usage("--%s is not used by %s VPNs", flag, v.Kind)
		}
	}
	if changed("legacy-crypto") {
		if legacy && !v.LegacyCrypto {
			if err := guardSafety(cl, "allowing old, weak IKEv1 ciphers (3DES, DH groups 2 and 5) for VPN "+v.Name); err != nil {
				return err
			}
		}
		v.LegacyCrypto = legacy
	}
	if changed("allow-pap") {
		if pap && !v.AllowPAP {
			if err := guardSafety(cl, "letting VPN "+v.Name+" log in without the server's proof (PAP hands the server your password itself; CHAP-MD5 or no login prove nothing)"); err != nil {
				return err
			}
		}
		v.AllowPAP = pap
	}
	return nil
}

// usedByText is a USED BY cell that fits a table: "48 (app-01, app-02, +46)".
func usedByText(names []string) string {
	if len(names) <= 3 {
		return strings.Join(names, ",")
	}
	return fmt.Sprintf("%d (%s, %s, +%d)", len(names), names[0], names[1], len(names)-2)
}

// vpnUpPlan is what vpn KIND start --dry-run prints. A VPN that needs a person,
// with nobody at the terminal, would not connect: VPN_LOGIN_REQUIRED goes
// to meta.would_be_blocked.
func vpnUpPlan(cl *call, v *store.Vpn, viaApp bool) map[string]any {
	res := map[string]any{"vpn": v.Name, "kind": v.Kind, "would_connect": true}
	if (netx.Kinds[v.Kind].Session || v.Kind == "wireguard") && needsPersonLogin(v) && !cl.interactive() && !viaApp {
		res["would_connect"] = false
		cl.out.WouldBlock(toErr(loginRequiredBecause(v, "no_terminal")))
	}
	return res
}

// needsPersonLogin: connecting v needs a person to log in, so startSession
// refuses it with VPN_LOGIN_REQUIRED when nobody is at the terminal.
func needsPersonLogin(v *store.Vpn) bool {
	if v.MFA {
		return true
	}
	ownClient := v.Kind == "openvpn" || oneOf(v.Kind, "l2tp", "ipsec", "ikev2")
	return ownClient && v.KeyRef == "" && v.User != ""
}

// sessionReusable: s runs and its SOCKS port is its own (netx.SocksHeld).
// A session whose ocproxy is gone is stopped so a new one starts (C131);
// an error when komando cannot stop it.
func sessionReusable(v *store.Vpn, s *store.VpnSession) (bool, error) {
	if s == nil || !netx.SessionAlive(s) {
		return false, nil
	}
	if netx.SocksHeld(s) {
		return true, nil
	}
	if err := netx.StopSession(s); err != nil {
		return false, netx.Down(v, fmt.Errorf("the session's SOCKS port is no longer its own and komando cannot stop it: %v", err))
	}
	return false, nil
}

// ocproxyUp waits for the ocproxy openconnect started to open the SOCKS
// port, and checks that the listener there is that ocproxy; otherwise it
// stops openconnect.
func ocproxyUp(v *store.Vpn, s *store.VpnSession) error {
	s.ProcStart = netx.ProcessStart(s.PID) // so StopSession knows the process
	if !waitFor(10*time.Second, func() bool { return listening(s.Socks) }) {
		netx.StopSession(s)
		return netx.Down(v, fmt.Errorf("ocproxy did not open its SOCKS port"))
	}
	if !netx.SocksHeld(s) {
		netx.StopSession(s)
		return netx.Down(v, fmt.Errorf("another program listens on ocproxy's SOCKS port"))
	}
	return nil
}
