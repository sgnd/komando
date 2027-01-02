package sshx

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// CheckRoute reports what would stop the way to h before its first
// connection: the --via paths of its jump hosts are followed too, so a
// path that only breaks inside one of them is found while it is saved.
// It reads the inventory only; nothing is dialed.
func CheckRoute(st *store.State, h *store.Host) error {
	vpn, hops, err := Route(st, h)
	if err != nil {
		return err
	}
	for i, hop := range hops {
		switch {
		case hop.WinRM() && i < len(hops)-1:
			return carriesNothing(hop)
		case hop.ProxyCommand != "" && !hop.WinRM() && (vpn != nil || i > 0):
			return proxyNotFirst(hop)
		}
	}
	return nil
}

func carriesNothing(hop *store.Host) error {
	return out.Errf(out.ExitUsage, "NOT_SUPPORTED", "take "+hop.Name+" out of the --via path: only SSH servers carry other connections",
		"%s is reached over WinRM, which cannot carry other connections", hop.Name)
}

func proxyNotFirst(hop *store.Host) error {
	return out.Errf(out.ExitUsage, "PROXY_NOT_FIRST", "a proxy command can only start a path; put that server first in --via",
		"%s has a proxy command but is reached through another hop", hop.Name)
}

// pastVPNHint adds to a VPN_DOWN error that the first server behind the VPN
// has a public address, which may answer without the VPN, and the edit that
// takes the VPN off the saved path. Any other error passes unchanged.
func pastVPNHint(st *store.State, h *store.Host, err error) error {
	var oe *out.Error
	if !errors.As(err, &oe) || oe.Code != "VPN_DOWN" {
		return err
	}
	vpn, hops, rerr := Route(st, h)
	if rerr != nil || vpn == nil || !publicAddress(hops[0].Address) {
		return err
	}
	e := *oe
	e.Hint += "; " + hops[0].Name + " has a public address (" + hops[0].Address + "): if it also answers without the VPN, take " + vpn.Name + " off the --via path"
	for _, hop := range hops {
		steps := inventory.ViaChain(hop.Via)
		if len(steps) == 0 || steps[0] != vpn.Name {
			continue
		}
		// a conn's path, or --via on this command, is not what the server saved
		if saved := st.Hosts[hop.Name]; saved == nil || saved.Via != hop.Via {
			break
		}
		provider, change := "ssh", "--unset via"
		if hop.WinRM() {
			provider = "winrm"
		}
		if len(steps) > 1 {
			change = "--via " + strings.Join(steps[1:], ",")
		}
		e.Hint += " with `komando host " + provider + " edit " + hop.Name + " " + change + "`"
		break
	}
	return &e
}

// sharedRange is 100.64.0.0/10, which carriers and Tailscale use inside
// their own networks.
var sharedRange = netip.MustParsePrefix("100.64.0.0/10")

// publicAddress reports whether addr is an IP address of the internet. A
// name is not looked up: its answer may depend on the VPN that is down.
func publicAddress(addr string) bool {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedRange.Contains(ip)
}
