package netx

import (
	"net"
	"strconv"

	"github.com/sgnd/komando/internal/store"
)

// SocksHeld reports whether an openconnect session's SOCKS port is still
// served by the ocproxy the session started: a process openconnect
// started (directly, or through the shell that runs its --script) listens
// on it. When ocproxy has died, another program may have taken the port;
// it must not get the login or the targets, so the session counts as down.
// Sessions of komando's own clients serve their port themselves, and on a
// system that does not tell who listens on a port this check is skipped.
func SocksHeld(s *store.VpnSession) bool {
	if s.Exe != "openconnect" || s.Socks == "" || !listenersKnown {
		return true
	}
	return socksHeldBy(s.PID, s.Socks)
}

// socksHeldBy: a child or grandchild of session listens on addr's port.
// While it holds the port no other process can listen there (ocproxy does
// not share its port).
func socksHeldBy(session int, addr string) bool {
	_, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port <= 0 || port > 65535 || session <= 1 {
		return false
	}
	for _, c := range childPIDs(session) {
		if listensOn(c, port) {
			return true
		}
		for _, g := range childPIDs(c) {
			if listensOn(g, port) {
				return true
			}
		}
	}
	return false
}
