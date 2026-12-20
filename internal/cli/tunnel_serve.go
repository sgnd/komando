package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os/exec"

	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/store"
)

// tunnelServeProcess is the background process of tunnel start for tunnel
// id: the host key policy this command checked, and the passwords typed
// for the login-ask servers on the way on its input (never in its
// arguments or environment). startTunnelServe starts it.
func tunnelServeProcess(cl *call, self, id string, logins map[string]string) *exec.Cmd {
	pargs := []string{"tunnel", "serve", id}
	if cl.flags.hostKeyPolicy != "" {
		pargs = append(pargs, "--host-key-policy", cl.flags.hostKeyPolicy)
		if what, _ := hostKeyFlagWhat(cl); what != "" {
			pargs = append(pargs, "--yes") // checked by this command already
		}
	}
	if len(logins) > 0 {
		pargs = append(pargs, loginsStdinFlag)
	}
	p := tunnelServeCommand(self, pargs)
	p.Stdin = nil
	if len(logins) > 0 {
		p.Stdin = loginsInput(logins)
	}
	return p
}

// serveFail is how tunnel serve says why it stops: one ERROR line, which
// tunnel start reads from its log.
func serveFail(cl *call, err error) error {
	e := toErr(err)
	b, _ := json.Marshal(serveErr{Code: e.Code, Message: e.Message, Hint: e.Hint, Exit: e.Exit, Details: e.Details, Final: e.Final})
	fmt.Fprintf(cl.out.W, "ERROR %s\n", b)
	return exitCode(1)
}

// openTunnelRoute opens VPN vpn for the tunnel cm serves (client: a client's
// proxy, -D) and sets cm's dialers. A session an older komando started is
// refused and left running: before the route is opened, and again for the
// session Open used, which an older komando may have started since. Close the
// closer when done.
func openTunnelRoute(cm *connMgr, vpn *store.Vpn, client bool) (io.Closer, error) {
	if err := netx.SessionTooOld(vpn, client); err != nil {
		return nil, err
	}
	d, closer, err := openRoute(cm.ctx, vpn, sshOpts(cm.cl, cm.st).ConnectTimeout)
	if err != nil {
		return nil, err
	}
	if err := netx.RouteTooOld(vpn, closer, client); err != nil {
		closer.Close()
		return nil, err
	}
	cm.vpnDial, cm.proxy.vpnClient = guardedRoute(vpn, d, closer)
	return closer, nil
}
