package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// Session status lines tell a person at the terminal where they are typing
// (docs/features/commands.md). They go to stderr, only when a person is
// at the terminal, so agents, pipes and JSON output see nothing new.

// statusLine is one line: komando: WHAT on TARGET (DETAIL) via ROUTE · PROTECTED (TAIL)
type statusLine struct {
	What, Target, Detail string
	Route                []string // VPN first, then bastions; nil when direct
	Protected            bool
	Tail                 string // e.g. "Ctrl-C stops"
}

func (s statusLine) format(color bool) string {
	var b strings.Builder
	b.WriteString("komando: " + term.CleanText(s.What) + " on " + term.CleanText(s.Target))
	if s.Detail != "" {
		b.WriteString(" (" + term.CleanText(s.Detail) + ")")
	}
	if len(s.Route) > 0 {
		parts := make([]string, len(s.Route))
		for i, r := range s.Route {
			parts[i] = term.CleanText(r)
		}
		b.WriteString(" via " + strings.Join(parts, " → "))
	}
	if s.Protected {
		if color {
			b.WriteString(" · \x1b[1;31mPROTECTED\x1b[0m")
		} else {
			b.WriteString(" · PROTECTED")
		}
	}
	if s.Tail != "" {
		b.WriteString(" (" + term.CleanText(s.Tail) + ")")
	}
	return b.String()
}

// showStatus prints the line for a person at the terminal, and nothing for
// agents and scripts.
func showStatus(cl *call, s statusLine) {
	if cl.interactive() {
		fmt.Fprintln(cl.out.Err, out.Marks(s.format(colorOK(cl))))
	}
}

// noticef prints one komando: line for a person at the terminal.
func noticef(cl *call, format string, args ...any) {
	if cl.interactive() {
		fmt.Fprintln(cl.out.Err, "komando: "+term.CleanText(fmt.Sprintf(format, args...)))
	}
}

// exitLine is the line after an interactive session: how it ended and how
// long it took. lost is a connection that ended without an exit status.
func exitLine(target string, code int, lost bool, took time.Duration) string {
	d := humanAge(took)
	if lost {
		return "komando: connection to " + term.CleanText(target) + " lost after " + d
	}
	return fmt.Sprintf("komando: left %s (exit %d, %s)", term.CleanText(target), code, d)
}

func showExit(cl *call, target string, code int, lost bool, took time.Duration) {
	if cl.interactive() {
		fmt.Fprintln(cl.out.Err, exitLine(target, code, lost, took))
	}
}

// colorOK: stderr is a terminal that reads escape sequences (term.VTOK) and
// the person did not turn color off (NO_COLOR, TERM=dumb). Color only ever adds to a word: PROTECTED is
// bold red and still says PROTECTED without color. Bold red reads on light
// and dark terminals; yellow and dim do not, so they are not used here.
var colorOK = func(cl *call) bool {
	return term.VTOK && cl.getenv("NO_COLOR") == "" && cl.getenv("TERM") != "dumb" && isTerminal(cl.out.Err)
}

// routeStep is one step on the way to a server or a conn: a VPN (only as
// the first step) or a server it goes through.
type routeStep struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // vpn or host
}

// hostWay is the whole way to h, in order and without h itself: the --via
// paths of its jump hosts are followed too. It reads the inventory only;
// nil for a direct server and for a path that cannot be used.
func hostWay(st *store.State, h *store.Host) []routeStep {
	vpn, hops, err := sshx.Route(st, h)
	if err != nil {
		return nil
	}
	var way []routeStep
	if vpn != nil {
		way = append(way, routeStep{vpn.Name, "vpn"})
	}
	for _, hop := range hops[:len(hops)-1] {
		way = append(way, routeStep{hop.Name, "host"})
	}
	return way
}

// viaWay is hostWay for what is reached through via, a conn's --via path:
// the server it ends with is on the way too.
func viaWay(st *store.State, via string) []routeStep {
	if via == "" {
		return nil
	}
	h, vpn, err := resolveVia(st, via)
	switch {
	case err != nil:
		return nil
	case vpn != nil:
		return []routeStep{{vpn.Name, "vpn"}}
	}
	way := hostWay(st, h)
	if way == nil && h.Via != "" {
		return nil // a path that cannot be used
	}
	return append(way, routeStep{h.Name, "host"})
}

// tunnelWay is the way a tunnel takes: through via, or to server h.
func tunnelWay(st *store.State, h *store.Host, via string) []routeStep {
	if via != "" {
		return viaWay(st, via)
	}
	return hostWay(st, h)
}

// withRoute adds the way there to the answer of a dry run.
func withRoute(answer map[string]any, way []routeStep) map[string]any {
	if len(way) > 0 {
		answer["route"] = way
	}
	return answer
}

// hostRoute is the way to h for a status line: "vpn NAME" first, then the
// bastions. A broken path shows as written; connecting reports the real
// error.
func hostRoute(st *store.State, h *store.Host) []string {
	way := hostWay(st, h)
	if way == nil {
		return inventory.ViaChain(h.Via)
	}
	r := make([]string, len(way))
	for i, step := range way {
		if r[i] = step.Name; step.Kind == "vpn" {
			r[i] = "vpn " + step.Name
		}
	}
	return r
}

// connRoute is hostRoute for a conn's --via path.
func connRoute(st *store.State, c *store.Conn) []string {
	if c.Via == "" {
		return nil
	}
	h, vpn, err := resolveVia(st, c.Via)
	switch {
	case err != nil:
		return inventory.ViaChain(c.Via)
	case vpn != nil:
		return []string{"vpn " + vpn.Name}
	}
	return append(hostRoute(st, h), h.Name)
}
