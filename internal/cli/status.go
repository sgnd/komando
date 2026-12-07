package cli

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/cloud"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/version"
)

// komando status lists what komando left running: VPN sessions and tunnels
// on this computer, and the exec sessions it started on servers. It contacts
// nothing (docs/features/commands.md): VPN sessions and tunnels are checked
// here, and exec sessions are only listed, because whether one still runs is
// known on its server (`host ssh exec TARGET --attach ID` reads it).

type runningVpn struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	Since    time.Time `json:"since"`
	LastUsed time.Time `json:"last_used"`
	ClosesAt time.Time `json:"closes_at,omitzero"` // if nothing uses it before then (vpn_idle)
	UsedBy   []string  `json:"used_by,omitempty"`
}

// runningLogin is a server login kept by `komando test TARGET`.
type runningLogin struct {
	Host  string    `json:"host"`
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
}

type runningData struct {
	Vpns   []runningVpn   `json:"vpns"`
	Logins []runningLogin `json:"logins"`
	// AWS IAM Identity Center logins saved in ~/.aws/sso/cache
	AWSLogins    []cloud.AWSLogin     `json:"aws_logins"`
	Tunnels      []tunnelRow          `json:"tunnels"`
	ExecSessions []*store.ExecSession `json:"exec_sessions"`
}

// statusChanged is the answer of `komando status --changed`.
type statusChanged struct {
	Stamp string `json:"stamp"`
}

// Text is the stamp alone on its line, for a script.
func (s statusChanged) Text() string { return s.Stamp + "\n" }

func statusCmd() *cobra.Command {
	var short, changed bool
	c := &cobra.Command{
		Use:   "status",
		Short: "What komando left running: VPNs, logins, tunnels, exec sessions",
		Long: `Lists what still runs after the command that started it ended: VPN
sessions (from vpn KIND start, or started by a command), server logins kept by
` + "`komando test TARGET`" + `, AWS IAM Identity Center (SSO) logins of the profiles in
~/.aws/config and when they end, tunnels, and the exec sessions started on servers. Nothing is contacted, so it is quick and works offline.
An exec session is listed until ` + "`komando host ssh exec TARGET --attach ID --remove`" + `
(or a read to its end by the one who started it) removes it; whether it still
runs is known on its server: ` + "`komando host ssh exec TARGET --attach ID`" + ` reads it.

--short prints one line for your shell prompt: "vpn:1 tun:2" when one VPN
is up and two tunnels run, nothing when nothing runs. It reads only the
process numbers komando keeps beside its sealed store (no names, no key),
prints no JSON and never fails, so it is safe to run on every prompt.

zsh (also with oh-my-zsh), in ~/.zshrc:
  setopt PROMPT_SUBST
  RPROMPT='$(komando status --short)'

bash, in ~/.bashrc:
  PS1='$(p=$(komando status --short); [ -n "$p" ] && echo "[$p] ")'"$PS1"

starship, in ~/.config/starship.toml:
  [custom.komando]
  command = "komando status --short"
  when = true

--changed prints a stamp that moves when komando's records or what runs may
have changed, for an app that reads again only after a change. It is worked
out from the files alone: it never opens the store, so it asks for no key
or passphrase and is cheap to run often. The same stamp means the records
most likely did not change; it is a hint for redrawing, not a check, and it
does not see a VPN or tunnel process that ended on its own.`,
		Example: `  komando status
  komando status -o json
  komando status --short   # prints for example vpn:2 tun:1, or nothing
  komando status --changed -o json`,
		Args: cobra.NoArgs,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if err := notPrepared(cmd); err != nil {
				return err // the root's hook, which checks it, may be skipped below
			}
			if short && changed {
				return out.Usage("--changed and --short answer different questions: give one of them")
			}
			if short {
				// not the root's checks: they close idle VPNs and check
				// the audit log, which is work and writes on every prompt.
				// The command still runs on its own gate.
				callOf(cmd).startGate(cmd)
				return nil
			}
			return cmd.Root().PersistentPreRunE(cmd, args)
		},
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			if short {
				fmt.Fprint(cl.out.W, promptText(time.Now()))
				return nil
			}
			if changed {
				s, err := store.ChangeStamp(version.Version)
				if err != nil {
					return out.Errf(out.ExitError, "FILE_ERROR", "check that komando's data folder can be read (`komando doctor` checks it)", "%v", err)
				}
				cl.out.Print("status", statusChanged{Stamp: s}, nil)
				return nil
			}
			st, err := loadState()
			if err != nil {
				return err
			}
			cl.out.Print("status", runningStatus(cl, st), nil)
			return nil
		}),
	}
	c.Flags().BoolVar(&short, "short", false, "one line for your shell prompt, like vpn:1 tun:2 (no JSON, never fails)")
	c.Flags().BoolVar(&changed, "changed", false, "a stamp that moves when the records or what runs may have changed (opens no store)")
	return c
}

// opensNoStore is `status --changed`, which answers from the files alone
// (store.ChangeStamp) and is cheap to run often, and `version`, which
// prints its version, home and the cached newest release: no vault for the
// hide list (their output holds no secret) and no closing of idle VPNs,
// both of which open the store.
func opensNoStore(cmd *cobra.Command) bool {
	switch commandName(cmd) {
	case "version", "newest-check":
		return true
	case "status":
	default:
		return false
	}
	f := cmd.Flags().Lookup("changed")
	return f != nil && f.Value.String() == "true"
}

// sessionAlive is netx.SessionAlive; tests replace it.
var sessionAlive = netx.SessionAlive

func runningStatus(cl *call, st *store.State) runningData {
	d := runningData{Vpns: []runningVpn{}, Logins: []runningLogin{}, AWSLogins: append([]cloud.AWSLogin{}, awsLogins(cl)...), Tunnels: []tunnelRow{}, ExecSessions: []*store.ExecSession{}}
	idle, _ := time.ParseDuration(st.Settings.VpnIdle)
	for _, v := range st.SortedVpns() {
		s := st.Sessions[v.Name]
		if s == nil || !sessionAlive(s) {
			continue
		}
		r := runningVpn{Name: v.Name, Kind: v.Kind, Since: s.StartedAt, LastUsed: s.LastUsed, UsedBy: vpnUsers(st, v.Name)}
		if idle > 0 {
			r.ClosesAt = s.LastUsed.Add(idle)
		}
		d.Vpns = append(d.Vpns, r)
	}
	for _, n := range slices.Sorted(maps.Keys(st.Logins)) {
		l := st.Logins[n]
		if time.Now().Before(l.Until) && sessionAlive(&store.VpnSession{PID: l.PID, Exe: l.Exe, ProcStart: l.ProcStart}) {
			d.Logins = append(d.Logins, runningLogin{Host: l.Host, Since: l.StartedAt, Until: l.Until})
		}
	}
	for _, t := range st.Tunnels {
		if tunnelAlive(t) {
			d.Tunnels = append(d.Tunnels, tunnelRow{Tunnel: t, Alive: true, Listen: tunnelListen(t)})
		}
	}
	sort.Slice(d.Tunnels, func(i, j int) bool { return d.Tunnels[i].StartedAt.Before(d.Tunnels[j].StartedAt) })
	for _, e := range st.ExecSessions {
		d.ExecSessions = append(d.ExecSessions, e)
	}
	sort.Slice(d.ExecSessions, func(a, b int) bool { return d.ExecSessions[a].StartedAt.After(d.ExecSessions[b].StartedAt) })
	return d
}

func (d runningData) Text() string {
	if len(d.Vpns)+len(d.Logins)+len(d.AWSLogins)+len(d.Tunnels)+len(d.ExecSessions) == 0 {
		return "nothing running: no VPN sessions, server or AWS logins, tunnels or exec sessions\n"
	}
	now := time.Now()
	rows := [][]string{}
	for _, v := range d.Vpns {
		detail := "used " + humanAge(now.Sub(v.LastUsed)) + " ago"
		if !v.ClosesAt.IsZero() {
			if left := v.ClosesAt.Sub(now); left > 0 {
				detail += ", closes in " + humanAge(left) + " if unused"
			} else {
				detail += ", closes at the next command"
			}
		}
		rows = append(rows, []string{"vpn", v.Name, detail, humanAge(now.Sub(v.Since))})
	}
	for _, l := range d.Logins {
		rows = append(rows, []string{"login", term.CleanText(l.Host), "kept for " + humanAge(l.Until.Sub(now)) + " more (`komando test " + term.CleanText(l.Host) + " --end` ends it)", humanAge(now.Sub(l.Since))})
	}
	for _, l := range d.AWSLogins {
		since := "-"
		if !l.LoggedInAt.IsZero() {
			since = humanAge(now.Sub(l.LoggedInAt))
		}
		rows = append(rows, []string{"aws", term.CleanText(strings.Join(l.Profiles, ",")), awsLoginRow(l, now), since})
	}
	for _, t := range d.Tunnels {
		listen, to := tunnelEnds(t)
		rows = append(rows, []string{"tunnel", t.ID, term.CleanText(listen + " → " + to), humanAge(now.Sub(t.StartedAt))})
	}
	for _, e := range d.ExecSessions {
		command := term.CleanText(e.Command)
		command = term.TruncateWidth(command, 50)
		rows = append(rows, []string{"exec", e.ID, term.CleanText(e.Host) + ": " + command, humanAge(now.Sub(e.StartedAt))})
	}
	s := textTable([]string{"kind", "name", "detail", "since"}, rows)
	if len(d.ExecSessions) > 0 {
		s += "exec sessions run on their servers: `komando host ssh exec TARGET --attach ID` shows how one ended or reads on\n"
	}
	return s
}
