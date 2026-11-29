package cli

import (
	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/store"
)

// keptMarkWarning is the line for add --overwrite --protected=false on a
// protected entry: the replace keeps the mark, and only edit takes it off.
// edit is the entry's edit command up to its name.
func keptMarkWarning(name, edit string) string {
	return name + " stays protected: remove the mark with `" + edit + " --protected=false`"
}

// hostKeepMark makes host add keep the protected mark of the server h
// replaces, and warns when --protected=false was passed.
func hostKeepMark(cmd *cobra.Command, s *store.State, h *store.Host, protected bool, res *hostResult) {
	if old := s.Hosts[h.Name]; old != nil && old.Protected {
		h.Protected = true
		if cmd.Flags().Changed("protected") && !protected {
			res.Warnings = append(res.Warnings, keptMarkWarning(h.Name, "komando host "+hostProvider(h)+" edit "+h.Name))
		}
	}
}

// vpnKeepMark makes vpn add keep the protected mark of the VPN v replaced
// (kept), and returns warnings with the --protected=false line added.
func vpnKeepMark(cmd *cobra.Command, v *store.Vpn, kind string, protected, kept bool, warnings []string) []string {
	if !kept {
		return warnings
	}
	v.Protected = true
	if cmd.Flags().Changed("protected") && !protected {
		warnings = append(warnings, keptMarkWarning(v.Name, vpnPath(kind, "edit")+" "+v.Name))
	}
	return warnings
}

// keepProtectedMarks gives every entry that replaces a protected one in s
// the mark: only an edit takes it away.
func keepProtectedMarks(s *store.State, hosts []*store.Host, conns []*store.Conn, vpns []*store.Vpn) {
	for _, h := range hosts {
		if old := s.Hosts[h.Name]; old != nil && old.Protected {
			h.Protected = true
		}
	}
	for _, c := range conns {
		if old := s.Conns[c.Name]; old != nil && old.Protected {
			c.Protected = true
		}
	}
	for _, v := range vpns {
		if old := s.Vpns[v.Name]; old != nil && old.Protected {
			v.Protected = true
		}
	}
}
