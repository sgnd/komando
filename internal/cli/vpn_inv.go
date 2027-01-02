package cli

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/netx"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// vpn KIND edit and vpn KIND remove take one VPN or many (NAME|TARGET...),
// and vpn KIND add and edit take --label and --protected (edit also
// --unset), as host and conn do (S-10.2). A protected VPN needs a person's yes before it is
// changed or removed; turning its protection or its --mfa off weakens a
// check, so that needs the yes too (T3s).

// vpnUnsetWords are what vpn edit --unset clears. mfa and protected are
// not among them: --mfa=false and --protected=false say it, and need a
// person's yes.
var vpnUnsetWords = []string{"user", "password-ref", "psk-ref", "id", "remote-id", "ca", "auth-group", "check", "notes"}

// bindInv adds --label and --protected (and --unset on edit).
func (e *vpnEditFlags) bindInv(c *cobra.Command, edit bool) {
	f := c.Flags()
	f.BoolVar(&e.protected, "protected", false, "komando asks a person before it changes or removes this VPN; an AI agent needs their yes in a window")
	if !edit {
		kvVar(f, &e.labels, "label", "", "label KEY=VALUE (repeatable)")
		return
	}
	kvVar(f, &e.labels, "label", "", "set label KEY=VALUE (an empty value removes it)")
	f.StringSliceVar(&e.unset, "unset", nil, "clear these settings: "+strings.Join(vpnUnsetWords, ","))
}

// pickVpns turns rm and edit arguments (names or selectors) into VPNs,
// each once, in order.
func pickVpns(cl *call, s *store.State, args []string) ([]*store.Vpn, error) {
	var res []*store.Vpn
	seen := map[string]bool{}
	for _, a := range args {
		vs := []*store.Vpn{s.Vpns[a]}
		if vs[0] == nil {
			if !isSelector(a) {
				return nil, out.NotFound("vpn", a)
			}
			sel, err := resolveSelection(cl, s, a)
			if err != nil {
				return nil, err
			}
			if vs = sel.Vpns; len(vs) == 0 {
				return nil, out.Errf(out.ExitNotFound, "TARGET_EMPTY", listPicksHint(a), "target %q picked no VPNs", inventory.Shown(a))
			}
		}
		for _, v := range vs {
			if !seen[v.Name] {
				seen[v.Name] = true
				res = append(res, v)
			}
		}
	}
	return res, nil
}

func vpnNames(vs []*store.Vpn) []string {
	n := make([]string, len(vs))
	for i, v := range vs {
		n[i] = v.Name
	}
	return n
}

func vpnEditCmd() *cobra.Command {
	var e vpnEditFlags
	c := &cobra.Command{
		Use:   "edit TARGET...",
		Short: "Change one or more VPNs (only the flags you pass change)",
		Long: `Changes the common settings of a VPN. To give a WireGuard or OpenVPN VPN a
new config file, add it again with --overwrite. -g and -t add a group or a
tag, as in host edit; --rm-group and --rm-tag take one away. Give several
names or a selector (@group, tag:office) to change many VPNs at once.

--protected marks a VPN komando asks a person about before it is changed
or removed. Turning that off, or turning --mfa off, needs a person's yes.`,
		Example: `  komando vpn wireguard edit office --check 10.0.0.5:22
  komando vpn socks edit lab --proxy-address 127.0.0.1:1081
  komando vpn globalprotect edit client-x --credential client-x-new
  komando vpn ipsec edit office --server vpn2.example.com --psk-credential office-psk-2
  komando vpn globalprotect edit client-x --portal gw2.client.com
  komando vpn wireguard edit office --add-group jakarta --rm-group old --label site=jkt
  komando vpn wireguard edit @office --protected --dry-run`,
		Args: cobra.MinimumNArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			if err := vpnEditChecks(cmd, &e); err != nil {
				return err
			}
			var res []*store.Vpn
			apply := func(s *store.State) error {
				vs, err := pickVpns(cl, s, args)
				if err != nil {
					return err
				}
				res = nil
				olds := map[string]*store.Vpn{}
				for _, old := range vs {
					v := *old
					if err := applyVpnEdit(cmd, &e, &v); err != nil {
						return editErr(err, v.Name, len(vs) == 1)
					}
					if err := vpnOptIns(cl, &v, cmd.Flags().Changed, e.legacyCrypto, e.allowPAP); err != nil {
						return err
					}
					if err := guardVpnSends(cl, s, old, &v, "", false); err != nil {
						return err
					}
					v.UpdatedAt = time.Now().UTC()
					olds[v.Name], res = old, append(res, &v)
				}
				if err := guardVpnEdit(cl, olds, res); err != nil {
					return err
				}
				for _, v := range res {
					if !cl.dryRun() {
						s.Vpns[v.Name] = v
					}
				}
				return nil
			}
			return runVpnEdit(cmd, args, apply, &res)
		}),
	}
	e.bind(c)
	e.bindInv(c, true)
	return c
}

// runVpnEdit runs apply (in a dry run on the state as it is) and prints
// what changed: one VPN as before ({"vpn": ...}), several as a list.
func runVpnEdit(cmd *cobra.Command, args []string, apply func(*store.State) error, res *[]*store.Vpn) error {
	cl := callOf(cmd)
	if cl.dryRun() {
		st, err := loadState()
		if err != nil {
			return err
		}
		if err := apply(st); err != nil {
			return err
		}
		if len(*res) == 1 && len(args) == 1 && !isSelector(args[0]) {
			cl.out.Print("vpn.edit", textAs{map[string]any{"would_change": (*res)[0]}, vpnChangeText{verb: "would change", v: (*res)[0]}}, nil)
			return nil
		}
		cl.out.Print("vpn.edit", textAs{map[string]any{"would_change": *res}, vpnManyText{"would change", *res}}, nil)
		return nil
	}
	if err := updateAskFirst(cl, apply); err != nil {
		return err
	}
	audit(cl, nil, "vpn.edit", vpnNames(*res), "", true, map[string]any{"flags": changedFlags(cmd)})
	if len(*res) == 1 && len(args) == 1 && !isSelector(args[0]) {
		v := (*res)[0]
		data := map[string]any{"vpn": v}
		w := refWarnings(v.KeyRef, v.PSKRef)
		if len(w) > 0 {
			data["warnings"] = w
		}
		cl.out.Print("vpn.edit", textAs{data, vpnChangeText{verb: "changed", v: v, warnings: w}}, nil)
		return nil
	}
	cl.out.Print("vpn.edit", textAs{map[string]any{"vpns": *res, "changed": vpnNames(*res)}, vpnManyText{"changed", *res}}, nil)
	return nil
}

// vpnManyText is vpn edit of several VPNs, for a person.
type vpnManyText struct {
	verb string
	vs   []*store.Vpn
}

func (t vpnManyText) Text() string {
	s := t.verb + ": " + dash(strings.Join(vpnNames(t.vs), ", "))
	if strings.HasPrefix(t.verb, "would ") {
		s += " (dry run)"
	}
	return s
}

// vpnEditChecks are vpn edit's checks of its flags alone.
func vpnEditChecks(cmd *cobra.Command, e *vpnEditFlags) error {
	f := cmd.Flags()
	if len(changedFlags(cmd)) == 0 {
		return out.Usage("nothing to change: give at least one of --check, --proxy-address, --service, --server, --portal, --user, --credential, --psk-credential, --id, --remote-id, --ca, --auth-group, --mfa, --legacy-crypto, --allow-pap, --notes, --label, --protected, --unset, --add-group, --rm-group, --add-tag, --rm-tag")
	}
	for _, u := range e.unset {
		switch {
		case u == "mfa" || u == "protected":
			return out.Errf(out.ExitUsage, "USAGE", "use --"+u+"=false: turning it off needs a person's yes",
				"--unset does not take %s", u)
		case !slices.Contains(vpnUnsetWords, u):
			return out.Errf(out.ExitUsage, "USAGE", "--unset takes: "+vpnFlagWords(vpnUnsetWords), "cannot unset %q", u)
		}
	}
	fields := map[string]string{}
	for _, w := range vpnUnsetWords {
		fields[w] = w
	}
	if err := editConflicts(f, e.unset, fields, [][2][]string{{e.addGroups, e.rmGroups}, {e.addTags, e.rmTags}}); err != nil {
		return err
	}
	if f.Changed("portal") && (e.portal == "" || strings.HasPrefix(e.portal, "-")) {
		return out.Usage("--portal takes a server name or URL")
	}
	if e.check != "" {
		if _, _, err := net.SplitHostPort(e.check); err != nil {
			return out.Usage("--check takes host:port")
		}
	}
	for flag, ref := range map[string]string{"password-ref": e.passwordRef, "psk-ref": e.pskRef} {
		if err := store.CredentialRef("--"+tableFlagWord(flag), ref); err != nil {
			return err
		}
		if ref != "" && !vault.ValidRef(ref) {
			return out.Usage("--%s takes the name of a saved secret, not the secret itself: store it with `komando credential password add NAME`, then pass --%s NAME", tableFlagWord(flag), tableFlagWord(flag))
		}
	}
	_, err := parseKV(e.labels)
	return err
}

// vpnKindFlags are the flags only some kinds of VPN use; which kinds is
// what the table's edit leaf of each says (vpnEditTakes).
var vpnKindFlags = []string{"proxy-address", "service", "server", "psk-ref", "id", "remote-id", "portal", "ca", "auth-group"}

// applyVpnEdit changes v (a copy) as the flags say.
func applyVpnEdit(cmd *cobra.Command, e *vpnEditFlags, v *store.Vpn) error {
	f := cmd.Flags()
	for _, flag := range vpnKindFlags {
		if (flagChanged(cmd, flag) || flag != "proxy-address" && slices.Contains(e.unset, flag)) && !vpnEditTakes(v.Kind, flag) {
			return out.Usage("--%s is not used by %s VPNs", tableFlagWord(flag), v.Kind)
		}
	}
	if v.Kind == "wireguard" && (f.Changed("password-ref") || f.Changed("user") || slices.Contains(e.unset, "password-ref") || slices.Contains(e.unset, "user")) {
		return out.Usage("WireGuard keys come from its config: add it again with --config and --overwrite")
	}
	if flagChanged(cmd, "proxy-address") {
		a, err := vpnAddress(v.Kind, e.address)
		if err != nil {
			return err
		}
		v.Address = a
	}
	if err := applyVpnFields(callOf(cmd), f, e, v); err != nil {
		return err
	}
	for _, u := range e.unset {
		*map[string]*string{"user": &v.User, "password-ref": &v.KeyRef, "psk-ref": &v.PSKRef, "id": &v.LocalID,
			"remote-id": &v.RemoteID, "ca": &v.CA, "auth-group": &v.AuthGroup, "check": &v.Check, "notes": &v.Notes}[u] = ""
	}
	switch {
	case v.Check == "" && oneOf(v.Kind, "system", "openvpn"):
		return out.Usage("%s VPNs need --check", v.Kind)
	case v.PSKRef == "" && oneOf(v.Kind, "l2tp", "ipsec"):
		return out.Usage("%s VPNs need --psk-credential", v.Kind)
	}
	v.Groups = dedupe(append(removeFold(v.Groups, e.rmGroups), e.addGroups...))
	v.Tags = dedupe(append(removeFold(v.Tags, e.rmTags), e.addTags...))
	return applyKV(&v.Labels, e.labels)
}

// applyVpnFields sets the plain settings the flags give.
func applyVpnFields(cl *call, f *pflag.FlagSet, e *vpnEditFlags, v *store.Vpn) error {
	if f.Changed("server") {
		if e.server == "" || strings.HasPrefix(e.server, "-") || strings.Contains(e.server, "/") {
			return out.Usage("--server takes a host name or address (host or host:port)")
		}
	}
	if f.Changed("auth-group") {
		g, err := vpnAuthGroup(e.authGroup)
		if err != nil {
			return err
		}
		if g == "" {
			return out.Usage("--auth-group takes the group's name; to clear it use --unset auth-group")
		}
		v.AuthGroup = g
	}
	if f.Changed("ca") {
		ca, err := readVpnCA(cl, e.ca)
		if err != nil {
			return err
		}
		v.CA = ca
	}
	for flag, p := range map[string][2]*string{"check": {&v.Check, &e.check}, "service": {&v.Service, &e.service}, "server": {&v.Server, &e.server},
		"portal": {&v.Portal, &e.portal}, "psk-ref": {&v.PSKRef, &e.pskRef}, "id": {&v.LocalID, &e.localID}, "remote-id": {&v.RemoteID, &e.remoteID},
		"user": {&v.User, &e.user}, "password-ref": {&v.KeyRef, &e.passwordRef}, "notes": {&v.Notes, &e.notes}} {
		if f.Changed(flag) {
			*p[0] = *p[1]
		}
	}
	if f.Changed("mfa") {
		v.MFA = e.mfa
	}
	if f.Changed("protected") {
		v.Protected = e.protected
	}
	return nil
}

// guardVpnEdit asks once about what the edit weakens or touches: turning
// protection or --mfa off (a safety setting), and any other change to a
// protected VPN (--yes, as for a protected server's login).
func guardVpnEdit(cl *call, olds map[string]*store.Vpn, now []*store.Vpn) error {
	var prot []string
	for _, v := range now {
		o := olds[v.Name]
		if o.Protected && !v.Protected {
			if err := guardSafety(cl, "turning off the protection of VPN "+v.Name); err != nil {
				return err
			}
		}
		if o.MFA && !v.MFA {
			if err := guardSafety(cl, "turning off --mfa of VPN "+v.Name+" (komando could then connect it without a person)"); err != nil {
				return err
			}
		}
		if o.Protected && v.Protected && vpnChanged(o, v) {
			prot = append(prot, v.Name)
		}
	}
	return guardProtection(cl, "vpn", "changing", prot)
}

// vpnChanged: anything but the time it was changed differs.
func vpnChanged(a, b *store.Vpn) bool {
	x, y := *a, *b
	x.UpdatedAt, y.UpdatedAt = time.Time{}, time.Time{}
	return fmt.Sprintf("%+v", x) != fmt.Sprintf("%+v", y)
}

func vpnRmCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rm TARGET...",
		Short: "Remove VPNs (from komando only)",
		Example: `  komando vpn wireguard remove old-office
  komando vpn wireguard remove @lab --dry-run       # what a selector would remove`,
		Args: cobra.MinimumNArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			// all or nothing, like host rm: a VPN in use stops the whole call
			var names []string
			check := func(s *store.State) error {
				vs, err := pickVpns(cl, s, args)
				if err != nil {
					return err
				}
				names = vpnNames(vs)
				var prot []string
				for _, v := range vs {
					if users := vpnUsers(s, v.Name); len(users) > 0 {
						return out.Errf(out.ExitConflict, "VPN_IN_USE", "change their --via first: `komando host ssh edit TARGET --via OTHER`", "VPN %s is on the --via path of %s", v.Name, strings.Join(users, ", "))
					}
					if v.Protected {
						prot = append(prot, v.Name)
					}
				}
				return guardProtection(cl, "vpn", "removing", prot)
			}
			if cl.dryRun() { // the same checks as the real removal
				st, err := loadState()
				if err != nil {
					return err
				}
				if err := check(st); err != nil {
					return err
				}
				cl.out.Print("vpn.rm", map[string]any{"would_remove": names}, nil)
				return nil
			}
			unused, warnings, err := vpnRemove(cl, check, &names)
			if err != nil {
				return err
			}
			audit(cl, nil, "vpn.rm", names, "", true, nil)
			res := map[string]any{"removed": names}
			if len(unused) > 0 {
				res["secrets_unused"] = unused
			}
			if len(warnings) > 0 {
				res["warnings"] = warnings
			}
			cl.out.Print("vpn.rm", textAs{res, rmResult{Removed: names, SecretsUnused: unused, dryRun: cl.dryRun()}}, nil)
			return nil
		}),
	}
}

// vpnRemove takes the VPNs check picks out of the state (disconnecting
// any that is up) and says which of their vault secrets nothing uses now.
func vpnRemove(cl *call, check func(*store.State) error, names *[]string) (unused, warnings []string, err error) {
	var gone []*store.Vpn
	// the question first, outside the store's lock (check changes nothing)
	if err := askFirst(cl, check); err != nil {
		return nil, nil, err
	}
	err = storeUpdate(cl, func(s *store.State) error {
		if err := check(s); err != nil {
			return err
		}
		var refs []string
		for _, name := range *names {
			v := s.Vpns[name]
			refs = append(refs, v.KeyRef, v.PSKRef, v.ConfigRef)
			gone = append(gone, v)
			if sess := s.Sessions[name]; sess != nil {
				if err := netx.StopSession(sess); err != nil {
					return out.Errf(out.ExitError, "VPN_STOP_FAILED", "disconnect it first with `komando vpn "+v.Kind+" stop "+name+"`", "%v", err)
				}
				delete(s.Sessions, name)
			}
			delete(s.Vpns, name)
		}
		unused = unusedSecrets(s, refs)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	// a Tailscale node's keys go with it: a VPN added later under the same
	// name must not join as the old node
	for _, v := range gone {
		if v.Kind == "tailscale" {
			if ferr := netx.ForgetTailscale(v); ferr != nil {
				warnings = append(warnings, fmt.Sprintf("the Tailscale node state of %s could not be removed: %v", v.Name, ferr))
			}
		}
	}
	return unused, warnings, nil
}

// bindVpnIDFlags binds vpn add's flags that say who signs in where:
// --id, --remote-id, --auth-group and --ca.
func bindVpnIDFlags(f *pflag.FlagSet, localID, remoteID, authGroup, ca *string) {
	f.StringVar(localID, "id", "", "IPsec: the group name; IKEv2: your identity (default: --user, or your address)")
	f.StringVar(remoteID, "remote-id", "", "IKEv2: the server's identity, if not its --server name")
	f.StringVar(authGroup, "auth-group", "", "AnyConnect: the group to sign in to, when the server offers more than one (a script then connects without asking)")
	f.StringVar(ca, "ca", "", "IKEv2: the CA certificate (PEM) that signed the server's certificate, if not a public one")
}

// vpnAuthGroup checks the group a VPN signs in to (--auth-group): a name as
// the server lists it, on one line, not a flag, with no character that
// hides or reorders text.
func vpnAuthGroup(g string) (string, error) {
	g = strings.TrimSpace(g)
	hides := func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || out.InvisibleFormat(r)
	}
	if strings.HasPrefix(g, "-") || len(g) > 200 || strings.ContainsFunc(g, hides) {
		return "", out.Usage("--auth-group takes the group's name as the VPN lists it (one line, at most 200 characters)")
	}
	return g, nil
}

// vpnAddFlagChecks checks vpn add's --check and references, and sets its
// labels on v.
func vpnAddFlagChecks(v *store.Vpn, pskRef string, labels []string) error {
	var err error
	if v.AuthGroup, err = vpnAuthGroup(v.AuthGroup); err != nil {
		return err
	}
	if v.Check != "" {
		if _, _, err := net.SplitHostPort(v.Check); err != nil {
			return out.Usage("--check takes host:port")
		}
	}
	for _, r := range []string{v.KeyRef, pskRef} {
		if err := store.CredentialRef("the reference", r); err != nil {
			return err
		}
		if r != "" && !vault.ValidRef(r) {
			return out.Usage("a VPN key or shared key takes the name of a saved secret, not the secret itself: store it with `komando credential password add NAME`, then pass --credential NAME or --psk-credential NAME")
		}
	}
	return applyKV(&v.Labels, labels)
}

// kvPairs is a map as KEY=VALUE words, sorted.
func kvPairs(m map[string]string) []string {
	var s []string
	for k, v := range m {
		s = append(s, k+"="+v)
	}
	slices.Sort(s)
	return s
}
