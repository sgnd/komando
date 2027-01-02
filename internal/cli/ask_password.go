package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/vault"
)

// --ask-password lets a person give a server or conn its password in the
// same step as adding it: typed once, hidden, stored in the vault as
// credential:NAME-pass and used as its --credential. Without it a password
// login takes three commands and a made-up secret name (credential password
// add, host ssh edit --credential, test).

func askPasswordFlag(c *cobra.Command, ask *bool) {
	c.Flags().BoolVar(ask, "ask-password", false, "type the password now (hidden, a person at a terminal); it is stored in the vault as credential:NAME-pass and used as --credential")
}

// askSecret is a secret a command can ask for now, hidden: a password
// (--ask-password) or a VPN's pre-shared key (--ask-psk).
type askSecret struct {
	flag, refFlag string // ask-password and the reference flag it stands for
	suffix, what  string // stored as NAME-suffix; "password" in the messages
}

var (
	askPasswordSecret = askSecret{"ask-password", "password-ref", "pass", "password"}
	askPSKSecret      = askSecret{"ask-psk", "psk-ref", "psk", "pre-shared key"}
)

// pass is the flag and the name of a saved secret as a person types them:
// the table's flag takes the name alone, never credential:NAME.
func (a askSecret) pass(name string) string {
	return "--" + tableFlagWord(a.refFlag) + " " + name
}

// askPassword asks for kind name's password and stores it. It returns the
// reference and undo, which removes a secret it created when the add or
// edit that follows fails. A dry run asks nothing; an AI agent gets
// NEEDS_PERSON (the user types a password, never the agent).
func askPassword(cmd *cobra.Command, kind, name string) (ref string, undo func(), err error) {
	return askSecretNow(cmd, kind, name, askPasswordSecret)
}

// askSecretNow is askPassword for any askSecret.
func askSecretNow(cmd *cobra.Command, kind, name string, a askSecret) (ref string, undo func(), err error) {
	cl := callOf(cmd)
	undo = func() {}
	if cmd.Flags().Changed(a.refFlag) {
		return "", undo, out.Usage("use --%s or --%s, not both", a.flag, tableFlagWord(a.refFlag))
	}
	if err := inventory.ValidName(kind, name); err != nil {
		return "", undo, out.Errf(out.ExitUsage, "USAGE", fmt.Sprintf("give one %s by its name, for example %s --%s", map[string]string{"host": "server", "conn": "conn", "vpn": "VPN"}[kind],
			map[string]string{"host": "komando host ssh edit web1", "conn": "komando database postgres edit app-db", "vpn": "komando vpn wireguard edit office"}[kind], a.flag),
			"--%s gives one %s its %s; %q is not one name", a.flag, kind, a.what, name)
	}
	sec := name + "-" + a.suffix
	ref = "credential:" + sec
	if cl.dryRun() {
		return ref, undo, nil
	}
	if !cl.interactive() {
		if cl.isAgent() {
			return "", undo, out.Errf(out.ExitPolicy, "NEEDS_PERSON",
				"ask the user to run `"+commandLine(cl)+"` in their own terminal; never ask for a "+a.what+" in the chat",
				"--%s needs the user to type the %s, so it never passes through an AI agent", a.flag, a.what)
		}
		hint := fmt.Sprintf("store it with `komando credential password add %s` (it reads stdin too), then pass %s", sec, a.pass(sec))
		if a.flag == askPasswordSecret.flag {
			return "", undo, out.Errf(out.ExitPolicy, "NEEDS_PERSON", hint, "--ask-password asks at a terminal, and there is none").NoFlag()
		}
		return "", undo, out.Errf(out.ExitPolicy, "NEEDS_PERSON", hint, "--ask-psk asks at a terminal, and there is none").NoFlag()
	}
	st, err := loadState()
	if err != nil {
		return "", undo, err
	}
	self := kind + " " + name
	others := slices.DeleteFunc(inventory.SecretUsers(st, sec), func(u string) bool { return u == self })
	_, getErr := vault.Get(sec)
	existed := getErr == nil
	if existed && len(others) > 0 {
		return "", undo, out.Errf(out.ExitConflict, "SECRET_EXISTS",
			fmt.Sprintf("use it with %s, or store this one under another name: `komando credential password add NAME`, then %s", a.pass(sec), a.pass("NAME")),
			"secret %s is used by %s already; --ask-password and --ask-psk do not replace it", sec, strings.Join(others, ", "))
	}
	// a new password for a protected server or conn changes how komando
	// logs in there: the same yes as any change to it
	if prot := inventory.ProtectedUsers(st, []string{self}); len(prot) > 0 && !cl.yesOK() && !confirmProtected(cl, prot) {
		return "", undo, cl.policyStop(approvalErr(cl, "PROTECTED_TARGET",
			name+" is protected; a new password or key changes how komando logs in there"))
	}
	v, err := readPassword(cl, fmt.Sprintf("%s for %s (it stays hidden): ", strings.ToUpper(a.what[:1])+a.what[1:], name))
	if err != nil {
		return "", undo, err
	}
	if v == "" {
		return "", undo, out.Usage("empty %s: nothing was stored", a.what)
	}
	if out.HasHidden(v) {
		return "", undo, hiddenValueErr()
	}
	// a name that was free when the person started typing is stored only
	// if it is still free: one store write, so a secret made meanwhile (in
	// another tab, or by an app) is never replaced
	put := vault.Set
	if !existed {
		put = vault.Create
	}
	if err := put(cl.storeWrite(), sec, v); err != nil {
		if errors.Is(err, vault.ErrExists) {
			return "", undo, out.Errf(out.ExitConflict, "SECRET_EXISTS",
				fmt.Sprintf("use it with %s, or store yours under another name: `komando credential password add NAME`, then %s", a.pass(sec), a.pass("NAME")),
				"secret %s was stored by something else while you typed; nothing was replaced", sec)
		}
		return "", undo, err
	}
	auditEvent(cl, nil, "secret.set", nil, "", true, map[string]any{"secret": sec, "replaced": existed, "for": self})
	warnCommonWord(cl, sec, v)
	if !existed {
		undo = func() { _ = vault.Delete(cl.storeWrite(), sec) }
	}
	return ref, undo, nil
}

// missingSecretWarnings says which credential: references point at nothing in
// the vault yet, with the command that stores each, so a typo shows when it
// is made rather than at the next login.
func missingSecretWarnings(refs ...string) []string {
	var w []string
	for _, r := range refs {
		n, ok := strings.CutPrefix(r, "credential:")
		if !ok || n == "" {
			continue
		}
		if _, err := vault.Get(n); errors.Is(err, vault.ErrNotFound) {
			// never the name: a password typed where a name goes would be shown
			w = append(w, "a secret it names is not in the vault yet: store it with `komando credential password add NAME`")
		}
	}
	return w
}

// readPassword reads the typed password; tests stand in for the terminal.
var readPassword = readHidden
