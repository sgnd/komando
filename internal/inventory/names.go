package inventory

// Package inventory holds the rules for what goes into komando's inventory:
// names, login names, ports, labels, --via paths, conn families and the
// references to vault secrets. It imports nothing of internal/cli.

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sgnd/komando/internal/out"
)

var NameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

func ValidName(kind, n string) error {
	if !NameRe.MatchString(n) {
		if strings.Contains(n, "@") || strings.Contains(n, "://") || HoldsSecretPair(n) {
			// an address typed where the name goes: its login name and a
			// password in it are not repeated
			return out.Usage("an address cannot be a %s name: give the name first, then the address", kind)
		}
		return out.Usage("%q cannot be a %s name: use letters, digits and . _ - (at most 63)", n, kind)
	}
	if (kind == "host" || kind == "conn" || kind == "vpn") && strings.EqualFold(n, "all") {
		return out.Usage("%q cannot be a %s name: as a target it means everything", n, kind)
	}
	return nil
}

// UserRe is a login name: what useradd, Active Directory (user@domain) and
// cloud images use. No spaces, no shell or URL characters.
var UserRe = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.@$-]{0,63}$`)

// Hidden stands for text an error must not repeat.
const Hidden = out.Hidden

// SafeAddress is the part of an address an error may repeat (out.SafeAddress):
// the scheme and the hosts after the last @, or Hidden when there is no host.
func SafeAddress(s string) string { return out.SafeAddress(s) }

// HoldsSecretPair is true for text that holds, or may hold, a login name
// with a password: user:password before an @, user:password with no @, or a
// key=value text with a password key. It is for text an error or a hint would
// repeat as typed.
func HoldsSecretPair(s string) bool {
	if out.HoldsPairAt(s) {
		return true
	}
	if !strings.Contains(s, ":") || strings.Contains(s[len(out.SchemeOf(s)):], "@") {
		return false
	}
	for _, w := range []string{"tag:", "label:", "kind:", "os:"} { // a selector word, not a login name
		if strings.HasPrefix(s, w) {
			return false
		}
	}
	if len(s) > 2 && s[1] == ':' && strings.ContainsAny(s[2:3], `\/`) { // a drive: C:\dir
		return false
	}
	return out.SafeAddress(s) == out.Hidden
}

// HoldsPairAt is true for text with a login name and a password before an @,
// or a password key (out.HoldsPairAt).
func HoldsPairAt(s string) bool { return out.HoldsPairAt(s) }

// Shown is s as an error may repeat it: s itself, Hidden when it holds a
// password, or the scheme and hosts of a URL typed where a name goes
// (out.ShownWord).
func Shown(s string) string {
	if HoldsSecretPair(s) {
		return Hidden
	}
	return out.ShownWord(s)
}

func ValidUser(u string) error {
	if !UserRe.MatchString(u) {
		// the value is not repeated: a password typed as user:password reads as a login name
		return out.Errf(out.ExitUsage, "USAGE", "a login name has letters, digits and . _ - @ $ (no spaces, no colon), for example --user deploy; a password never goes in the address",
			"the login name holds a character a login name cannot have")
	}
	return nil
}

func ValidPort(p int) error {
	if p < 0 || p > 65535 {
		return out.Errf(out.ExitUsage, "USAGE", "a port is a number from 1 to 65535; leave it out for 22",
			"%d is not a port number", p)
	}
	return nil
}

// ValidLabelName checks a group or tag name, or a label key: the same rule
// as host names, so every one of them can be written in a selector
// (@GROUP, tag:TAG, label:KEY=VALUE).
func ValidLabelName(kind, n string) error {
	if !NameRe.MatchString(n) {
		return out.Errf(out.ExitUsage, "USAGE", "use letters, digits and . _ - (max 63), for example web or prod-eu",
			"%q cannot be a %s name", n, kind)
	}
	return nil
}

// CheckLabels validates the groups, tags and labels of an inventory entry.
func CheckLabels(groups, tags []string, labels map[string]string) error {
	for _, gr := range groups {
		if err := ValidLabelName("group", gr); err != nil {
			return err
		}
	}
	for _, t := range tags {
		if err := ValidLabelName("tag", t); err != nil {
			return err
		}
	}
	for k, v := range labels {
		if err := ValidLabelName("label", k); err != nil {
			return err
		}
		if strings.ContainsAny(v, ",") || HasControl(v) {
			return out.Errf(out.ExitUsage, "USAGE", "a label value cannot hold commas or control characters (it would break label:KEY=VALUE selectors)",
				"the value of label %s holds a comma or a control character", k)
		}
	}
	return nil
}

func HasControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}

func NameTaken(kind, name string) error {
	return out.Errf(out.ExitConflict, "NAME_TAKEN", fmt.Sprintf("pick another name; servers, conns and VPNs share one name space (see `komando list %s`)", name),
		"name %q is already used by a %s", name, out.KindWord(kind))
}
