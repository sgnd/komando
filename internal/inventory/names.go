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

var schemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// hostPortRe is one host, a name or an address in brackets, and an optional
// port: nothing a login name or a password could be written as.
var hostPortRe = regexp.MustCompile(`^(\[[0-9A-Za-z:.%_-]+\]|[^\s:/@?#;=,\[\]]+)(:[0-9]{1,5})?$`)

// Hidden stands for text an error must not repeat.
const Hidden = "[hidden]"

// SafeAddress is the part of an address an error may repeat: the scheme, if
// it has one, and the host or hosts after the last @, up to a ? or #. What
// stands before the @ is a login name, or a password typed there, and is never
// repeated. Text that has no host there to show (a login name with a password
// and no @, a text of another shape) comes back as Hidden.
func SafeAddress(s string) string {
	if s == "" {
		return ""
	}
	scheme := schemeRe.FindString(s)
	rest := s[len(scheme):]
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	auth, path := rest, ""
	if scheme != "" {
		if i := strings.Index(rest, "/"); i >= 0 {
			auth, path = rest[:i], rest[i:]
		}
	}
	for _, h := range strings.Split(auth, ",") {
		if !hostPortRe.MatchString(h) {
			return Hidden
		}
	}
	return scheme + auth + path
}

// HoldsSecretPair is true for text that holds, or may hold, a login name
// with a password: user:password before an @, user:password with no @, or a
// key=value text with a password key. It is for text an error or a hint would
// repeat as typed.
func HoldsSecretPair(s string) bool {
	low := strings.ToLower(s)
	for _, k := range []string{"password=", "passwd=", "pwd=", "pass="} {
		if strings.Contains(low, k) {
			return true
		}
	}
	if !strings.Contains(s, ":") {
		return false
	}
	rest := s[len(schemeRe.FindString(s)):]
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		return strings.Contains(rest[:i], ":")
	}
	for _, w := range []string{"tag:", "label:", "kind:", "os:"} { // a selector word, not a login name
		if strings.HasPrefix(s, w) {
			return false
		}
	}
	return SafeAddress(s) == Hidden
}

// Shown is s as an error may repeat it: s itself, or Hidden when it holds a
// password.
func Shown(s string) string {
	if HoldsSecretPair(s) {
		return Hidden
	}
	return s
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
