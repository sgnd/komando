package store

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/out"
)

// An export file written by komando before v0.18.0 (format-2 stores)
// names vault secrets the old way (secret:NAME). The move maps such a
// reference to a credential from the whole store: one user per secret, a
// shared secret split into <name>-<user>, names that are taken. One file
// on another computer has none of that, so an import cannot map it; it
// refuses the file instead, and nothing is imported (migration design Q7).

// oldExportFields names each field of these format-2 entries that names a
// vault secret the way format 2 did, as "host web1 password_ref". It reads
// the fields the move maps (planner.host, conn, vpn and the key
// passphrases; TestOldExportFieldsMatchMove) with OldReference, the check a
// v0.18 store refuses with: it matches every name v0.17 could save, and a
// value it does not match ("secret:a b") is plain text this release stores
// and exports. A server that logs in with a key and names an old password
// counts too, though the move leaves that password unused. It names
// fields, never values.
func oldExportFields(hosts []*Host, conns []*Conn, vpns []*Vpn, keyPassphrases map[string]string) []string {
	var fs []string
	old := func(entry, field, ref string) {
		if _, isOld := OldReference(ref); isOld {
			fs = append(fs, entry+" "+field)
		}
	}
	for _, h := range hosts {
		if h == nil {
			continue
		}
		e := "host " + h.Name
		old(e, "password_ref", h.PasswordRef)
		old(e, "sudo_ref", h.SudoRef)
		for _, k := range slices.Sorted(maps.Keys(h.Env)) {
			old(e, "env "+k, h.Env[k])
		}
		if h.WinRMOpts != nil {
			old(e, "winrm.ca", h.WinRMOpts.CA)
		}
	}
	for _, c := range conns {
		if c == nil {
			continue
		}
		e := "conn " + c.Name
		old(e, "password_ref", c.PasswordRef)
		mapURLRefs(c.URL, func(opt, val string) string {
			old(e, "url "+opt, val)
			return val
		})
		for _, k := range slices.Sorted(maps.Keys(c.Options)) {
			old(e, "option "+k, c.Options[k])
		}
	}
	for _, v := range vpns {
		if v == nil {
			continue
		}
		e := "vpn " + v.Name
		old(e, "key_ref", v.KeyRef)
		old(e, "psk_ref", v.PSKRef)
		old(e, "config_ref", v.ConfigRef)
	}
	for _, k := range slices.Sorted(maps.Keys(keyPassphrases)) {
		old("key "+k, "passphrase", keyPassphrases[k])
	}
	return fs
}

// OldExportFix is what a person does with an export file from before
// v0.18.0: the release that reads it imports it into a home of its own,
// this komando moves that home, and its export is a file this komando
// imports. docs/features/import.md has the same steps.
const OldExportFix = "import it with komando " + LastFormat2Release + " into a folder of its own (KOMANDO_HOME=FOLDER), " +
	"move that folder with `komando doctor` of this komando, then export it again and import the new file " +
	"(docs/features/import.md, \"An export file from v0.17\")"

// RefuseOldExport stops an import of the export file named file when one
// of its entries names a secret the way format 2 did: komando cannot link
// it, and clearing it would leave the server without its password. It
// names the fields, never a value; nil when there is none.
func RefuseOldExport(file string, hosts []*Host, conns []*Conn, vpns []*Vpn, keyPassphrases map[string]string) error {
	fs := oldExportFields(hosts, conns, vpns, keyPassphrases)
	if len(fs) == 0 {
		return nil
	}
	which := strings.Join(fs, ", ")
	switch more := len(fs) - 3; {
	case more == 1:
		which = strings.Join(fs[:3], ", ") + " and 1 more field"
	case more > 1:
		which = fmt.Sprintf("%s and %d more fields", strings.Join(fs[:3], ", "), more)
	}
	return out.Errf(out.ExitUsage, "REFERENCE_UNSUPPORTED", OldExportFix,
		"%s was written by komando before v0.18.0 and names secrets in the old reference spelling (%s), which this komando cannot link; nothing was imported",
		file, which)
}
