package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// carryMetaSeal gives a store made before the sealed copy of its settings
// row the copy, after a person's command at a terminal opened it. An AI
// agent's or a script's command never writes it: doctor tells them a
// person's command does it (C08).
func carryMetaSeal(cl *call) {
	if cl.isAgent() || !cl.interactive() || cl.dryRun() {
		return
	}
	wrote, err := sealMeta()
	if err != nil {
		// the command goes on; the next one of a person's tries again
		fmt.Fprintf(cl.out.Err, "komando: could not seal the store's settings row: %v\n", err)
		return
	}
	if wrote {
		fmt.Fprintln(cl.out.Err, "komando: sealed the store's settings row (key mode, salt, scrypt cost), once\nkomando: a change to it made outside komando is now noticed")
	}
}

// sealMeta is store.SealMeta; tests replace it to make it fail.
var sealMeta = store.SealMeta

// doctorRepair is doctor's two repairs for a person: --reseal-meta, or
// else --accept-old-copy.
func doctorRepair(cl *call, reseal bool) error {
	if reseal {
		return resealMeta(cl)
	}
	return acceptOldCopy(cl)
}

// metaSealCheck is doctor's line about the sealed copy of the settings row.
func metaSealCheck(add func(name string, ok, warn bool, detail string, fix ...string)) {
	have, err := store.MetaSealed()
	switch {
	case err != nil:
		return // the vault line says why the store does not open
	case !have:
		add("store_meta", false, true, "the settings row of "+store.StoreFile+" (key mode, salt, scrypt cost) is not sealed yet, so a change to it made outside komando would not be noticed: run any komando command in your own terminal once")
	default:
		add("store_meta", true, false, "the settings row of "+store.StoreFile+" is sealed: a change made outside komando is noticed")
	}
}

// resealMeta is `doctor --reseal-meta`: after STATE_CORRUPT for a changed
// settings row, a person checks the store with their key and seals the row
// again. A person at a terminal only.
func resealMeta(cl *call) error {
	if cl.isAgent() || !cl.interactive() {
		return out.Errf(out.ExitPolicy, "NEEDS_PERSON",
			"a person runs `komando doctor --reseal-meta` in their own terminal",
			"sealing the store's settings row again is for a person at a terminal").NoFlag()
	}
	if cl.dryRun() {
		cl.out.Print("doctor.reseal-meta", map[string]any{"resealed": false, "note": "the real run opens the store with your key, checks every record and seals the settings row again"}, nil)
		return nil
	}
	if !confirmYes(cl, "Open "+store.StoreFile+" with your key, check every record, and seal its settings row (key mode, salt, scrypt cost) as it is now?") {
		return cl.policyStop(out.Errf(out.ExitError, "CANCELLED", "run `komando doctor --reseal-meta` again to be asked again", "%s", "nothing was changed in "+store.Home()))
	}
	meta, err := store.ResealMeta()
	var oe *out.Error
	if errors.Is(err, vault.ErrLocked) || errors.Is(err, vault.ErrKey) || errors.As(err, &oe) {
		// no key to check with, or an older copy than the keychain
		// remembers: the usual words for those
		return err
	}
	if err != nil {
		return out.Errf(out.ExitError, "STATE_CORRUPT", "the key does not open every record: restore the komando folder from a backup; if komando then calls it an older copy, run `komando doctor --accept-old-copy`", "nothing was changed: %v", err)
	}
	kept := map[string]any{"key_mode": meta["key_mode"], "scrypt_n": meta["scrypt_n"]}
	auditEvent(cl, nil, "doctor.reseal-meta", nil, "", true, kept)
	cl.out.Print("doctor.reseal-meta", map[string]any{"resealed": true, "kept": kept}, nil)
	return nil
}

// storeOpens checks that the store opens with its key before doctor
// reports the key mode and scrypt cost its readable settings row names. A
// passphrase store with no passphrase here is reported as it is.
func storeOpens(s vault.Strength) error {
	if s.Mode == "passphrase" && vault.Passphrase() == "" {
		return nil
	}
	_, err := store.MetaSealed()
	return err
}

// doctor --credential-duplicates: keys, passwords and tokens share one list
// of credential names, and komando before v0.26.1 could make a key over a
// password's or a token's name. Such a pair stops every command. This lists
// every name two records share, and with --rename ID=NAME gives the newer
// record of a pair a new name: the older record keeps the name, so every
// reference to it (servers, conns, VPNs, key passphrases) still reaches
// what it reached before, and a server that reaches a record by its ID
// follows it. A value is sealed again under the new name. Nothing is
// deleted. A person at a terminal only:
// it reads names, and it changes the store.

type credDupList struct {
	Duplicates []store.CredentialDuplicate `json:"duplicates"`
}

func (l credDupList) Text() string {
	if len(l.Duplicates) == 0 {
		return "no credential name is shared: nothing to repair\n"
	}
	var b strings.Builder
	for _, d := range l.Duplicates {
		b.WriteString(quoteName(d.Name) + " is the name of " + strconv.Itoa(len(d.Rows)) + " records:\n")
		for _, r := range d.Rows {
			note := "keeps the name"
			if r.Newest {
				note = "newer: rename it with --rename " + r.ID + "=NEW-NAME"
			}
			b.WriteString("  " + r.ID + "  " + r.Kind + "  changed " + r.Changed.Format("2006-01-02 15:04:05Z") + "  " + note + "\n")
			reach := "nothing"
			if len(r.Reaches) > 0 {
				reach = strings.Join(r.Reaches, ", ")
			}
			b.WriteString("      reached by: " + reach + "\n")
		}
	}
	return b.String()
}

type credRenames struct {
	Copy    string                   `json:"copy,omitempty"` // the dated copy of store.db made first
	Renamed []store.CredentialRename `json:"renamed"`
}

func (r credRenames) Text() string {
	var b strings.Builder
	if r.Copy != "" {
		b.WriteString("copied store.db to " + r.Copy + " first. The copy holds every secret of the store, sealed as store.db is; komando never removes it on its own: once the store works, remove it with `komando doctor --remove-old-copies`.\n")
	}
	for _, x := range r.Renamed {
		verb := "would rename"
		if x.Written {
			verb = "renamed"
		}
		b.WriteString(verb + " " + x.Kind + " record " + x.ID + " from " + quoteName(x.From) + " to " + quoteName(x.To))
		if x.Resealed {
			b.WriteString("; its value is sealed again under the new name")
		}
		b.WriteString("\n")
		if len(x.Follow) > 0 {
			b.WriteString("  " + strings.Join(x.Follow, ", ") + " reach this record by its ID and follow it to " + quoteName(x.To) + "\n")
		}
		b.WriteString("  every entry that refers to " + quoteName(x.From) + " by name keeps the older record\n")
	}
	return b.String()
}

func quoteName(s string) string { return strconv.Quote(s) }

// doctorCredentialDuplicates is `doctor --credential-duplicates [--rename
// ID=NAME ...]`.
func doctorCredentialDuplicates(cl *call, renames []string) error {
	if cl.isAgent() || !cl.interactive() || asRoot() {
		return out.Errf(out.ExitPolicy, "NEEDS_PERSON",
			"a person runs `komando doctor --credential-duplicates` in their own terminal (not as root)",
			"listing and renaming credential records that share a name is for a person at a terminal").NoFlag()
	}
	if len(renames) == 0 {
		dups, err := store.CredentialDuplicates()
		if err != nil {
			return err
		}
		cl.out.Print("doctor.credential-duplicates", credDupList{Duplicates: dups}, nil)
		return nil
	}
	var asks []store.CredentialRenameAsk
	for _, r := range renames {
		id, to, ok := strings.Cut(r, "=")
		if !ok || strings.TrimSpace(id) == "" {
			return out.Usage("--rename takes RECORD-ID=NEW-NAME, as `komando doctor --credential-duplicates` lists them: %q", r)
		}
		if err := inventory.ValidName("credential", to); err != nil {
			return err
		}
		asks = append(asks, store.CredentialRenameAsk{ID: strings.TrimSpace(id), To: to})
	}
	// all the renames, checked together against the store, before anything
	// is copied or written
	plans, err := store.RenameCredentials(asks, true, nil, nil)
	if err != nil {
		return err
	}
	if cl.dryRun() {
		cl.out.Print("doctor.credential-rename", credRenames{Renamed: plans}, nil)
		return nil
	}
	fmt.Fprint(cl.out.Err, credRenames{Renamed: plans}.Text()) // what the question's "as shown" is
	if !confirmYes(cl, "Copy "+store.StoreFile+", then rename "+strconv.Itoa(len(asks))+" credential record(s) as shown?") {
		return cl.policyStop(out.Errf(out.ExitError, "CANCELLED", "run it again to be asked again", "%s", "nothing was changed in "+store.Home()))
	}
	var reseal store.Reseal
	for _, p := range plans {
		if p.Resealed && reseal == nil {
			if reseal, err = vault.Resealer(); err != nil {
				return err
			}
		}
	}
	copyPath, err := store.BackupStore("credential-rename")
	if err != nil {
		return err
	}
	// the audit entry is written in the renames' own write step: both are
	// kept, or neither
	rec, _, _ := auditEntry(cl, nil, runningLeaf(cl), "doctor.credential-rename", nil, "", true, map[string]any{"copy": copyPath})
	var line []byte
	plans, err = store.RenameCredentials(asks, false, reseal, func(done []store.CredentialRename) ([]byte, error) {
		var list []map[string]any
		for _, x := range done {
			list = append(list, map[string]any{"record": x.ID, "kind": x.Kind, "from": x.From, "to": x.To,
				"follow": len(x.Follow), "resealed": x.Resealed})
		}
		rec["renamed"] = list
		var err error
		line, err = json.Marshal(rec)
		return line, err
	})
	if err != nil {
		return err
	}
	// the copy to syslog: read where it goes now that the store loads
	if s, err := store.Load(); err == nil && s.Settings.AuditSyslog != "" {
		sendSyslog(cl, s.Settings.AuditSyslog, line, time.Now())
	}
	cl.out.Print("doctor.credential-rename", credRenames{Copy: copyPath, Renamed: plans}, nil)
	return nil
}
