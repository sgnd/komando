package cli

import (
	"strconv"
	"strings"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// doctor --credential-duplicates: keys, passwords and tokens share one list
// of credential names, and komando before v0.26.1 could make a key over a
// password's or a token's name. Such a pair stops every command. This lists
// every name two records share, and with --rename ID=NAME gives the newer
// record of a pair a new name: the older record keeps the name, so every
// reference to it (servers, conns, VPNs, key passphrases) still reaches
// what it reached before. Nothing is deleted. A person at a terminal only:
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
		b.WriteString(quoteName(d.Name) + " is the name of " + strconv.Itoa(len(d.Rows)) + " records; " + strconv.Itoa(d.Refs) + " entries refer to it and keep the older one:\n")
		for _, r := range d.Rows {
			note := "keeps the name"
			if r.Newest {
				note = "newer: rename it with --rename " + r.ID + "=NEW-NAME"
			}
			b.WriteString("  " + r.ID + "  " + r.Kind + "  changed " + r.Changed.Format("2006-01-02 15:04:05Z") + "  " + note + "\n")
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
		b.WriteString("copied store.db to " + r.Copy + " first\n")
	}
	for _, x := range r.Renamed {
		verb := "would rename"
		if x.Written {
			verb = "renamed"
		}
		b.WriteString(verb + " " + x.Kind + " record " + x.ID + " from " + quoteName(x.From) + " to " + quoteName(x.To) +
			"; the " + strconv.Itoa(x.Refs) + " entries that refer to " + quoteName(x.From) + " keep the older record\n")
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
	dups, err := store.CredentialDuplicates()
	if err != nil {
		return err
	}
	if len(renames) == 0 {
		cl.out.Print("doctor.credential-duplicates", credDupList{Duplicates: dups}, nil)
		return nil
	}
	type pair struct{ id, to string }
	var asked []pair
	for _, r := range renames {
		id, to, ok := strings.Cut(r, "=")
		if !ok || strings.TrimSpace(id) == "" {
			return out.Usage("--rename takes RECORD-ID=NEW-NAME, as `komando doctor --credential-duplicates` lists them: %q", r)
		}
		if err := inventory.ValidName("credential", to); err != nil {
			return err
		}
		asked = append(asked, pair{strings.TrimSpace(id), to})
	}
	// every rename is checked before anything is written
	res := credRenames{}
	for _, p := range asked {
		plan, err := store.RenameCredential(p.id, p.to, true)
		if err != nil {
			return err
		}
		res.Renamed = append(res.Renamed, plan)
	}
	if cl.dryRun() {
		cl.out.Print("doctor.credential-rename", res, nil)
		return nil
	}
	if !confirmYes(cl, "Copy "+store.StoreFile+", then rename "+strconv.Itoa(len(asked))+" credential record(s) as shown?") {
		return cl.policyStop(out.Errf(out.ExitError, "CANCELLED", "run it again to be asked again", "%s", "nothing was changed in "+store.Home()))
	}
	copyPath, err := store.BackupStore("credential-rename")
	if err != nil {
		return err
	}
	res = credRenames{Copy: copyPath}
	for _, p := range asked {
		plan, err := store.RenameCredential(p.id, p.to, false)
		if err != nil {
			return err
		}
		res.Renamed = append(res.Renamed, plan)
	}
	rec := map[string]any{"copy": copyPath}
	var done []map[string]any
	for _, x := range res.Renamed {
		done = append(done, map[string]any{"record": x.ID, "kind": x.Kind, "from": x.From, "to": x.To, "refs": x.Refs})
	}
	rec["renamed"] = done
	auditEvent(cl, nil, "doctor.credential-rename", nil, "", true, rec)
	cl.out.Print("doctor.credential-rename", res, nil)
	return nil
}
