package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sealdb"
)

// Keys, passwords and tokens are credential records with one list of
// names: a reference by name (a host's credential, a key's passphrase) must
// reach exactly one. Two live credential records with one name stop the
// store at load, as a reference could reach either; komando before v0.26.1
// could write such a pair (a key made over a password's or a token's
// name). The checks here keep any write step from committing one, and
// doctor --credential-duplicates renames the newer record of a pair.

// DuplicateNameError is two live credential records with one name, or one
// with no name, found at load. It names the records by ID and kind only:
// a name may be personal data, and the message reaches an AI agent too.
type DuplicateNameError struct {
	IDs   []string
	Kinds []string
}

func (e *DuplicateNameError) Error() string {
	parts := make([]string, len(e.IDs))
	for i, id := range e.IDs {
		parts[i] = id + " (" + e.Kinds[i] + ")"
	}
	if len(e.IDs) == 1 {
		return "credential record " + parts[0] + " has no name"
	}
	return "credential records " + strings.Join(parts, " and ") + " share one name"
}

// Unwrap keeps errors.Is(err, sealdb.ErrTampered) true for callers that
// test for a store that does not load.
func (e *DuplicateNameError) Unwrap() error { return sealdb.ErrTampered }

// duplicateNameErr is the stop for a store that holds a DuplicateNameError.
func duplicateNameErr(e *DuplicateNameError) error {
	hint := sharedNameHint
	if len(e.IDs) == 1 {
		hint = "komando never writes a credential record without a name, so it cannot tell what this one is for: keep " + StoreFile + " as it is and report the record ID to the komando maintainers"
	}
	return out.Errf(out.ExitError, "STATE_CORRUPT", hint, "%s: %v", Path(StoreFile), e)
}

const sharedNameHint = "ask the user to run `komando doctor --credential-duplicates` in their own terminal: it lists every credential name two records share and renames the newer record to a name they choose; nothing is lost"

// SharedCredentialName reports whether err is the stop of a store that
// holds two credential records with one name: the repair is doctor
// --credential-duplicates.
func SharedCredentialName(err error) bool {
	var oe *out.Error
	return errors.As(err, &oe) && oe.Code == "STATE_CORRUPT" && oe.Hint == sharedNameHint
}

// CredentialNameTaken is a write that would give a credential the name of
// another credential, of kind. The message leaves the name out: it may be
// personal data, and the caller knows the name it asked for.
func CredentialNameTaken(kind string) error {
	return out.Errf(out.ExitConflict, "CREDENTIAL_EXISTS",
		"choose another name: keys, passwords and tokens share one list of names (`komando credential list`)",
		"a %s credential already has this name", kind)
}

// CheckCredentialNames stops a write step that would commit two live
// credential records with one name. Every write step runs it before its
// commit (updateStore, the vault's change), so no caller can lock a store.
func CheckCredentialNames(tx *sealdb.Tx) error { return checkCredentialNames(tx, nil) }

// CheckStoredCredentialNames stops a write step that starts on a store
// that already holds two credential records with one name, or one with no
// name, with the store's repair: a step that does not load the inventory
// (the vault's) would otherwise answer as if it made the pair itself.
func CheckStoredCredentialNames(tx *sealdb.Tx) error {
	rows, err := tx.List(KindCredential)
	if err != nil {
		return err
	}
	by := map[string]string{} // name: the first record's ID
	kinds := map[string]string{}
	for _, r := range rows {
		var c Credential
		if err := json.Unmarshal(r.Data, &c); err != nil {
			return fmt.Errorf("credential record %s: %w", r.ID, err)
		}
		if c.Name == "" {
			return duplicateNameErr(&DuplicateNameError{IDs: []string{r.ID}, Kinds: []string{c.Kind}})
		}
		if other, dup := by[c.Name]; dup {
			return duplicateNameErr(&DuplicateNameError{IDs: []string{other, r.ID}, Kinds: []string{kinds[other], c.Kind}})
		}
		by[c.Name], kinds[r.ID] = r.ID, c.Kind
	}
	return nil
}

// CredentialRow is one record of a credential name two records share.
type CredentialRow struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Changed time.Time `json:"changed"`
	Newest  bool      `json:"newest"` // the one doctor may rename; the others keep the name
	// Reaches are the entries that reach this record: a server by the
	// record's ID, and every reference by name (conns, VPNs, key
	// passphrases, a server without an ID) the record that keeps the name.
	Reaches []string `json:"reaches,omitempty"`
}

// CredentialDuplicate is a name more than one live credential record has.
type CredentialDuplicate struct {
	Name string          `json:"name"`
	Rows []CredentialRow `json:"rows"` // oldest change first
}

// CredentialDuplicates lists every credential name more than one live
// record has. It reads the records as they are, without the load check
// that stops on them, and changes nothing.
func CredentialDuplicates() ([]CredentialDuplicate, error) {
	d, err := DB(false)
	if err != nil {
		return nil, storeErr(err)
	}
	var dups []CredentialDuplicate
	err = d.View(context.Background(), func(tx *sealdb.Tx) error {
		st, err := readRows3(tx)
		if err != nil {
			return err
		}
		dups, err = duplicatesOf(tx, st)
		return err
	})
	if err != nil {
		return nil, storeErr(err)
	}
	return dups, nil
}

// duplicatesOf groups st's credentials by name in olderFirst's order:
// the last is the newest, and the first keeps the name, so the references
// by name reach it.
func duplicatesOf(tx *sealdb.Tx, st *stored3) ([]CredentialDuplicate, error) {
	by := map[string][]CredentialRow{}
	for id, c := range st.creds {
		r, err := tx.Get(id)
		if err != nil {
			return nil, err
		}
		by[c.Name] = append(by[c.Name], CredentialRow{ID: id, Kind: c.Kind, Changed: r.MTime.UTC()})
	}
	var dups []CredentialDuplicate
	for name, rows := range by {
		if len(rows) < 2 {
			continue
		}
		slices.SortFunc(rows, olderFirst)
		rows[len(rows)-1].Newest = true
		for i := range rows {
			rows[i].Reaches = st.reaching(name, rows[i].ID, i == 0)
		}
		dups = append(dups, CredentialDuplicate{Name: name, Rows: rows})
	}
	slices.SortFunc(dups, func(a, b CredentialDuplicate) int { return strings.Compare(a.Name, b.Name) })
	return dups, nil
}

// olderFirst orders the records of one name, the record that keeps the
// name first. A key comes after a password or a token whatever its change
// time: only a key could take another credential's name (komando v0.18.0
// to v0.26.0), and a later write to the password (its value saved again, a
// key change) moves the password's change time, not its age. Between
// records of one kind the change time decides, then the ID.
func olderFirst(a, b CredentialRow) int {
	if ak, bk := a.Kind == CredKey, b.Kind == CredKey; ak != bk {
		if ak {
			return 1
		}
		return -1
	}
	if c := a.Changed.Compare(b.Changed); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

// reaching lists the entries that reach credential record id of name: a
// server by the record's ID (format3_state.go reads that first), and,
// when keeper (the record that keeps the name), every entry that refers
// to the name only: conns, VPNs, key passphrases, a server whose ID is
// none of the name's records.
func (st *stored3) reaching(name, id string, keeper bool) []string {
	ofName := map[string]bool{}
	for cid, c := range st.creds {
		if c.Name == name {
			ofName[cid] = true
		}
	}
	var us []string
	for _, h := range st.hosts {
		switch {
		case h.CredentialID == id:
			us = append(us, "host "+h.Name)
		case keeper && !ofName[h.CredentialID] && h.Credential == name:
			us = append(us, "host "+h.Name)
		}
		if keeper && h.SudoCredential == name {
			us = append(us, "host "+h.Name+" (sudo)")
		}
	}
	if keeper {
		for _, c := range st.conns {
			if c.Credential == name {
				us = append(us, typeWord(c)+" "+c.Name)
			}
		}
		for _, v := range st.vpns {
			if v.Credential == name || v.PSKCredential == name || v.ConfigCredential == name {
				us = append(us, "vpn "+v.Name)
			}
		}
		for _, c := range st.creds {
			if c.Key != nil && c.Key.Passphrase == name {
				us = append(us, "key "+c.Name+" (passphrase)")
			}
		}
	}
	slices.Sort(us)
	return slices.Compact(us)
}

// CredentialRenameAsk is one rename a person asked for: record ID gets
// the name To.
type CredentialRenameAsk struct {
	ID string
	To string
}

// CredentialRename is what renaming a duplicate credential record does, or
// would do (Written false).
type CredentialRename struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`
	From     string   `json:"from"`
	To       string   `json:"to"`
	Follow   []string `json:"follow,omitempty"`   // the entries that reach the record by its ID and follow it
	Resealed bool     `json:"resealed,omitempty"` // its value was sealed again under the new name
	Written  bool     `json:"written"`
}

// Reseal opens a credential's value sealed under name from and seals it
// again under name to: the vault binds each value to its name. The vault
// gives it (vault.Resealer); the store cannot open a value itself.
type Reseal func(v SealedValue, from, to string) (SealedValue, error)

// RenameCredentials gives the newest record of each duplicate credential
// name asked the name asked for, all in one write step with the audit
// entry audit makes of them (nil: none), so a call is written whole or not
// at all. With dryRun it only checks, in a read step, and says what it
// would write. It refuses an empty or reserved name, a record asked twice,
// one name asked for two records, a record that is not the newest of a
// duplicate name (the oldest keeps the name its references use), and a
// name any live credential has. A record that holds a value gets it sealed
// again under its new name by reseal. The caller checks the names' form
// (inventory.ValidName) and that a person asked for it.
func RenameCredentials(asks []CredentialRenameAsk, dryRun bool, reseal Reseal, audit func([]CredentialRename) ([]byte, error)) ([]CredentialRename, error) {
	if err := checkRenameAsks(asks); err != nil {
		return nil, err
	}
	d, err := DB(!dryRun)
	if err != nil {
		return nil, storeErr(err)
	}
	var plans []CredentialRename
	step := func(tx *sealdb.Tx) error {
		plans = nil
		st, err := readRows3(tx)
		if err != nil {
			return err
		}
		dups, err := duplicatesOf(tx, st)
		if err != nil {
			return err
		}
		for _, a := range asks {
			var dup *CredentialDuplicate
			var row CredentialRow
			for i := range dups {
				for _, r := range dups[i].Rows {
					if r.ID == a.ID {
						dup, row = &dups[i], r
					}
				}
			}
			if dup == nil {
				return out.Usage("record %s is not a credential that shares its name: `komando doctor --credential-duplicates` lists those", a.ID)
			}
			if !row.Newest {
				return out.Usage("record %s is the older record of its name, which keeps the name its references use: rename the newer one (%s)", a.ID, dup.Rows[len(dup.Rows)-1].ID)
			}
			for _, c := range st.creds {
				if c.Name == a.To {
					return CredentialNameTaken(c.Kind)
				}
			}
			plans = append(plans, CredentialRename{ID: a.ID, Kind: row.Kind, From: dup.Name, To: a.To, Follow: st.reaching(dup.Name, a.ID, false), Resealed: st.creds[a.ID].Value != nil})
		}
		if dryRun {
			return nil
		}
		if err := writeRenames(tx, st, dups, plans, reseal); err != nil {
			return err
		}
		if audit != nil {
			b, err := audit(plans)
			if err != nil {
				return err
			}
			return tx.AppendAudit(b)
		}
		return nil
	}
	if dryRun {
		err = d.View(context.Background(), step)
	} else {
		err = d.Update(context.Background(), step)
	}
	var oe *out.Error
	if err != nil && !errors.As(err, &oe) {
		err = storeErr(err)
	}
	if err != nil {
		return nil, err
	}
	return plans, nil
}

// checkRenameAsks trims asks in place and refuses an empty or reserved
// name, a record asked for twice and one name asked for two records.
func checkRenameAsks(asks []CredentialRenameAsk) error {
	if len(asks) == 0 {
		return out.Usage("give at least one --rename RECORD-ID=NEW-NAME")
	}
	ids, tos := map[string]bool{}, map[string]bool{}
	for i, a := range asks {
		a.ID, a.To = strings.TrimSpace(a.ID), strings.TrimSpace(a.To)
		asks[i] = a
		if a.To == "" {
			return out.Usage("give record %s a name", a.ID)
		}
		if err := ReservedCredential(a.To); err != nil {
			return err
		}
		if ids[a.ID] {
			return out.Usage("record %s is asked for twice: give each record one new name", a.ID)
		}
		if tos[a.To] {
			return out.Usage("two records are asked for one new name: give each its own")
		}
		ids[a.ID], tos[a.To] = true, true
	}
	return nil
}

// writeRenames writes plans in tx: each record under its new name, its
// value sealed again by reseal, then the check that no name is shared but
// the ones dups held before this step.
func writeRenames(tx *sealdb.Tx, st *stored3, dups []CredentialDuplicate, plans []CredentialRename, reseal Reseal) error {
	shared := map[string]bool{}
	for _, d := range dups {
		shared[d.Name] = true
	}
	for i, p := range plans {
		c := *st.creds[p.ID]
		c.Name = p.To
		if c.Value != nil {
			if reseal == nil {
				return errors.New("store: record " + p.ID + " holds a value, and nothing was given to seal it under its new name")
			}
			v, err := reseal(*c.Value, p.From, p.To)
			if err != nil {
				return fmt.Errorf("the value of record %s: %w", p.ID, err)
			}
			c.Value = &v
		}
		b, err := json.Marshal(&c)
		if err != nil {
			return err
		}
		if _, err := tx.Put(KindCredential, p.ID, b); err != nil {
			return err
		}
		plans[i].Written = true
	}
	return checkCredentialNames(tx, shared)
}

// checkCredentialNames is CheckCredentialNames that lets the names in
// shared stay shared: the repair renames one record at a time, and the
// other pairs, made before this step, wait for their own rename. A name
// this step makes shared is still refused.
func checkCredentialNames(tx *sealdb.Tx, shared map[string]bool) error {
	rows, err := tx.List(KindCredential)
	if err != nil {
		return err
	}
	seen := map[string]string{}
	for _, r := range rows {
		var c Credential
		if err := json.Unmarshal(r.Data, &c); err != nil {
			return fmt.Errorf("credential record %s: %w", r.ID, err)
		}
		if c.Name == "" {
			return duplicateNameErr(&DuplicateNameError{IDs: []string{r.ID}, Kinds: []string{c.Kind}})
		}
		if kind, dup := seen[c.Name]; dup && !shared[c.Name] {
			return CredentialNameTaken(kind)
		}
		seen[c.Name] = c.Kind
	}
	return nil
}

// BackupStore copies store.db, as one consistent snapshot, to
// store.db.before-WHAT-TIME beside it, and reads the copy back (its size,
// its readable settings and every record) before it returns: a repair writes only after
// a copy it can go back to.
func BackupStore(what string) (string, error) {
	d, err := DB(false)
	if err != nil {
		return "", storeErr(err)
	}
	base := Path(StoreFile + ".before-" + what + "-" + time.Now().UTC().Format("2006-01-02T15-04-05Z"))
	dst := base
	for i := 2; ; i++ {
		if _, err := os.Lstat(dst); errors.Is(err, os.ErrNotExist) {
			break
		}
		dst = fmt.Sprintf("%s-%d", base, i)
	}
	if err := d.Backup(context.Background(), dst); err != nil {
		return "", err
	}
	fi, err := os.Stat(dst)
	if err != nil || fi.Size() == 0 {
		return "", fmt.Errorf("the copy %s is empty or missing: nothing was changed", dst)
	}
	meta, err := sealdb.Peek(context.Background(), dst)
	if err != nil {
		return "", fmt.Errorf("the copy %s does not read back (%v): nothing was changed", dst, err)
	}
	if err := verifyCopy(dst, meta); err != nil {
		return "", fmt.Errorf("the copy %s does not read back (%v): nothing was changed", dst, err)
	}
	return dst, nil
}

// verifyCopy opens the copy at dst read-only with the store's key and
// reads every record of it.
func verifyCopy(dst string, meta map[string]string) error {
	o, err := open(false, oldCopyOK())
	if err != nil {
		return err
	}
	ks, err := keysFor(o.master, meta["format"])
	if err != nil {
		return err
	}
	cp, err := sealdb.OpenReadOnly(context.Background(), dst, ks.row)
	if err != nil {
		return err
	}
	defer cp.Close()
	_, err = cp.Verify(context.Background())
	return err
}
