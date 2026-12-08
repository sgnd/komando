package cli

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// acceptOldCopy is `doctor --accept-old-copy`: after a restore from a
// backup on purpose, the keychain's number is set back to the store's, so
// komando uses the restored folder. A person at a terminal only, with a
// yes: an agent or a script could otherwise undo the protection.
func acceptOldCopy(cl *call) error {
	if cl.isAgent() || !cl.interactive() {
		return out.Errf(out.ExitPolicy, "NEEDS_PERSON",
			"a person runs `komando doctor --accept-old-copy` in their own terminal",
			"accepting an older copy of komando's folder is for a person at a terminal")
	}
	have, kept, guarded, old, err := store.CopyState()
	if err != nil && !old {
		return err
	}
	if !guarded || !old {
		cl.out.Print("doctor.accept-old-copy", map[string]any{"accepted": false, "note": "nothing to accept: the folder is not older than the keychain remembers"}, nil)
		return nil
	}
	if cl.dryRun() {
		cl.out.Print("doctor.accept-old-copy", map[string]any{"accepted": false, "would_accept": have, "keychain": kept}, nil)
		return nil
	}
	q := "komando's folder is an older copy (change " + strconv.FormatUint(have, 10) + ", the keychain remembers " + strconv.FormatUint(kept, 10) + "). Use it from now on?"
	if _, serr := os.Stat(store.Path(store.StoreFile)); os.IsNotExist(serr) {
		q = "store.db is missing (the keychain remembers its change " + strconv.FormatUint(kept, 10) + "). Start an empty store, without its servers, secrets and pinned host keys?"
	}
	if !confirmYes(cl, q) {
		return cl.policyStop(out.Errf(out.ExitError, "CANCELLED", "run `komando doctor --accept-old-copy` again to be asked again", "%s", "the older copy was not accepted; nothing was changed in "+store.Home()))
	}
	from, err := store.AcceptOldCopy(have)
	if err != nil {
		return err
	}
	auditEvent(cl, nil, "doctor.accept-old-copy", nil, "", true, map[string]any{"from": from, "to": have})
	cl.out.Print("doctor.accept-old-copy", map[string]any{"accepted": true, "from": from, "to": have}, nil)
	return nil
}

// lookAtOldCopy lets this command open an old copy to look at it, until
// the function it returns is called.
func lookAtOldCopy(cl *call) func() {
	was := cl.oldCopy.Swap(true)
	return func() { cl.oldCopy.Store(was) }
}

// oldCopyWhy says what an old copy of the store is and why it should go.
func oldCopyWhy(c store.OldCopy) string {
	if c.Kind == "repair copy" {
		return "is the copy a repair of the store made first: it holds every secret of the store as it was then"
	}
	return "holds every secret as it was before komando moved its store to format 3, and opens only with komando " + store.LastFormat2Release
}

// removeOldCopyWay is how an old copy goes: a person runs doctor's flag, or
// pastes the line that removes that one file; an AI agent, which the guard
// keeps away from komando's folder, tells the person.
func removeOldCopyWay(agent bool, name string) string {
	if agent {
		return "tell the person to run `komando doctor --remove-old-copies` in their own terminal"
	}
	return "run `komando doctor --remove-old-copies`, or remove this one file yourself: " + removeFileLine(store.Path(name))
}

// removeFileLine is the line a person pastes to remove the file p, its
// full path quoted.
func removeFileLine(p string) string {
	if runtime.GOOS == "windows" {
		return "`Remove-Item -LiteralPath '" + strings.ReplaceAll(p, "'", "''") + "'`"
	}
	return "`rm '" + strings.ReplaceAll(p, "'", `'\''`) + "'`"
}

func daysOld(t time.Time) int { return int(time.Since(t).Hours() / 24) }

// oldCopiesCheck is doctor's line for each old copy of the store, with its
// age and the way to remove it.
func oldCopiesCheck(cl *call, add func(name string, ok, warn bool, detail string, fix ...string)) {
	cs, err := store.OldCopies()
	if err != nil {
		add("backups", false, true, "the old copies of the store could not be listed: "+err.Error())
		return
	}
	for _, c := range cs {
		add("backups", false, true, c.Name+" ("+strconv.Itoa(daysOld(c.Modified))+" days old) "+oldCopyWhy(c)+": once this komando works for you, "+removeOldCopyWay(cl.isAgent(), c.Name))
	}
}

// oldCopyRow is one old copy as `doctor --remove-old-copies` shows it.
type oldCopyRow struct {
	store.OldCopy
	DaysOld int `json:"days_old"`
}

// oldCopiesResult is the output of `doctor --remove-old-copies`.
type oldCopiesResult struct {
	Copies  []oldCopyRow `json:"copies"`
	Removed []string     `json:"removed,omitempty"`
	DryRun  bool         `json:"dry_run,omitempty"`
}

func (r oldCopiesResult) Text() string {
	if len(r.Copies) == 0 {
		return "no old copies of the store in " + store.Home() + "\n"
	}
	if len(r.Removed) > 0 { // the list was shown before the question
		return "removed " + strconv.Itoa(len(r.Removed)) + " old cop" + copyPlural(len(r.Removed), "y", "ies") + ": " + strings.Join(r.Removed, ", ") + "\n"
	}
	var b strings.Builder
	for _, c := range r.Copies {
		fmt.Fprintf(&b, "%s  %s  %s  %d days old\n", c.Name, c.Kind, term.HumanBytes(c.Size), c.DaysOld)
	}
	if r.DryRun {
		b.WriteString("would remove " + strconv.Itoa(len(r.Copies)) + " old cop" + copyPlural(len(r.Copies), "y", "ies") + "; nothing was removed\n")
	}
	return b.String()
}

func copyPlural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// removeOldCopies is `doctor --remove-old-copies`: a person at a terminal
// sees each old copy with its size and age and says yes before they go.
// An AI agent or a script is refused; a dry run shows them only.
func removeOldCopies(cl *call) error {
	if cl.isAgent() || !cl.interactive() {
		return out.Errf(out.ExitPolicy, "NEEDS_PERSON",
			"a person runs `komando doctor --remove-old-copies` in their own terminal",
			"removing old copies of the store, which hold every secret, is for a person at a terminal").NoFlag()
	}
	if err := storeOpensWithoutOldCopies(); err != nil {
		return err
	}
	cs, err := store.OldCopies()
	if err != nil {
		return err
	}
	res := oldCopiesResult{DryRun: cl.dryRun()}
	for _, c := range cs {
		res.Copies = append(res.Copies, oldCopyRow{OldCopy: c, DaysOld: daysOld(c.Modified)})
	}
	if len(cs) == 0 || cl.dryRun() {
		cl.out.Print("doctor.remove-old-copies", res, nil)
		return nil
	}
	fmt.Fprint(cl.out.Err, res.Text())
	q := "Remove these " + strconv.Itoa(len(cs)) + " old cop" + copyPlural(len(cs), "y", "ies") + " of the store? Each holds every secret as it was then."
	if !confirmYes(cl, q) {
		return cl.policyStop(out.Errf(out.ExitError, "CANCELLED", "run `komando doctor --remove-old-copies` again to be asked again", "%s", "no old copy was removed"))
	}
	names := make([]string, len(cs))
	for i, c := range cs {
		names[i] = c.Name
	}
	res.Removed, err = store.RemoveOldCopies(names)
	auditEvent(cl, nil, "doctor.remove-old-copies", nil, "", err == nil, map[string]any{"removed": res.Removed})
	if err != nil && len(res.Removed) > 0 {
		return fmt.Errorf("removed %s, then stopped: %w", strings.Join(res.Removed, ", "), err)
	}
	if err != nil {
		return err
	}
	cl.out.Print("doctor.remove-old-copies", res, nil)
	return nil
}

// storeOpensWithoutOldCopies refuses to remove old copies while the store
// does not open, or is not there: after a repair that went wrong, an old
// copy may be the only way back.
func storeOpensWithoutOldCopies() error {
	why := ""
	if _, err := os.Stat(store.Path(store.StoreFile)); errors.Is(err, os.ErrNotExist) {
		why = "there is no " + store.StoreFile
	} else if _, err := store.Load(); err != nil {
		why = "the store does not open (" + err.Error() + ")"
	}
	if why == "" {
		return nil
	}
	return out.Errf(out.ExitPolicy, "STORE_REPAIR_REQUIRED", "run `komando doctor` first and repair the store; remove the old copies once it opens",
		"%s, so no old copy was removed: one may be the only way back to your secrets", why)
}
