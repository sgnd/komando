package cli

import (
	"net/url"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/store"
	"github.com/sgnd/komando/internal/vault"
)

// A password the person saved before (`komando credential password add
// NAME`) is a row of the login question of an add form: "Saved password
// NAME". Picking it puts --credential NAME on the line, the flag a typed
// command uses, so the add checks it as it checks a typed one.
//
// A saved password keeps the user it logs in as. Shared with an entry that
// logs in as another user, it would change for the entries that use it,
// which the store refuses (CREDENTIAL_IN_USE). So a form offers only the
// saved passwords that fit: one no entry uses yet, or one whose entries all
// log in as the same user as this one.

// formSavedPrefix starts a login answer that names a saved password.
const formSavedPrefix = "saved:"

// savedPassword is a saved password a form may offer, with the entries
// that log in with it now.
type savedPassword struct {
	name  string
	users []string
}

// formSavedPasswords are the saved passwords an entry that logs in as user
// can take as they are, by name. A key, and komando's own approval seed,
// are never offered.
func formSavedPasswords(st *store.State, user string) []savedPassword {
	if st == nil {
		return nil
	}
	list, err := vault.List()
	if err != nil {
		return nil
	}
	var out []savedPassword
	for _, i := range list {
		if i.Kind == store.CredKey || i.Name == store.ApprovalSeedName {
			continue
		}
		ref := "credential:" + i.Name
		var users []string
		fits := true
		for _, h := range st.Hosts {
			if h.PasswordRef == ref {
				users, fits = append(users, h.Name), fits && h.User == user
			}
		}
		for _, c := range st.Conns {
			if c.PasswordRef == ref {
				users, fits = append(users, c.Name), fits && connURLUser(c.URL) == user
			}
		}
		if fits {
			slices.Sort(users)
			out = append(out, savedPassword{name: i.Name, users: users})
		}
	}
	return out
}

// connURLUser is the user a service's address logs in as, "" for none.
func connURLUser(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return ""
	}
	return u.User.Username()
}

// formSavedRows are the login rows for the saved passwords an entry that
// logs in as user can take (formSavedPasswords).
func formSavedRows(st *store.State, user string) []pickRow {
	var rows []pickRow
	for _, p := range formSavedPasswords(st, user) {
		detail := "a password you saved in komando before"
		if len(p.users) > 0 {
			detail = "saved before, also used by " + strings.Join(p.users, ", ")
		}
		rows = append(rows, pickRow{label: "Saved password " + p.name, detail: detail, value: formSavedPrefix + p.name})
	}
	return rows
}

// formHasSaved: a saved password exists that a form could offer.
func formHasSaved(st *store.State) bool {
	list, err := vault.List()
	if err != nil {
		return false
	}
	return slices.ContainsFunc(list, func(i vault.Info) bool {
		return i.Kind != store.CredKey && i.Name != store.ApprovalSeedName
	})
}

// formSavedName is the saved password a login answer names, or "".
func formSavedName(v string) string {
	n, _ := strings.CutPrefix(v, formSavedPrefix)
	if n == v {
		return ""
	}
	return n
}
