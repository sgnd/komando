package cli

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
)

// noteWindowSQL tells the window of this command that the argument text is
// SQL of a conn of kind: the window shows it with the content of each
// password, key or token literal as [hidden] (driver.HideSecrets), and
// SQL whose secrets cannot be hidden for sure gets no window, as a script
// with a secret gets none. What runs is the SQL as typed. "" (SQL read
// from a file, which the window shows as a body) notes nothing.
func noteWindowSQL(cl *call, kind, text string) {
	if text == "" {
		return
	}
	shown, err := driver.HideSecrets(kind, text, out.Hidden)
	if err != nil {
		noteWindowArg(cl, text, "", err.Error())
		return
	}
	noteWindowArg(cl, text, shown, "")
}

// recordSQL puts SQL of a conn of kind in an audit record: secret literals
// hidden as '***' (driver.HideSecrets), then what redactSQL finds. SQL
// whose secrets cannot be hidden for sure is kept by its SHA-256 only, as
// the setting audit_sql hash keeps it.
func recordSQL(rec map[string]any, kind, q string) {
	if s, err := driver.HideSecrets(kind, q, "***"); err == nil {
		rec["sql"] = redactSQL(s)
		return
	}
	sum := sha256.Sum256([]byte(q))
	rec["sql_sha256"] = hex.EncodeToString(sum[:])
}
