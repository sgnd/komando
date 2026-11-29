package cli

import (
	"github.com/sgnd/komando/internal/driver"
	"github.com/sgnd/komando/internal/out"
)

// noteWindowSQL tells the window of this command that the argument text is
// SQL of a conn of kind: the window shows it with the secret literals that
// driver.HideSecrets recognises as [hidden], and the rest in clear. What
// runs is the SQL as typed. "" (SQL read from a file, which the window
// shows as a body) notes nothing.
func noteWindowSQL(cl *call, kind, text string) {
	if text != "" {
		noteWindowArg(cl, text, driver.HideSecrets(kind, text, out.Hidden))
	}
}

// recordSQL puts SQL of a conn of kind in an audit record: the secret
// literals driver.HideSecrets recognises as '***', then what redactSQL
// finds.
func recordSQL(rec map[string]any, kind, q string) {
	rec["sql"] = redactSQL(driver.HideSecrets(kind, q, "***"))
}
