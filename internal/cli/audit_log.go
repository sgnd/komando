package cli

import (
	"bytes"
	"encoding/json"
	"maps"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/auditlog"
	"github.com/sgnd/komando/internal/out"
)

// The audit log is a hash chain: every record carries "prev", the SHA-256 of
// the line before it, so a record edited or removed in the middle shows up
// in `komando audit check` (ISO 27001 A.8.15, NIST SP 800-53 AU-9). Someone
// who can write the file can still rebuild the whole chain or cut its end;
// send the log elsewhere when that matters.

// appendAudit adds one record, under a lock so parallel komando processes
// keep the chain in order (internal/auditlog), and sends it to syslog
// too when the audit_syslog setting names a target.
func appendAudit(cl *call, syslog string, rec map[string]any) error {
	rec = errorTextsHidden(cl, rec)
	line, err := writeAudit(rec)
	if err == nil && syslog != "" {
		sendSyslog(cl, syslog, line, time.Now())
	}
	return err
}

// errorTextsHidden is rec with the printer's hidden words (the words of the
// command line that hold a password) and every login name with a password taken
// out of the texts of an error: error, message and reason.
func errorTextsHidden(cl *call, rec map[string]any) map[string]any {
	if cl == nil || cl.out == nil {
		return rec
	}
	res, cloned := rec, false
	for _, k := range []string{"error", "message", "reason"} {
		s, ok := rec[k].(string)
		if !ok || cl.out.ScrubText(s) == s {
			continue
		}
		if !cloned {
			res, cloned = maps.Clone(rec), true
		}
		res[k] = cl.out.ScrubText(s)
	}
	return res
}

func writeAudit(rec map[string]any) ([]byte, error) { return auditlog.Append(scrubRecord(rec)) }

// auditTargetFields are the fields of an audit record that hold what was
// typed to name a target, a user or a place, and the texts of an error: a
// password typed there with a login name is taken out of them. The fields that
// record the command that ran (remote, cache_command, pattern, recipe, ...)
// are never touched: the log must hold what ran, byte for byte, with the
// redaction the command text always had.
var auditTargetFields = map[string]bool{
	"hosts": true, "conns": true, "vpns": true, "targets": true, "target": true, "user": true, "users": true,
	"group": true, "for": true, "spec": true, "profile": true, "profiles": true,
	"exit_codes": true, "error": true, "message": true, "reason": true,
}

// scrubRecord is rec with a password typed with a login name taken out of its
// target and error fields (auditTargetFields); rec itself is not changed.
func scrubRecord(rec map[string]any) map[string]any {
	res := make(map[string]any, len(rec))
	for k, v := range rec {
		if auditTargetFields[k] {
			v = scrubValue(v, k != "error" && k != "message" && k != "reason")
		}
		res[k] = v
	}
	return res
}

// scrubValue is v with out.ScrubPairs applied to every text in it, the keys of
// a map and the fields of a struct too. A text that is one typed target or
// name (whole) is hidden whole when it holds a login name with a password, a
// space in the password included; a text of an error is scrubbed inside.
func scrubValue(v any, whole bool) any {
	switch v := v.(type) {
	case nil:
		return nil
	case string:
		return scrubText(v, whole)
	case []string:
		res := make([]string, len(v))
		for i, s := range v {
			res[i] = scrubText(s, whole)
		}
		return res
	}
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var any1 any
	if dec.Decode(&any1) != nil {
		return v
	}
	return scrubJSON(any1, whole)
}

func scrubText(s string, whole bool) string {
	if whole && out.HoldsPairAt(s) {
		return out.Hidden
	}
	return out.ScrubPairs(s)
}

func scrubJSON(v any, whole bool) any {
	switch v := v.(type) {
	case string:
		return scrubText(v, whole)
	case []any:
		for i, e := range v {
			v[i] = scrubJSON(e, whole)
		}
	case map[string]any:
		res := make(map[string]any, len(v))
		for k, e := range v {
			res[scrubText(k, whole)] = scrubJSON(e, whole)
		}
		return res
	}
	return v
}

// verifyAudit checks the store's audit records (internal/auditlog).
func verifyAudit() (auditlog.Check, error) { return auditlog.Verify() }

func auditVerifyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "verify",
		Short: "Check that no audit record was changed, added or removed outside komando",
		Args:  cobra.NoArgs,
		RunE: inCall(func(cl *call, cmd *cobra.Command, _ []string) error {
			r, err := verifyAudit()
			if err != nil {
				return err
			}
			if !r.OK {
				cl.out.Print("audit.check", r, &out.Error{Code: "AUDIT_TAMPERED", Exit: out.ExitError,
					Message: "the audit log chain is broken at line " + strconv.Itoa(r.FirstBroken),
					Hint:    "keep a copy of the file and find out who changed it; komando keeps adding records after it"})
				return exitCode(out.ExitError)
			}
			cl.out.Print("audit.check", r, nil)
			return nil
		}),
	}
}
