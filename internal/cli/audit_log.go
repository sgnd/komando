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
	rec = typedURLsShown(cl, errorTextsHidden(cl, rec))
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

// typedURLsShown is rec with each URL of the command line (urlWords) shown by
// its scheme and hosts in the fields that hold komando's own arguments and
// messages (auditTargetFields and args): a target, a name or an error may
// repeat one, with its login name and a token in its query. The fields that
// record what ran on a server or in a database (remote, sql, mongo_command,
// with their *_sha256) are evidence and keep it byte for byte.
func typedURLsShown(cl *call, rec map[string]any) map[string]any {
	if cl == nil || cl.out == nil {
		return rec
	}
	var res map[string]any
	for k, v := range rec {
		if !auditTargetFields[k] && k != "args" {
			continue // what ran (remote, sql, ...) and komando's own values stay as they are
		}
		w := mapStrings(v, cl.out.ShowTyped)
		if before, after := jsonText(v), jsonText(w); before == after {
			continue
		}
		if res == nil {
			res = maps.Clone(rec)
		}
		res[k] = w
	}
	if res == nil {
		return rec
	}
	return res
}

// jsonText is v as JSON writes it, to tell whether two values say the same.
func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// mapStrings is v with f applied to every text in it, the keys of a map and the
// fields of a struct too (as JSON reads them).
func mapStrings(v any, f func(string) string) any {
	switch v := v.(type) {
	case string:
		return f(v)
	case []string:
		res := make([]string, len(v))
		for i, s := range v {
			res[i] = f(s)
		}
		return res
	case nil, bool, int, int64, float64:
		return v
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
	var walk func(any) any
	walk = func(x any) any {
		switch x := x.(type) {
		case string:
			return f(x)
		case []any:
			for i, e := range x {
				x[i] = walk(e)
			}
		case map[string]any:
			res := make(map[string]any, len(x))
			for k, e := range x {
				res[f(k)] = walk(e)
			}
			return res
		}
		return x
	}
	return walk(any1)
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
	"database": true, "group": true, "for": true, "spec": true, "profile": true, "profiles": true,
	"exit_codes": true, "error": true, "message": true, "reason": true,
}

// auditKeepFields are the audit fields that are never scrubbed: the command
// that ran and everything an agent or a person chose that the log must hold as
// it was (a path, a command, a query, a key's name), and the fields komando
// itself sets. A new field is in neither list until someone decides which it
// is: auditKeyBug is told of it (TestMain makes it panic), and
// TestEveryAuditKeyIsClassified fails.
var auditKeepFields = map[string]bool{
	"expires": true, "image": true, "limit": true, "partitions": true, "pid": true, "remove": true, "replicas": true, "repo": true, "stop": true, "topics": true, "op": true, "area": true, "verb": true, "delete": true, "key_mode": true, "scrypt_n": true, "from": true, "to": true, // names, versions and paths, never an address a person typed
	"action": true, "actor": true, "actor_claimed": true, "address": true, "after": true, "agent": true,
	"all_users": true, "all_versions": true, "allowed_by_person": true, "approval_code": true, "args": true,
	"asked": true, "asked_in_store_step": true, "asked_in_store_step_command": true, "attach": true,
	"before": true, "blocked": true, "body_sha256": true, "bytes": true, "ca": true, "cache_command": true,
	"client": true, "client_agent": true, "command": true, "committed": true, "confirm": true,
	"confirmed": true, "copied": true, "copy": true, "deleted": true, "deny_rules": true, "device_key": true,
	"digest": true, "dry_run": true, "dst": true, "duration_ms": true, "end": true, "env": true, "event": true,
	"event_invalid": true, "exit_code": true, "file": true, "file_deleted": true, "files": true,
	"fingerprint": true, "fingerprint_checked": true, "first_use": true, "flags": true, "from_address": true,
	"here": true, "id": true, "interactive": true, "kept": true, "key": true, "key_hash": true,
	"key_type": true, "keys": true, "kind": true, "local": true, "method": true, "mfa": true, "mode": true,
	"mongo": true, "mongo_command": true, "mongo_sha256": true, "network": true, "new": true, "new_cert": true,
	"new_passphrase_ref": true, "object": true, "off": true, "ok": true, "old": true, "old_cert": true,
	"old_mode": true, "old_passphrase_ref": true, "older_than": true, "os_user": true, "overwrite": true,
	"partial": true, "passphrase_credential": true, "path": true, "pattern": true, "pod": true, "port": true,
	"prefix": true, "program": true, "questions": true, "read_only": true, "recipe": true, "recipes": true, "remote": true,
	"remote_commands": true, "remote_sha256": true, "removed": true, "removed_entries": true, "renamed": true,
	"replaced": true, "reset": true, "revoked": true, "risk": true, "rows_affected": true, "rule": true,
	"runs": true, "runs_on": true, "safety_key": true, "secret": true, "secret_value_in_input": true,
	"secrets": true, "session": true, "sha256": true, "shell": true, "shell_access": true, "sign_in": true, "snippet": true,
	"source": true, "sql": true, "sql_sha256": true, "src": true, "ssh_command": true, "ssh_gate": true,
	"started": true, "started_from": true, "sudo": true, "switched": true, "topic": true, "ts": true,
	"type": true, "until": true, "updated": true, "via": true, "whole_group": true, "write": true,
	"error_code": true, "left_out": true, // proxy.refused: the refusal's code, how many of it were not written since the last
}

// auditKeyBug is told of a key a record has that is in neither list above: a
// bug, found under test (TestMain makes it panic), never a reason to lose a
// record.
var auditKeyBug = func(string) {}

// scrubRecord is rec with a password typed with a login name taken out of its
// target and error fields (auditTargetFields); rec itself is not changed.
func scrubRecord(rec map[string]any) map[string]any {
	res := make(map[string]any, len(rec))
	for k, v := range rec {
		if !auditTargetFields[k] && !auditKeepFields[k] {
			auditKeyBug(k)
		}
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
