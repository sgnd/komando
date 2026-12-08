package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// auditRecordKeys are every key the code writes into an audit record: the
// string keys of a map literal that is passed to audit, auditRun, auditEvent or
// auditRecord (inside withRecipe too) or is held in rec, extra or withName, and
// of rec["key"], extra["key"] and withName["key"] assignments.
func auditRecordKeys(t *testing.T) map[string]bool {
	t.Helper()
	keys := map[string]bool{}
	holders := map[string]bool{"rec": true, "extra": true, "withName": true}
	callees := map[string]bool{"audit": true, "auditRun": true, "auditEvent": true, "auditRecord": true, "withRecipe": true}
	addLit := func(n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if mt, ok := cl.Type.(*ast.MapType); !ok || !isIdent(mt.Key, "string") || !isIdent(mt.Value, "any") {
				return true
			}
			for _, e := range cl.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if b, ok := kv.Key.(*ast.BasicLit); ok && b.Kind == token.STRING {
						k, _ := strconv.Unquote(b.Value)
						keys[k] = true
					}
				}
			}
			return false // the values of a record are not keys of it
		})
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range entries {
		if !strings.HasSuffix(de.Name(), ".go") || strings.HasSuffix(de.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), de.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if id, ok := n.Fun.(*ast.Ident); ok && callees[id.Name] {
					for _, a := range n.Args {
						addLit(a)
					}
				}
			case *ast.AssignStmt:
				for i, l := range n.Lhs {
					switch l := l.(type) {
					case *ast.Ident:
						if holders[l.Name] && i < len(n.Rhs) {
							addLit(n.Rhs[i])
						}
					case *ast.IndexExpr:
						if id, ok := l.X.(*ast.Ident); ok && holders[id.Name] {
							if b, ok := l.Index.(*ast.BasicLit); ok && b.Kind == token.STRING {
								k, _ := strconv.Unquote(b.Value)
								keys[k] = true
							}
						}
					}
				}
			}
			return true
		})
	}
	return keys
}

func isIdent(e ast.Expr, name string) bool { id, ok := e.(*ast.Ident); return ok && id.Name == name }

// auditKeepFields are the audit fields that are never scrubbed: the command
// that ran and everything an agent or a person chose that the log must hold as
// it was (a path, a command, a query, a key's name), and the fields komando
// itself sets. A new field is not in either list until someone decides which it
// is; the test below fails until then.
var auditKeepFields = map[string]bool{
	"from": true, "to": true, // names, versions and paths, never an address a person typed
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
	"prefix": true, "program": true, "read_only": true, "recipe": true, "recipes": true, "remote": true,
	"remote_commands": true, "remote_sha256": true, "removed": true, "removed_entries": true, "renamed": true,
	"replaced": true, "reset": true, "revoked": true, "risk": true, "rows_affected": true, "rule": true,
	"runs": true, "runs_on": true, "safety_key": true, "secret": true, "secret_value_in_input": true,
	"secrets": true, "session": true, "sha256": true, "shell": true, "shell_access": true, "snippet": true,
	"source": true, "sql": true, "sql_sha256": true, "src": true, "ssh_command": true, "ssh_gate": true,
	"started": true, "started_from": true, "sudo": true, "switched": true, "topic": true, "ts": true,
	"type": true, "until": true, "updated": true, "via": true, "whole_group": true, "write": true,
}

// Every key an audit record can have is either one the scrub reads
// (auditTargetFields: what names a target, a user or a place, and error texts)
// or one it keeps as written (auditKeepFields). A key in neither fails here, so
// a new field is placed on purpose, and a key that holds a path, a command or
// anything an agent chose is never one the scrub touches.
func TestEveryAuditKeyIsClassified(t *testing.T) {
	var unknown []string
	for k := range auditRecordKeys(t) {
		if !auditTargetFields[k] && !auditKeepFields[k] {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	if len(unknown) > 0 {
		t.Errorf("audit keys that are in neither auditTargetFields nor auditKeepFields: %q", unknown)
	}
	for k := range auditTargetFields {
		if auditKeepFields[k] {
			t.Errorf("%q is in both lists", k)
		}
	}
	// the fields that can hold a path, a command or what an agent chose are kept
	for _, k := range []string{"remote", "remote_commands", "cache_command", "pattern", "recipe", "sql", "file", "src", "dst", "ssh_command", "files", "path"} {
		if auditTargetFields[k] {
			t.Errorf("%q holds what ran or what an agent chose and must not be scrubbed", k)
		}
	}
	if len(slices.Collect(func(yield func(string) bool) {
		for k := range auditRecordKeys(t) {
			if !yield(k) {
				return
			}
		}
	})) < 30 {
		t.Error("the walk found too few audit keys")
	}
}
