package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The stored copy of a command has one builder, out.StoreRun. Three rules
// keep every copy on it:
//
//  1. Only out.StoreRun makes a record that holds anything: StoredRun's
//     fields are unexported, and the masking functions for a command
//     (maskArgs, maskScript, hideScript) are unexported in out. The
//     compiler enforces both.
//  2. The audit log's remote is written only by auditRun, from a record:
//     every other call of audit, auditEvent and auditRecord passes "", or
//     is one of reviewedLabels, a label that holds no command
//     (TestAuditRemoteComesFromARecord).
//  3. The approval hints of every window state name the command with
//     hintLine, never commandLine (TestApprovalHintsUseTheStoredLine).
//  4. Every other field of an audit record that is written from a value
//     the code computes (not a literal) has a key in reviewedAuditKeys, and
//     only reviewedAppenders call appendAudit (TestAuditFieldsAreReviewed):
//     a new copy of a command through another field turns it red.
//
// What no rule can see is a JSON field or a hint filled with raw text.
// Those places are, by name: execData's and opsData's command fields
// (runFleet, collectOps, attachSessions: a label), fleetDryRun's and
// opsDryRun's plans, clusterExecShown, cluster run's would_run, execLine's
// timeout and lost-connection hints, komandoFlagsAfterDash's hint, the
// --read-only refusal (readOnlyCheck), storedLine (the stored question,
// ssh-gate's twin, hintLine), pluginShown and the session records
// (sessionRun.start). everyCopy builds each of them through the code, and
// TestStoredCopiesHoldNoSecretProperty checks every field of each.

// reviewedLabels are the functions whose audit remote is a label komando
// writes, not a copy of a command: --attach ID and --attach ID --stop (a
// session's ID, the command's own record was written at its start), and
// snippet NAME for a conn's snippet (its text is a query, not a command
// line). A new one fails here until it is reviewed.
var reviewedLabels = map[string]int{
	"attachSessions":  2,
	"changeSession":   2,
	"runSnippetEntry": 2,
	"auditRun":        1, // the one writer from a record
	"audit":           1, // these two pass their own remote on to auditRecord
	"auditEvent":      2,
}

// remoteArg is the index of the remote argument of each audit writer.
var remoteArg = map[string]int{"audit": 4, "auditEvent": 4, "auditRecord": 5}

// programFiles are the parsed program files (no tests) of internal/cli.
func programFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	files := map[string]*ast.File{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files[p] = f
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// callName is the name a call calls: f for f(...), x.f for x.f(...).
func callName(c *ast.CallExpr) string {
	switch fn := c.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		return fn.Sel.Name
	}
	return ""
}

func TestAuditRemoteComesFromARecord(t *testing.T) {
	got := map[string]int{}
	for p, f := range programFiles(t) {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				at, writer := remoteArg[callName(c)]
				if !writer || len(c.Args) <= at {
					return true
				}
				if lit, ok := c.Args[at].(*ast.BasicLit); ok && lit.Value == `""` {
					return true
				}
				if _, reviewed := reviewedLabels[fn.Name.Name]; !reviewed {
					t.Errorf("%s: %s passes a remote of its own to %s: build the command's record with out.StoreRun and write it with auditRun", p, fn.Name.Name, callName(c))
				}
				got[fn.Name.Name]++
				return true
			})
		}
	}
	names := make([]string, 0, len(reviewedLabels))
	for n := range reviewedLabels {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if got[n] != reviewedLabels[n] {
			t.Errorf("%s writes the audit's remote itself %d times, %d reviewed: review the change and update reviewedLabels", n, got[n], reviewedLabels[n])
		}
	}
}

func TestApprovalHintsUseTheStoredLine(t *testing.T) {
	for p, f := range programFiles(t) {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name != "approvalHint" {
				continue
			}
			hints := 0
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					switch callName(c) {
					case "commandLine":
						t.Errorf("%s: approvalHint names the command with commandLine: use hintLine, which an AI agent's and JSON output get as the audit stores it", p)
					case "hintLine":
						hints++
					}
				}
				return true
			})
			if hints != 4 {
				t.Errorf("%s: approvalHint calls hintLine %d times, want 4 (window-failed, needs-code, ax-trusted, no-screen)", p, hints)
			}
			return
		}
	}
	t.Fatal("approvalHint not found")
}

// reviewedAuditKeys are the keys of an audit record's extra fields that
// are written from a computed value, each with why it holds no copy of a
// command (or which builder made it). A key found in an audit writer's
// extra (its map literal, the variable passed and that variable's index
// assignments in the same function) and missing here fails.
var reviewedAuditKeys = map[string]string{
	"blocked":         "an error code",
	"exit_codes":      "exit codes per server",
	"sudo":            "a flag",
	"conns":           "conn names",
	"removed":         "names of old copies of the store, files komando made beside it",
	"risk":            "a risk level",
	"pod":             "a pod's name",
	"session":         "a session ID",
	"sign_in":         "how a VPN sign-in was shown: app, window, paste or none",
	"error_code":      "proxy.refused: the refusal's code, one of netx's two constants (OWN_ADDRESS_DENIED, FAR_OWN_ADDRESS_DENIED); never the destination a client asked for",
	"left_out":        "proxy.refused: a count of refusals of the same code not written since the last record",
	"questions":       "the kinds of the questions the app answered, from loginq's fixed list (password, code, text, choice, notice), at most 8 per server step and 2 steps; never a text, an option or an answer",
	"started":         "a flag",
	"attach":          "session IDs",
	"stop":            "a signal name",
	"pid":             "a process ID",
	"recipe":          "a snippet's name",
	"read_only":       "a flag",
	"remote_commands": "the record's names (auditRun, out.StoreRun)",
	"remote_sha256":   "the record's hash (auditRun, out.StoreRun)",
	// names, flags, counts and paths: no command
	"action": "a conn add's action", "address": "a server's address", "all_users": "a flag", "args": "a count of SQL arguments",
	"bytes": "a count", "ca": "a CA's name", "committed": "a flag", "copied": "files copied", "deleted": "files deleted",
	"updated": "files updated", "digest": "an image digest", "dst": "a path", "src": "a path", "path": "a path", "file": "a path",
	"env": "variable names only", "error": "an error code", "event_invalid": "an event's name", "file_deleted": "a flag",
	"files": "file names", "fingerprint": "a key's fingerprint", "flags": "flag names", "for": "what a secret is for",
	"from": "a registry reference or a passphrase's source", "to": "a registry reference or a passphrase's target",
	"from_address": "an address", "group": "a group's name", "hosts": "server names", "id": "a tunnel's ID",
	"interactive": "a flag", "key": "a key's name", "key_mode": "how the store key is kept", "key_type": "a key type",
	"keys": "key names", "kind": "a kind", "local": "a local address", "mfa": "a flag", "mode": "an export mode",
	"new_cert": "a path", "old_cert": "a path", "new_passphrase_ref": "a vault reference", "old_passphrase_ref": "a vault reference",
	"object": "a cluster object's name", "off": "a rule switch", "passphrase_credential": "a credential's name",
	"port": "a port", "profile": "a profile's name", "profiles": "profile names", "program": "a program's path",
	"recipes": "snippet names", "removed_entries": "a count", "replaced": "a flag", "reset": "a flag",
	"rows_affected": "a count", "scrypt_n": "a cost factor", "secret": "a secret's name", "secret_value_in_input": "a flag",
	"secrets": "secret names", "sha256": "a file's hash", "snippet": "a snippet's name", "source": "an import's source file",
	"spec": "a tunnel's ports", "sql_sha256": "a statement's hash", "mongo_sha256": "a statement's hash",
	"started_from": "where a reveal started", "targets": "server names", "type": "a key type", "until": "a time",
	"user": "a user's name", "via": "how a reveal was allowed", "vpns": "VPN names", "whole_group": "a flag", "write": "a flag",
	// komando's own settings and rules: no command
	"before": "a policy rule's switch", "after": "a policy rule's switch", "rule": "a policy rule's ID", "pattern": "a deny pattern",
	"deny_rules": "deny patterns of an import", "old": "a setting's old value", "new": "a setting's new value",
	// the database and cache leaves' own statements, masked there: no shell command
	"cache_command": "the cache command's name only", "mongo_command": "the mongo command's name only",
	"mongo": "the mongo statement as the database leaf keeps it", "sql": "the statement as the database leaf masks it",
	"message": "a stop's message, Printer.Stored in auditRecord",
}

// reviewedAppenders call appendAudit: the one writer and the two of
// ssh-gate, which write their own records (gateAudit stores ssh_command
// from storedLine's twin and Printer.Stored).
var reviewedAppenders = map[string]bool{"auditRecord": true, "gateAudit": true, "gateSessionWrite": true}

func TestAuditFieldsAreReviewed(t *testing.T) {
	found := map[string]string{}
	for p, f := range programFiles(t) {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch name := callName(c); {
				case name == "appendAudit" && !reviewedAppenders[fn.Name.Name]:
					t.Errorf("%s: %s calls appendAudit: write the record with audit or auditRun", p, fn.Name.Name)
				case name == "audit" || name == "auditEvent" || name == "auditRun" || name == "auditRecord":
					if len(c.Args) == 0 {
						return true
					}
					for _, k := range computedKeys(fn.Body, c.Args[len(c.Args)-1]) {
						found[k] = p + ": " + fn.Name.Name
					}
				}
				return true
			})
		}
	}
	for k, where := range found {
		if _, ok := reviewedAuditKeys[k]; !ok {
			t.Errorf("%s writes the audit field %q from a computed value: review that it holds no copy of a command (build one with out.StoreRun) and add it to reviewedAuditKeys", where, k)
		}
	}
}

// computedKeys are the keys of the extra argument e of an audit writer in
// body whose value is not a literal: e's map literal, the map literal of
// the variable e names and that variable's index assignments, and the
// same inside a call that wraps them (withRecipe(map..., r)).
func computedKeys(body *ast.BlockStmt, e ast.Expr) []string {
	var keys []string
	lit := func(cl *ast.CompositeLit) {
		for _, el := range cl.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok && !literal(kv.Value) {
				if k, ok := kv.Key.(*ast.BasicLit); ok {
					keys = append(keys, strings.Trim(k.Value, `"`))
				}
			}
		}
	}
	var walk func(ast.Expr)
	walk = func(e ast.Expr) {
		switch v := e.(type) {
		case *ast.CompositeLit:
			lit(v)
		case *ast.CallExpr:
			for _, a := range v.Args {
				walk(a)
			}
		case *ast.Ident:
			ast.Inspect(body, func(n ast.Node) bool {
				as, ok := n.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for i, l := range as.Lhs {
					switch lv := l.(type) {
					case *ast.Ident:
						if lv.Name == v.Name && i < len(as.Rhs) {
							if cl, ok := as.Rhs[i].(*ast.CompositeLit); ok {
								lit(cl)
							}
						}
					case *ast.IndexExpr:
						if id, ok := lv.X.(*ast.Ident); ok && id.Name == v.Name && i < len(as.Rhs) && !literal(as.Rhs[i]) {
							if k, ok := lv.Index.(*ast.BasicLit); ok {
								keys = append(keys, strings.Trim(k.Value, `"`))
							}
						}
					}
				}
				return true
			})
		}
	}
	walk(e)
	return keys
}

// literal says that e is a literal value: a string, number, true, false
// or nil.
func literal(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return v.Name == "true" || v.Name == "false" || v.Name == "nil"
	}
	return false
}
