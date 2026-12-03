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
