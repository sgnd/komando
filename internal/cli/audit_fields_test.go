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
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			names := map[string]bool{}
			for h := range holders {
				names[h] = true
			}
			// a variable passed to an audit function holds a record, and so does what a function named ...record... returns
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					if id, ok := c.Fun.(*ast.Ident); ok && callees[id.Name] {
						for _, a := range c.Args {
							if v, ok := a.(*ast.Ident); ok {
								names[v.Name] = true
							}
							addLit(a)
						}
					}
				}
				return true
			})
			if strings.Contains(strings.ToLower(fd.Name.Name), "record") {
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					if r, ok := n.(*ast.ReturnStmt); ok {
						for _, e := range r.Results {
							addLit(e)
						}
					}
					return true
				})
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				a, ok := n.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for i, l := range a.Lhs {
					switch l := l.(type) {
					case *ast.Ident:
						if names[l.Name] && i < len(a.Rhs) {
							addLit(a.Rhs[i])
						}
					case *ast.IndexExpr:
						if id, ok := l.X.(*ast.Ident); ok && names[id.Name] {
							if b, ok := l.Index.(*ast.BasicLit); ok && b.Kind == token.STRING {
								k, _ := strconv.Unquote(b.Value)
								keys[k] = true
							}
						}
					}
				}
				return true
			})
		}
	}
	return keys
}

func isIdent(e ast.Expr, name string) bool { id, ok := e.(*ast.Ident); return ok && id.Name == name }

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
