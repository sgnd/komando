package transport

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// A client with KeepHTTPS follows a redirect from https to https and from
// http to http, refuses one from https to plain http before anything is
// sent there, and stops after ten.
func TestKeepHTTPS(t *testing.T) {
	var plainHit atomic.Bool
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "/end", http.StatusFound)
			return
		}
		plainHit.Store(true)
	}))
	t.Cleanup(plain.Close)
	var loop atomic.Int32
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/down":
			http.Redirect(w, r, plain.URL+"/end", http.StatusFound)
		case "/same":
			http.Redirect(w, r, "/end", http.StatusFound)
		case "/loop":
			loop.Add(1)
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	}))
	t.Cleanup(tls.Close)
	c := tls.Client()
	c.CheckRedirect = KeepHTTPS
	get := func(u string) error {
		resp, err := c.Get(u)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(tls.URL + "/same"); err != nil {
		t.Errorf("https to https: %v", err)
	}
	if err := get(plain.URL + "/hop"); err != nil || !plainHit.Load() {
		t.Errorf("http to http: %v", err)
	}
	plainHit.Store(false)
	if err := get(tls.URL + "/down"); err == nil || !strings.Contains(err.Error(), "refusing a redirect from https") {
		t.Errorf("https to http was followed: %v", err)
	}
	if plainHit.Load() {
		t.Error("the plain server got the request")
	}
	if err := get(tls.URL + "/loop"); err == nil || loop.Load() != 10 {
		t.Errorf("a loop of redirects: %v after %d requests", err, loop.Load())
	}
}

// Every HTTP client komando builds says what it does with a redirect
// (CheckRedirect): net/http's default follows one from https to plain
// http and copies the login to it on the same host. Use KeepHTTPS, or a
// rule of the client's own that is at least as strict.
func TestEveryHTTPClientChecksRedirects(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, dir := range []string{"internal", "cmd", "sync"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok || !isHTTPClient(lit.Type) {
					return true
				}
				for _, e := range lit.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "CheckRedirect" {
							return true
						}
					}
				}
				rel, _ := filepath.Rel(root, p)
				t.Errorf("%s:%d: an http.Client without CheckRedirect: set transport.KeepHTTPS", filepath.ToSlash(rel), fset.Position(lit.Pos()).Line)
				return true
			})
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}

func isHTTPClient(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Client" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == "http"
}
