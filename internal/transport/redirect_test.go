package transport

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
		case "/chain": // https, then https, then plain http
			http.Redirect(w, r, "/down", http.StatusFound)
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
	if err := get(tls.URL + "/chain"); err == nil || !strings.Contains(err.Error(), "refusing a redirect from https") {
		t.Errorf("https to https to http was followed: %v", err)
	}
	if plainHit.Load() {
		t.Error("the plain server got the request")
	}
	if err := get(tls.URL + "/loop"); err == nil || loop.Load() != 10 {
		t.Errorf("a loop of redirects: %v after %d requests", err, loop.Load())
	}
}

// Client refuses a redirect from https to plain http at once, also after
// an https hop and from a 307, and its error names only the target's scheme
// and host: a signature in the query stays out of errors and logs.
func TestClientRefusesADowngrade(t *testing.T) {
	var plainHit atomic.Bool
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { plainHit.Store(true) }))
	t.Cleanup(plain.Close)
	const secret = "made-up-signature-value"
	signed := plain.URL + "/blob/sha256:abc?X-Amz-Signature=" + secret + "&X-Amz-Credential=made-up"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/down":
			http.Redirect(w, r, signed, http.StatusFound)
		case "/down307":
			http.Redirect(w, r, signed, http.StatusTemporaryRedirect)
		case "/hop":
			http.Redirect(w, r, "/down", http.StatusFound) // https, then http
		}
	}))
	t.Cleanup(srv.Close)
	tr, _ := HTTPTransport(srv.Client().Transport)
	c := Client(tr, 5*time.Second)
	for _, path := range []string{"/down", "/down307", "/hop"} {
		resp, err := c.Get(srv.URL + path)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s: the redirect to http was followed", path)
		}
		var d *DowngradeError
		if !errors.As(err, &d) || d.Target != "http://"+strings.TrimPrefix(plain.URL, "http://") {
			t.Errorf("%s: %v, want a refusal naming %s", path, err, plain.URL)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "/blob") {
			t.Errorf("%s: the error shows the target's path or query: %v", path, err)
		}
	}
	if plainHit.Load() {
		t.Error("the plain server got a request")
	}
}

// Every HTTP client komando builds keeps https on a redirect: one that
// follows redirects is made with Client (its transport refuses the
// downgrade, its rule is KeepHTTPS), and any other says it never follows
// one, or names a rule that ends in KeepHTTPS. net/http's default follows
// from https to plain http and copies the login on the same host.
func TestEveryHTTPClientChecksRedirects(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, dir := range []string{"internal", "cmd", "sync"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "internal/transport/") {
				return nil // Client itself
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, problem := range redirectProblems(t, rel, string(src)) {
				t.Error(problem)
			}
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}

// The check itself: a rule that follows everything, KeepHTTPS without
// Client's transport, and a client without a rule are found; Client, a
// rule that never follows and one that ends in KeepHTTPS are not.
func TestRedirectProblemsSeesEachForm(t *testing.T) {
	for src, bad := range map[string]bool{
		`var c = &http.Client{}`: true,
		`var c = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}`:                                                      true,
		`var c = &http.Client{CheckRedirect: transport.KeepHTTPS}`:                                                                                            true,
		`func f(c *http.Client) { c.CheckRedirect = func(*http.Request, []*http.Request) error { return nil } }`:                                              true,
		`func f(c *http.Client) { c.CheckRedirect = nil }`:                                                                                                    true,
		`var c = transport.Client(tr, 0)`:                                                                                                                     false,
		`var c = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}`:                                  false,
		`func f(c *http.Client) { c.CheckRedirect = func(r *http.Request, v []*http.Request) error { if x { return e }; return transport.KeepHTTPS(r, v) } }`: false,
		`var c = &http.Client{CheckRedirect: plain.CheckRedirect}`:                                                                                            false,
		`var c = new(http.Client)`:                               true,
		`var c http.Client`:                                      true,
		"import nethttp \"net/http\"\nvar c = &nethttp.Client{}": true,
	} {
		if got := len(redirectProblems(t, "p.go", "package p\n"+src)) > 0; got != bad {
			t.Errorf("%s: problem %v, want %v", src, got, bad)
		}
	}
}

// namedRules are redirect rules written as functions of their own, each
// stricter than KeepHTTPS.
var namedRules = map[string]string{
	"httpsOnlyRedirect": "komando update: https only, from the first request on, and it sends no login",
}

// redirectProblems lists the HTTP clients in src that may follow a
// redirect from https to plain http.
func redirectProblems(t *testing.T, file, src string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var problems []string
	add := func(n ast.Node, what string) {
		problems = append(problems, fmt.Sprintf("%s:%d: %s: build it with transport.Client, or give it a rule that never follows or ends in transport.KeepHTTPS", file, fset.Position(n.Pos()).Line, what))
	}
	pkg := "http" // the name net/http has in this file
	for _, imp := range f.Imports {
		if imp.Path.Value == `"net/http"` && imp.Name != nil {
			pkg = imp.Name.Name
		}
	}
	isHTTPClient := func(e ast.Expr) bool { return isClientType(e, pkg) }
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "new" && len(n.Args) == 1 && isHTTPClient(n.Args[0]) {
				add(n, "new(http.Client), a client with net/http's own redirect rule")
			}
		case *ast.ValueSpec:
			if n.Type != nil && isHTTPClient(n.Type) {
				add(n, "a variable of type http.Client, a client with net/http's own redirect rule")
			}
		case *ast.CompositeLit:
			if !isHTTPClient(n.Type) {
				return true
			}
			rule := ast.Expr(nil)
			for _, e := range n.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "CheckRedirect" {
						rule = kv.Value
					}
				}
			}
			if !safeRule(rule) {
				add(n, "an http.Client that may follow a redirect to plain http")
			}
		case *ast.AssignStmt:
			for i, l := range n.Lhs {
				if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "CheckRedirect" && i < len(n.Rhs) && !safeRule(n.Rhs[i]) {
					add(n, "a CheckRedirect that may follow a redirect to plain http")
				}
			}
		}
		return true
	})
	return problems
}

// safeRule: a rule that never returns nil (it follows nothing, or ends in
// KeepHTTPS), another client's rule (checked where that client is made),
// or a named rule on the list.
func safeRule(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.FuncLit:
		allows := false
		ast.Inspect(e.Body, func(n ast.Node) bool {
			if r, ok := n.(*ast.ReturnStmt); ok && len(r.Results) == 1 {
				if id, ok := r.Results[0].(*ast.Ident); ok && id.Name == "nil" {
					allows = true
				}
			}
			return true
		})
		return !allows
	case *ast.SelectorExpr:
		return e.Sel.Name == "CheckRedirect"
	case *ast.Ident:
		_, ok := namedRules[e.Name]
		return ok
	}
	return false
}

// sdkClients are the places where a library builds an HTTP client of its
// own, and how each keeps https on a redirect. The test sees only the
// constructors listed here: a library that is new to komando, or a client
// a listed library builds inside a call (the AWS container credentials),
// passes unseen. So a new library that speaks HTTP gets its line here when
// it comes in, with the reason it is safe, or transport.Client.
var sdkClients = []struct {
	pattern *regexp.Regexp
	files   map[string]string // file: what makes it safe, a word the file must hold
}{
	{regexp.MustCompile(`config\.LoadDefaultConfig\(`), map[string]string{"internal/cloud/aws.go": "awsHTTPClient"}},
	{regexp.MustCompile(`(ssooidc|awssso|sso)\.New\(`), map[string]string{"internal/cloud/awslogin.go": "HTTPClient: awsHTTPClient"}},
	{regexp.MustCompile(`mongo\.Connect\(`), map[string]string{"internal/dbx/mongo.go": "SetHTTPClient(transport.Client"}},
	// minio-go's client follows no redirect at all (its own CheckRedirect)
	{regexp.MustCompile(`minio\.New\(`), map[string]string{"internal/storex/storex.go": "minio.New"}},
	// golang.org/x/oauth2 takes the client from the context: komando puts its own there
	{regexp.MustCompile(`oauth2\.NewClient\(|google\.(FindDefaultCredentials|CredentialsFromJSON)`), map[string]string{
		"internal/cloud/gcp.go": "oauth2.HTTPClient", "internal/gcpadc/gcpadc.go": "oauth2.HTTPClient",
		"internal/queuex/pubsub/pubsub.go": "oauth2.HTTPClient", "internal/dbx/gcp_bigquery.go": "oauth2.HTTPClient",
		"internal/storex/gcs.go": "oauth2.HTTPClient"}},
	// the one exception (docs/features/security-standards.md): Tailscale's
	// control client speaks its own protocol and takes no HTTP client
	{regexp.MustCompile(`tsnet\.Server\{`), map[string]string{"internal/netx/tailscale.go": "tsnet.Server"}},
}

func TestSDKHTTPClientsAreListed(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, dir := range []string{"internal", "cmd", "sync"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			for _, c := range sdkClients {
				if !c.pattern.Match(src) {
					continue
				}
				word, ok := c.files[rel]
				switch {
				case !ok:
					t.Errorf("%s: %s builds an HTTP client of its own: give it transport.Client, or list it in sdkClients with the reason", rel, c.pattern)
				case !strings.Contains(string(src), word):
					t.Errorf("%s: %s, but the file no longer has %q", rel, c.pattern, word)
				}
			}
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}

// isClientType says whether e is net/http's Client, with pkg the name the
// file gives net/http.
func isClientType(e ast.Expr, pkg string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Client" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}

type countingTransport struct {
	http.RoundTripper
	closed atomic.Int32
}

func (c *countingTransport) CloseIdleConnections() { c.closed.Add(1) }

// A client from Client closes the idle connections of the transport
// underneath, as WinRM's Close does.
func TestClientClosesIdleConnections(t *testing.T) {
	tr := &countingTransport{}
	Client(tr, 0).CloseIdleConnections()
	if tr.closed.Load() != 1 {
		t.Error("CloseIdleConnections did not reach the transport")
	}
}

// A redirect from https whose Location cannot be read is refused without
// quoting it, and a refusal on a later https hop names its target. Both
// texts start the way out.HideRedirectText looks for, so the hop's own URL
// is cut to scheme and host wherever the error is printed or stored.
func TestClientRefusesUnreadableAndMarksHops(t *testing.T) {
	const secret = "made-up-signature"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad":
			w.Header().Set("Location", "https://x/%zz?sig="+secret)
			w.WriteHeader(http.StatusFound)
		case "/hop":
			http.Redirect(w, r, "/signed?sig="+secret, http.StatusFound)
		case "/signed":
			http.Redirect(w, r, "http://127.0.0.1:1/x", http.StatusFound)
		}
	}))
	t.Cleanup(srv.Close)
	tr, _ := HTTPTransport(srv.Client().Transport)
	c := Client(tr, 5*time.Second)
	_, err := c.Get(srv.URL + "/bad")
	var d *DowngradeError
	if !errors.As(err, &d) || strings.Contains(err.Error(), secret) {
		t.Errorf("an unreadable Location: %v", err)
	}
	_, err = c.Get(srv.URL + "/hop")
	if !errors.As(err, &d) || d.Target != "http://127.0.0.1:1" {
		t.Errorf("a refusal on a later hop: %v", err)
	}
	for _, e := range []*DowngradeError{d, {}} {
		if !strings.Contains(e.Error(), "refusing a redirect from https") {
			t.Errorf("%q does not start as out.HideRedirectText expects", e.Error())
		}
	}
	if d.RetryableError() {
		t.Error("a refused redirect is retryable")
	}
}
