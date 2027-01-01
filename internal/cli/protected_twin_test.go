package cli

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/store"
)

// A protected server stays protected however a change reaches it: an
// ad-hoc user@address written another way, or a second inventory name
// (added before it, or imported) for the same address.
func TestProtectedFollowsTheAddressAtRunTime(t *testing.T) {
	cases := []struct{ protected, target string }{
		{"localhost", "root@127.0.0.1"},              // a name and its IP
		{"10.0.0.5", "root@::ffff:10.0.0.5"},         // IPv4-mapped IPv6
		{"2001:db8::1", "root@2001:db8:0:0:0:0:0:1"}, // IPv6 written out
		{"2001:db8::1", "2001:0db8::0001"},           // leading zeros
		{"DB.Example.", "root@db.example"},           // case and the root dot
	}
	for _, tc := range cases {
		t.Run(tc.target, func(t *testing.T) {
			st := &store.State{Hosts: map[string]*store.Host{
				"prod": {Name: "prod", Address: tc.protected, User: "root", Protected: true},
			}}
			m, err := matchSelector(tcl, st, tc.target)
			if err != nil || len(m.Hosts) != 1 {
				t.Fatalf("%s: %v %v", tc.target, m, err)
			}
			if err := Guard(tcl, st, m.Hosts, "systemctl restart postgresql", true); err == nil || toErr(err).Code != "PROTECTED_TARGET" {
				t.Errorf("guard: %v", err)
			}
		})
	}
	// inventory addresses (komando stores them without brackets)
	for _, a := range []string{"[::ffff:10.0.0.5]", "0:0:0:0:0:ffff:a00:5", "10.0.0.5."} {
		st := &store.State{Hosts: map[string]*store.Host{"prod": {Name: "prod", Address: "10.0.0.5", Protected: true}}}
		if err := Guard(tcl, st, []*store.Host{{Name: "alias", Address: a}}, "", true); err == nil {
			t.Errorf("%s is prod", a)
		}
	}
	other := &store.State{Hosts: map[string]*store.Host{"prod": {Name: "prod", Address: "10.0.0.5", Protected: true}}}
	if err := Guard(tcl, other, []*store.Host{{Name: "x", Address: "10.0.0.6"}}, "", true); err != nil {
		t.Errorf("another server is not protected: %v", err)
	}
}

func TestProtectedTwinsWhateverTheOrder(t *testing.T) {
	invHome(t)
	mustRun(t, "host", "ssh", "add", "db1", "root@127.0.0.1") // added before the protected name
	mustRun(t, "host", "ssh", "add", "prod", "root@localhost", "--protected")
	d := mustRun(t, "host", "ssh", "exec", "db1", "--dry-run", "--", "systemctl restart postgresql")
	if d["_meta"].(map[string]any)["would_be_blocked"] == nil {
		t.Errorf("db1 is prod: %v", d)
	}

	// import ssh-config marks a second name for a protected server protected, as host add does
	cfg := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(cfg, []byte("Host alias3\n  HostName 127.0.0.1\n  User root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "import", "ssh-config", cfg)
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if h := st.Hosts["alias3"]; h == nil || !h.Protected {
		t.Errorf("imported twin of prod: %+v", h)
	}
}

// An import checks every host against the protected ones, but resolves
// each name once: a slow resolver (split DNS, VPN-only names) must not cost
// one lookup per imported host per protected host under the inventory lock.
func TestImportResolvesEachNameOnce(t *testing.T) {
	dnsCache.Clear()
	t.Cleanup(dnsCache.Clear)
	var mu sync.Mutex
	calls := map[string]int{}
	ips := map[string]string{"prod.internal": "10.9.0.1", "alias.internal": "10.9.0.1"}
	old := inventory.LookupHost
	inventory.LookupHost = func(_ context.Context, host string) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		calls[host]++
		if ip, ok := ips[host]; ok {
			return []string{ip}, nil
		}
		return []string{"10.9.1." + strconv.Itoa(len(calls))}, nil
	}
	t.Cleanup(func() { inventory.LookupHost = old })
	st := &store.State{Hosts: map[string]*store.Host{
		"prod": {Name: "prod", Address: "prod.internal", User: "root", Protected: true},
	}, Keys: map[string]*store.Key{}, Vpns: map[string]*store.Vpn{}, Conns: map[string]*store.Conn{}}
	var hosts []*store.Host
	for i := range 20 {
		hosts = append(hosts, &store.Host{Name: "h" + strconv.Itoa(i), Address: "h" + strconv.Itoa(i) + ".internal", User: "root"})
	}
	hosts = append(hosts, &store.Host{Name: "alias", Address: "alias.internal", User: "root"})
	prefetchTwinIPs(st, hosts)
	v, err := vetImportHosts(tcl, st, hosts, false, false)
	if err != nil {
		t.Fatal(err)
	}
	for name, n := range calls {
		if n != 1 {
			t.Errorf("%s looked up %d times", name, n)
		}
	}
	if len(calls) != 22 {
		t.Errorf("%d names looked up, want 22", len(calls))
	}
	for _, h := range v.Add {
		if h.Protected != (h.Name == "alias") {
			t.Errorf("%s protected=%v", h.Name, h.Protected)
		}
	}
}

// inventory.LookupHost is the resolver behind the check for two names of
// one server. It is a variable for tests only: program code that set it
// would choose what a name resolves to for every check.
func TestOnlyTestsReplaceTheResolver(t *testing.T) {
	declared := 0
	fset := token.NewFileSet()
	for _, dir := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testdata" {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			own := file.Name.Name == "inventory"
			resolver := func(e ast.Expr) bool {
				switch x := e.(type) {
				case *ast.Ident:
					return own && x.Name == "LookupHost"
				case *ast.SelectorExpr:
					id, ok := x.X.(*ast.Ident)
					return ok && id.Name == "inventory" && x.Sel.Name == "LookupHost"
				}
				return false
			}
			ast.Inspect(file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.ValueSpec:
					if own && x.Names[0].Name == "LookupHost" {
						declared++
					}
				case *ast.AssignStmt:
					if slices.ContainsFunc(x.Lhs, resolver) {
						t.Errorf("%s sets inventory.LookupHost; only a test may", fset.Position(x.Pos()))
					}
				case *ast.UnaryExpr:
					if x.Op == token.AND && resolver(x.X) {
						t.Errorf("%s takes the address of inventory.LookupHost; only a test may", fset.Position(x.Pos()))
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if declared != 1 {
		t.Errorf("inventory.LookupHost is declared %d times: this test no longer looks at the resolver", declared)
	}
}
