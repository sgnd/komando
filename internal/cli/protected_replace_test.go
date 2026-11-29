package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// protectAll marks the named server, conn and VPN protected.
func protectAll(t *testing.T, host, conn, vpn string) {
	t.Helper()
	err := store.Update(tcl.storeWrite(), func(s *store.State) error {
		if host != "" {
			s.Hosts[host].Protected = true
		}
		if conn != "" {
			s.Conns[conn].Protected = true
		}
		if vpn != "" {
			s.Vpns[vpn].Protected = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// wantProtectedAfterReplace checks that each entry was replaced (its new
// value is there) and is still protected.
func wantProtectedAfterReplace(t *testing.T, host, conn, vpn string) {
	t.Helper()
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	closeStoreAtEnd(t)
	if host != "" {
		if h := st.Hosts[host]; h == nil || h.Address != "10.0.0.9" || !h.Protected {
			t.Errorf("server %s after the replace: %+v, want address 10.0.0.9 and protected", host, h)
		}
	}
	if conn != "" {
		if c := st.Conns[conn]; c == nil || !c.Protected {
			t.Errorf("conn %s after the replace: %+v, want protected", conn, c)
		}
	}
	if vpn != "" {
		if v := st.Vpns[vpn]; v == nil || v.User != "bob" || !v.Protected {
			t.Errorf("VPN %s after the replace: %+v, want user bob and protected", vpn, v)
		}
	}
}

// A replace keeps the protected mark: a person's yes to replace an entry is
// not a yes to take its protection away (row C728).
func TestImportReplaceKeepsProtected(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "host", "ssh", "add", "w1", "u@10.0.0.1")
	mustRun(t, "cache", "redis", "add", "r1", "redis://127.0.0.1:6379/0")
	mustRun(t, "vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "alice")
	protectAll(t, "w1", "r1", "cloud")
	file := writeTemp(t, "exp.json", `{"format":"komando-export/1",
		"hosts":[{"name":"w1","address":"10.0.0.9","user":"u"}],
		"conns":[{"name":"r1","kind":"redis","url":"redis://127.0.0.1:6380/0"}],
		"vpns":[{"name":"cloud","kind":"ikev2","server":"vpn.example.com","user":"bob"}]}`)
	d := mustRun(t, "import", "komando", file, "--overwrite", "--yes")
	if got := fmt.Sprint(d["hosts"], d["conns"], d["vpns"]); got != "[w1] [r1] [cloud]" {
		t.Fatalf("the import replaced %s, want [w1] [r1] [cloud]", got)
	}
	wantProtectedAfterReplace(t, "w1", "r1", "cloud")
	if c := connOf(t, "r1"); c == nil || c.URL != "redis://127.0.0.1:6380/0" {
		t.Errorf("r1 was not replaced: %+v", c)
	}
}

// A cluster replaced from a kubeconfig keeps the protected mark too.
func TestImportKubeconfigReplaceKeepsProtected(t *testing.T) {
	invHome(t)
	noAgent(t)
	file := writeKubeconfig(t, "prod")
	mustRun(t, "import", "kubeconfig", file)
	mustRun(t, "cluster", "kubernetes", "edit", "prod", "--protected")
	d := mustRun(t, "import", "kubeconfig", file, "--overwrite", "--yes")
	if got := fmt.Sprint(d["conns"]); got != "[prod]" {
		t.Fatalf("the import replaced %s, want [prod]", got)
	}
	if c := connOf(t, "prod"); c == nil || !c.Protected {
		t.Errorf("prod lost its protection on replace: %+v", c)
	}
}

// add --overwrite is a replace as well: it keeps the protected mark.
func TestAddOverwriteKeepsProtected(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "host", "ssh", "add", "w1", "u@10.0.0.1")
	mustRun(t, "cache", "redis", "add", "r1", "redis://127.0.0.1:6379/0")
	mustRun(t, "vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "alice")
	protectAll(t, "w1", "r1", "cloud")
	mustRun(t, "host", "ssh", "add", "w1", "u@10.0.0.9", "--overwrite", "--yes")
	mustRun(t, "cache", "redis", "add", "r1", "redis://127.0.0.1:6380/0", "--overwrite", "--yes")
	mustRun(t, "vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "bob", "--overwrite", "--yes")
	wantProtectedAfterReplace(t, "w1", "r1", "cloud")
}

// An AI agent's import that replaces a protected VPN asks about changing a
// protected VPN, not about turning its protection off: the mark stays. A
// person's no in the window leaves the VPN as it was.
func TestImportReplaceOfAProtectedVpnKeepsTheMarkForAnAgent(t *testing.T) {
	file := `{"format":"komando-export/1","vpns":[{"name":"cloud","kind":"ikev2","server":"vpn.example.com","user":"bob"}]}`
	setup := func(t *testing.T, allow bool) *[]string {
		t.Helper()
		invHome(t)
		noAgent(t)
		mustRun(t, "vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "alice")
		protectAll(t, "", "", "cloud")
		asAgent(t, allow, true)
		asked := new([]string)
		saved := askOnScreen
		askOnScreen = func(cl *call, text string) (bool, bool) {
			*asked = append(*asked, text)
			return saved(cl, text)
		}
		t.Cleanup(func() { askOnScreen = saved })
		return asked
	}
	t.Run("allowed", func(t *testing.T) {
		asked := setup(t, true)
		mustRun(t, "import", "komando", writeTemp(t, "exp.json", file), "--overwrite", "--yes")
		all := strings.Join(*asked, "\n")
		if strings.Contains(all, "turning off the protection") {
			t.Errorf("the window asks to turn protection off, which the replace no longer does:\n%s", all)
		}
		if !strings.Contains(all, "changing protected VPN: cloud") {
			t.Errorf("no window asks about changing protected VPN cloud:\n%s", all)
		}
		wantProtectedAfterReplace(t, "", "", "cloud")
	})
	t.Run("denied", func(t *testing.T) {
		setup(t, false)
		d, e := invRun(t, "import", "komando", writeTemp(t, "exp.json", file), "--overwrite", "--yes")
		st, err := loadState()
		if err != nil {
			t.Fatal(err)
		}
		closeStoreAtEnd(t)
		if v := st.Vpns["cloud"]; v.User != "alice" || !v.Protected {
			t.Errorf("a person's no still changed cloud: %+v (import %v %+v)", v, d, e)
		}
	})
}

// The keeps inside the store lock see a mark set after the import read the
// store (another komando process): here a person protects w1 and office while
// the import waits on the window that cloud needs.
func TestImportKeepsAMarkSetWhileItAsks(t *testing.T) {
	invHome(t)
	noAgent(t)
	mustRun(t, "host", "ssh", "add", "w1", "u@10.0.0.1")
	mustRun(t, "vpn", "ikev2", "add", "office", "--server", "office.example.com", "--user", "alice")
	mustRun(t, "vpn", "ikev2", "add", "cloud", "--server", "vpn.example.com", "--user", "alice")
	protectAll(t, "", "", "cloud")
	asAgent(t, true, true)
	saved := askOnScreen
	once := false
	askOnScreen = func(cl *call, text string) (bool, bool) {
		if !once {
			once = true
			protectAll(t, "w1", "", "office")
		}
		return saved(cl, text)
	}
	t.Cleanup(func() { askOnScreen = saved })
	file := writeTemp(t, "exp.json", `{"format":"komando-export/1",
		"hosts":[{"name":"w1","address":"10.0.0.9","user":"u"}],
		"vpns":[{"name":"office","kind":"ikev2","server":"office.example.com","user":"bob"},
		        {"name":"cloud","kind":"ikev2","server":"vpn.example.com","user":"bob"}]}`)
	mustRun(t, "import", "komando", file, "--overwrite", "--yes")
	if !once {
		t.Fatal("no window was asked, so nothing was protected meanwhile")
	}
	wantProtectedAfterReplace(t, "w1", "", "office")
}
