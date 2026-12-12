package netx

import (
	"os/exec"
	"testing"
	"time"

	"github.com/sgnd/komando/internal/store"
)

// ReapIdle reads no inventory when no session is running (most calls), and
// closes a session that has been idle for longer than vpn_idle.
func TestReapIdleReadsTheInventoryOnlyForASession(t *testing.T) {
	tsHome(t)
	if err := store.Update(store.Save(), func(s *store.State) error {
		s.Settings.VpnIdle = "10m"
		s.Hosts["web"] = &store.Host{Name: "web", Address: "10.0.0.1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	loads := store.Loads()
	ReapIdle()
	if n := store.Loads() - loads; n != 0 {
		t.Errorf("no session, and %d full reads of the inventory", n)
	}
	c := exec.Command("sleep", "60")
	if err := c.Start(); err != nil {
		t.Skip("no sleep program:", err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _, _ = c.Process.Wait() })
	session := func(name string, last time.Time) {
		s := &store.VpnSession{Vpn: name, PID: c.Process.Pid, ProcStart: ProcessStart(c.Process.Pid), StartedAt: last, LastUsed: last}
		if err := store.UpdateRuntime(store.Save(), func(st *store.State) error { st.Sessions[name] = s; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	session("fresh", time.Now())
	ReapIdle()
	if st, _ := store.Load(); st.Sessions["fresh"] == nil {
		t.Error("a session used a moment ago was closed")
	}
	session("idle", time.Now().Add(-time.Hour))
	ReapIdle()
	if st, _ := store.Load(); st.Sessions["idle"] != nil {
		t.Error("a session idle for an hour stayed")
	}
}
