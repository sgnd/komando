package cli

import (
	"strings"
	"testing"
)

// routeHome is a list where the way to app is nested: app names inner only,
// inner goes through edge, and edge through the VPN office.
func routeHome(t *testing.T) {
	t.Helper()
	invHome(t)
	mustRun(t, "vpn", "socks", "add", "office", "--proxy-address", "127.0.0.1:1")
	mustRun(t, "host", "ssh", "add", "edge", "u@10.0.0.1", "--via", "office")
	mustRun(t, "host", "ssh", "add", "inner", "u@10.0.0.2", "--via", "edge")
	mustRun(t, "host", "ssh", "add", "app", "u@10.0.0.3", "--via", "inner")
	mustRun(t, "database", "sqlserver", "add", "pg", "sqlserver://u@10.0.0.4/db", "--via", "inner")
	mustRun(t, "database", "sqlserver", "add", "pv", "sqlserver://u@10.0.0.5/db", "--via", "office")
	mustRun(t, "host", "ssh", "add", "near", "u@10.0.0.6")
}

// A path that only breaks inside a jump host's own --via is refused when it
// is saved, in a dry run too, not at the first connection.
func TestViaChecksTheWholeWay(t *testing.T) {
	routeHome(t)
	for _, c := range []struct{ via, code, hint string }{
		{"near,edge", "VIA_ORDER", "one VPN"},      // edge brings its VPN along after near
		{"office,edge", "VIA_CYCLE", "--via edge"}, // edge goes through office already
		{"edge,inner", "VIA_CYCLE", "--via inner"}, // inner goes through edge already
	} {
		for _, args := range [][]string{
			{"host", "ssh", "add", "new", "u@10.0.0.9", "--via", c.via},
			{"host", "ssh", "add", "new", "u@10.0.0.9", "--via", c.via, "--dry-run"},
			{"host", "ssh", "edit", "near2", "--via", c.via},
		} {
			if args[2] == "edit" {
				mustRun(t, "host", "ssh", "add", "near2", "u@10.0.0.8", "--overwrite")
			}
			if e := wantCode(t, c.code, args...); !strings.Contains(e.Hint, c.hint) {
				t.Errorf("%v: hint %q", args, e.Hint)
			}
		}
	}
	// a conn's path replaces the own --via of the server it ends with only
	wantCode(t, "VIA_ORDER", "database", "sqlserver", "add", "x", "sqlserver://u@10.0.0.9/db", "--via", "near,edge,app")
	mustRun(t, "database", "sqlserver", "add", "x", "sqlserver://u@10.0.0.9/db", "--via", "office,edge")
}
