package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// wayText is an answer's route as "kind name, kind name".
func wayText(t *testing.T, answer map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(answer["route"])
	var way []routeStep
	if err := json.Unmarshal(b, &way); err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, step := range way {
		s = append(s, step.Kind+" "+step.Name)
	}
	return strings.Join(s, ", ")
}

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

// The show of a server and of a conn, list and a tunnel's dry run give the
// whole way there, each step with its kind; a direct one has no route.
func TestRouteIsTheWholeWay(t *testing.T) {
	routeHome(t)
	const toInner = "vpn office, host edge, host inner"
	want := map[string]string{"edge": "vpn office", "inner": "vpn office, host edge", "app": toInner, "pg": toInner, "pv": "vpn office", "near": "", "office": ""}
	for name, args := range map[string][]string{
		"app": {"host", "ssh", "show", "app"}, "near": {"host", "ssh", "show", "near"},
		"pg": {"database", "sqlserver", "show", "pg"}, "pv": {"database", "sqlserver", "show", "pv"},
	} {
		d := mustRun(t, args...)
		if got := wayText(t, d); got != want[name] {
			t.Errorf("%v: route %q, want %q", args, got, want[name])
		}
		if _, ok := d["route"]; ok && want[name] == "" {
			t.Errorf("%v: a direct server has a route field", args)
		}
	}
	rows := mustRun(t, "list")["targets"].([]any)
	if len(rows) != len(want) {
		t.Errorf("%d rows, want %d", len(rows), len(want))
	}
	for _, r := range rows {
		row := r.(map[string]any)
		if got := wayText(t, row); got != want[row["name"].(string)] {
			t.Errorf("list %v: route %q", row["name"], got)
		}
	}
	for name, args := range map[string][]string{
		"app": {"app", "-L", "0:localhost:80"}, "pg": {"pg"}, "office": {"office", "-D", "0"},
	} {
		d := mustRun(t, append(append([]string{"host", "ssh", "tunnel", "start"}, args...), "--dry-run")...)
		if got, w := wayText(t, d), map[string]string{"app": toInner, "pg": toInner, "office": "vpn office"}[name]; got != w {
			t.Errorf("tunnel %s: route %q, want %q", name, got, w)
		}
	}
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
