package cli

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/snippet"
	"github.com/sgnd/komando/internal/sshx"
)

// svc status and actions.

// svcResult reads `systemctl show` output into units and fails the host
// when systemd is not running or a unit does not exist.
func svcResult(rr *sshx.RunResult) ([]map[string]any, *out.Error) {
	if e := systemdMissing(rr.Stdout); e != nil {
		return nil, e
	}
	v := parseSvcShow(nil, rr.Stdout)
	units, _ := v.([]map[string]any)
	var missing []string
	for _, u := range units {
		if u["load_state"] == "not-found" {
			missing = append(missing, fmt.Sprintf("%q", fmt.Sprint(u["id"])))
		}
	}
	if len(missing) > 0 {
		return units, out.Errf(out.ExitNotFound, "UNIT_NOT_FOUND", "check the name with `komando host ssh exec TARGET -- systemctl list-units`",
			"no unit named %s", strings.Join(missing, " or "))
	}
	return units, nil
}

func cell(v any) string {
	if v == nil {
		return ""
	}
	if n, ok := v.(int64); ok && n == 0 {
		return "0"
	}
	return fmt.Sprint(v)
}

func svcListResult(rr *sshx.RunResult) (any, *out.Error) {
	if e := systemdMissing(rr.Stdout); e != nil {
		return nil, e
	}
	rows := []map[string]string{}
	for _, line := range strings.Split(rr.Stdout, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		rows = append(rows, map[string]string{"unit": f[0], "load": f[1], "active": f[2], "sub": f[3], "description": strings.Join(f[4:], " ")})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i]["unit"] < rows[j]["unit"] })
	return rows, nil
}

// svcUnitVar is the units svc-status takes. A systemd unit name and a
// Windows service name allow different characters: each text keeps the
// pattern today's command checks (winServiceName on Windows).
var svcUnitVar = snippet.Var{Name: "unit", Channel: snippet.Text,
	Pattern: regexp.MustCompile(`^(?:` + svcUnitUnix + `|` + strings.Trim(winServiceName.String(), "^$") + `)$`),
	Families: map[snippet.Family]*regexp.Regexp{
		snippet.Unix:    regexp.MustCompile(`^` + svcUnitUnix + `$`),
		snippet.Windows: winServiceName,
	},
	MaxLen: 256, Longest: strings.Repeat("a", 256), Required: true, List: true, MaxItems: 32}

// svcUnitUnix is a systemd unit name, with the \x escapes systemd writes.
const svcUnitUnix = `[A-Za-z0-9@._:\\-]+`

// svcSnippets are the ready-made snippets of svc list and svc status
// (design 2.1). They move with the host commands' package (M11).
func svcSnippets() []snippet.Builtin {
	return []snippet.Builtin{{
		Name: "svc-list", Type: "host", Replaces: "svc list", Reader: "KomandoCall+Services.swift:36-43; KomandoCall.swift:67",
		Tier: capability.Read, Shape: "svc-list/1",
		Checks: []string{"TestSvcStatusFindsMissingUnitsAndNoSystemd", "TestSnippetSamplesMatchGoldens/svc-list", "TestWindowsSvcAndFacts"},
		Text: map[snippet.Family]string{
			snippet.Unix:    noSystemd + "systemctl list-units --type=service --all --no-legend --plain --no-pager",
			snippet.Windows: winSvcListScript,
		},
		Parse: func(o snippet.Output, f snippet.Family) (any, error) {
			if f == snippet.Windows {
				return winSvcList("")(nil, snippetRun(o))
			}
			return svcListResult(snippetRun(o))
		},
	}, {
		Name: "svc-status", Type: "host", Replaces: "svc status", Reader: "KomandoCall+Services.swift:36-43",
		Tier: capability.Read, Shape: "svc-status/1", Vars: []snippet.Var{svcUnitVar},
		Checks: []string{"TestSvcStatusFindsMissingUnitsAndNoSystemd", "TestParseSvcShow", "TestWindowsSvcAndFacts",
			"TestSnippetSvcUnitNames", "TestSnippetSamplesMatchGoldens/svc-status"},
		Text: map[snippet.Family]string{
			snippet.Unix:    noSystemd + "systemctl show --no-pager -p " + strings.Join(svcProps, ",") + " -- {{var:unit}}",
			snippet.Windows: winSvcStatusText("@({{var:unit}})"),
		},
		Parse: func(o snippet.Output, f snippet.Family) (any, error) {
			if f == snippet.Windows {
				return winServices(snippetRun(o))
			}
			return svcResult(snippetRun(o))
		},
	}}
}
