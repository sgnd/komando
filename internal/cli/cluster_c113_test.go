package cli

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/driver"
)

// The same through `cluster kubernetes raw`: a namespace label that lets privileged
// pods run (or takes the rule away), and a workload moved to another
// service account.
func TestClassifyKubectlC113(t *testing.T) {
	for cmd, want := range map[string]driver.Risk{
		"label ns shop pod-security.kubernetes.io/enforce=privileged":                    driver.RiskDestructive,
		"label namespace shop pod-security.kubernetes.io/enforce=privileged --overwrite": driver.RiskDestructive,
		"label ns shop pod-security.kubernetes.io/enforce-":                              driver.RiskDestructive,
		"label ns shop pod-security.kubernetes.io/enforce=restricted":                    driver.RiskWrite,
		"label pod p tier=web":                driver.RiskWrite,
		"set serviceaccount deploy/api admin": driver.RiskDestructive,
		"set sa deploy/api admin":             driver.RiskDestructive,
	} {
		if got := classifyKubectl(tcl, strings.Fields(cmd)); got != want {
			t.Errorf("%s: %v, want %v", cmd, got, want)
		}
	}
}
