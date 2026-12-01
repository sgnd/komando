package ci

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// reportParts writes the downloaded artifacts of a campaign: for each family a
// folder like download-artifact makes (the files sit deep inside it), holding
// the survivor list and, for a stopped family, the stop marker.
func reportParts(t *testing.T, lists map[string]string, markers map[string]string) string {
	t.Helper()
	parts := t.TempDir()
	for fam, body := range lists {
		dir := filepath.Join(parts, "mutation-"+fam, "work", "repo", "dist")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "mutation-survivors-"+fam+".tsv"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if m, ok := markers[fam]; ok {
			if err := os.WriteFile(filepath.Join(dir, "mutation-survivors-"+fam+".stopped"), []byte(m+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return parts
}

// runReport runs scripts/mutation-report.sh and returns its exit code and the
// job summary it prints on stdout.
func runReport(t *testing.T, parts, families, campaign string) (code int, summary string) {
	t.Helper()
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not on the path", tool)
		}
	}
	report := t.TempDir()
	cmd := exec.Command("bash", repoPath("scripts/mutation-report.sh"), parts, report)
	cmd.Env = append(os.Environ(), "FAMILIES="+families, "CAMPAIGN_RESULT="+campaign)
	var out strings.Builder
	cmd.Stdout = &out
	var errb strings.Builder
	cmd.Stderr = &errb
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		code = ee.ExitCode()
	default:
		t.Fatal(err)
	}
	if code != 0 && out.Len() == 0 {
		t.Logf("stderr: %s", errb.String())
	}
	return code, out.String()
}

const survivorLine = "a/a.go\t3\tIF\tUncaught\tx\ty\t2\tmewt.toml\n"

// TestMutationReport holds the report job to the rule that a stopped family is
// not a pass: a family that hit its time limit shows how far it got and fails
// the report even with 0 survivors, and a family with no list at all still
// gets a row.
func TestMutationReport(t *testing.T) {
	t.Run("a stopped family with no survivors is marked and fails", func(t *testing.T) {
		parts := reportParts(t,
			map[string]string{"guard-10": "", "guard-2": survivorLine},
			map[string]string{"guard-10": "400 of 900"})
		code, summary := runReport(t, parts, `["guard-10","guard-2"]`, "failure")
		if code == 0 {
			t.Errorf("report passed, want a failure\n%s", summary)
		}
		if want := "| guard-10 | 0 | stopped: 400 of 900 mutants done |"; !strings.Contains(summary, want) {
			t.Errorf("summary lacks %q\n%s", want, summary)
		}
		if want := "| guard-2 | 1 | finished |"; !strings.Contains(summary, want) {
			t.Errorf("summary lacks %q\n%s", want, summary)
		}
	})

	t.Run("a stop with unknown counts is still a stop", func(t *testing.T) {
		parts := reportParts(t, map[string]string{"guard-10": ""}, map[string]string{"guard-10": "unknown"})
		code, summary := runReport(t, parts, `["guard-10"]`, "success")
		if code == 0 {
			t.Errorf("report passed, want a failure (a stopped family is not a pass)\n%s", summary)
		}
		if want := "| guard-10 | 0 | stopped: how many mutants are done is unknown |"; !strings.Contains(summary, want) {
			t.Errorf("summary lacks %q\n%s", want, summary)
		}
	})

	t.Run("a family without a list gets a row and fails", func(t *testing.T) {
		parts := reportParts(t, map[string]string{"guard-2": ""}, nil)
		code, summary := runReport(t, parts, `["guard-2","guard-3"]`, "success")
		if code == 0 {
			t.Errorf("report passed, want a failure\n%s", summary)
		}
		if want := "| guard-3 | - | no list (the job failed before it wrote one) |"; !strings.Contains(summary, want) {
			t.Errorf("summary lacks %q\n%s", want, summary)
		}
	})

	t.Run("every family finished and the jobs passed", func(t *testing.T) {
		parts := reportParts(t, map[string]string{"guard-1": "", "guard-2": ""}, nil)
		code, summary := runReport(t, parts, `["guard-1","guard-2"]`, "success")
		if code != 0 {
			t.Errorf("report failed, want a pass\n%s", summary)
		}
		if strings.Contains(summary, "stopped") || strings.Contains(summary, "no list") {
			t.Errorf("summary marks a family that finished\n%s", summary)
		}
	})

	t.Run("a red job fails the report", func(t *testing.T) {
		parts := reportParts(t, map[string]string{"guard-1": ""}, nil)
		if code, summary := runReport(t, parts, `["guard-1"]`, "failure"); code == 0 {
			t.Errorf("report passed with a red job\n%s", summary)
		}
	})

	t.Run("the summary holds counts, never a line of the list", func(t *testing.T) {
		parts := reportParts(t, map[string]string{"guard-2": survivorLine}, nil)
		_, summary := runReport(t, parts, `["guard-2"]`, "failure")
		for _, leak := range []string{"Uncaught", "IF\t", "mewt.toml"} {
			if strings.Contains(summary, leak) {
				t.Errorf("summary leaks %q\n%s", leak, summary)
			}
		}
		if !strings.Contains(summary, "| a/a.go | 1 |") {
			t.Errorf("summary lacks the count per file\n%s", summary)
		}
	})
}
