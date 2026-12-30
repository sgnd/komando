package ci

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stepScript returns the shell script of the step called name in a workflow
// file: its `run: |` block without the indent, or its one-line `run:`.
func stepScript(t *testing.T, workflow, name string) string {
	t.Helper()
	b, err := os.ReadFile(repoPath(".github/workflows/" + workflow))
	if err != nil {
		t.Fatal(err)
	}
	_, step, ok := strings.Cut(string(b), "- name: "+name+"\n")
	if !ok {
		t.Fatalf("%s has no step %q", workflow, name)
	}
	var script []string
	indent := ""
	for _, l := range strings.Split(step, "\n") {
		word := strings.TrimSpace(l)
		if indent == "" {
			if strings.HasPrefix(word, "- ") {
				break // the next step
			}
			if word == "run: |" {
				indent = l[:strings.Index(l, "run")] + "  "
			} else if one, ok := strings.CutPrefix(word, "run: "); ok {
				return one
			}
			continue
		}
		if word != "" && !strings.HasPrefix(l, indent) {
			break
		}
		script = append(script, strings.TrimPrefix(l, indent))
	}
	if len(script) == 0 {
		t.Fatalf("step %q of %s has no run script", name, workflow)
	}
	return strings.Join(script, "\n")
}

// writeStub writes an executable shell script called name into dir.
func writeStub(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}
