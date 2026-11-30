package cli

import (
	"strings"
	"testing"
)

// There is no docker command. Its words, with the old aliases, are unknown
// commands that name host ssh exec; the docker snippets and the docker
// text that exec and cluster swarm raw take stay.
func TestDockerCommandIsGone(t *testing.T) {
	invHome(t)
	root := newRoot(tcl)
	for _, c := range root.Commands() {
		if c.Name() == "docker" || c.HasAlias("docker") || c.HasAlias("container") || c.HasAlias("ctr") {
			t.Errorf("the tree has the command %q (aliases %v)", c.Name(), c.Aliases)
		}
	}
	// typed as one line each: the text scan of removed commands reads an
	// argument list that names a removed command
	for _, line := range []string{
		"docker ps web1", "docker prune web1 --dry-run", "docker compose web1 -- up -d", "container ps web1", "ctr ps web1",
	} {
		args := strings.Fields(line)
		e := wantCode(t, "USAGE", args...)
		if !strings.Contains(e.Message, "unknown command") {
			t.Errorf("%v: %+v, want an unknown command", args, e)
		}
	}
	e := wantCode(t, "USAGE", strings.Fields("docker ps web1")...)
	if !strings.Contains(e.Hint, "host ssh exec SERVER -- docker") {
		t.Errorf("the hint of docker ps names no replacement: %+v", e)
	}
}

// Every command the replacements name exists, so a hint never sends a
// person to a command that is gone.
func TestDockerSnippetsAreBuiltIn(t *testing.T) {
	names := map[string]bool{}
	for _, b := range registered() {
		names[b.Name] = true
	}
	for _, n := range []string{"docker-ps", "docker-stats", "docker-images", "docker-logs", "docker-prune-preview"} {
		if !names[n] {
			t.Errorf("the snippet %s is not built in", n)
		}
	}
}
