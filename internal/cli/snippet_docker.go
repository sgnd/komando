package cli

import (
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/snippet"
	"github.com/sgnd/komando/internal/sshx"
)

// containerNameRe is a container's name or ID as docker makes them. A name
// that starts with - would reach docker as an option of its own
// (docker logs --details ...), past the checks of the snippet.
var containerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$`)

// dockerMissing is a shell or sudo saying docker is not installed: bash
// says "docker: command not found", zsh "command not found: docker",
// dash and busybox "docker: not found", sudo "sudo: docker: command not
// found", and komando's own preamble "komando: docker not found".
var dockerMissing = regexp.MustCompile(`(?im)^(\S+: )*(line \d+: )?docker: (command )?not found$|command not found: docker$|^komando: docker not found$`)

var dockerNotFound = regexp.MustCompile(`(?i)no such (container|service|object|image|node|task|network|volume|secret|config)|(service|node|task|stack) .* not found|nothing found in stack`)

// dockerExit is why a docker command failed (dockerErr); nil when it worked.
func dockerExit(rr *sshx.RunResult) *out.Error {
	if rr.ExitCode == 0 {
		return nil
	}
	return dockerErr(rr.Stderr, rr.ExitCode)
}

// dockerErr turns a failed docker command's message into an error with the
// right exit code: a missing object, or docker not installed on the
// server, is not found (3); the rest is remote (5).
func dockerErr(msg string, code int) *out.Error {
	var lines []string
	for _, l := range strings.Split(msg, "\n") {
		l = strings.TrimSpace(l)
		l = strings.TrimPrefix(strings.TrimPrefix(l, "Error response from daemon: "), "Error: ")
		if l != "" && l != "[]" { // docker inspect prints [] before its error
			lines = append(lines, l)
		}
	}
	msg = strings.Join(lines, "\n")
	switch {
	case (msg == "" && code == 127) || dockerMissing.MatchString(msg):
		return out.Errf(out.ExitNotFound, "DOCKER_MISSING", "install Docker on the server, or pick another server", "docker not found")
	case dockerNotFound.MatchString(msg):
		return out.Errf(out.ExitNotFound, "DOCKER_OBJECT_NOT_FOUND", "list what exists with `komando host ssh exec TARGET --read-only -- docker ps -a` or `komando cluster swarm raw NAME -- service ls`", "%s", firstLine(msg))
	case strings.Contains(msg, "permission denied") && strings.Contains(msg, "docker.sock"):
		return out.Errf(out.ExitRemote, "DOCKER_PERMISSION", "run it as root with `komando host ssh exec TARGET --sudo -- docker ...`, or ask the person whether this user should have docker access", "%s", firstLine(msg))
	case msg == "":
		msg = "docker exited " + strconv.Itoa(code)
	}
	return out.Errf(out.ExitRemote, "DOCKER_ERROR", "check that Docker runs there: `komando host ssh exec TARGET --read-only -- docker info`", "%s", msg)
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return l
}

// dockerSortRows sorts docker's rows by the sortBy fields.
func dockerSortRows(list []any, sortBy ...string) {
	key := func(r any) string {
		m, _ := r.(map[string]any)
		k := ""
		for _, f := range sortBy {
			k += str(m[f]) + "\x00"
		}
		return k
	}
	sort.SliceStable(list, func(i, j int) bool { return key(list[i]) < key(list[j]) })
}

func parseJSONLines(s string) any {
	rows := []any{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var v any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			return s
		}
		rows = append(rows, v)
	}
	return rows
}

// errNotJSONLines is a docker list with a line that is not JSON: today's
// command shows the text, a snippet has no shape for it (design 5.1).
var errNotJSONLines = errors.New("docker printed a line that is not JSON")

// dockerSnippets are the ready-made snippets of docker ps, images and
// stats (design 2.1). They move with the host commands' package (M11).
func dockerSnippets() []snippet.Builtin {
	list := func(name, verb, text string, sortBy ...string) snippet.Builtin {
		return snippet.Builtin{
			Name: name, Type: "host", Replaces: "docker " + verb, Reader: "KomandoCall+Docker.swift:10-54",
			Tier: capability.Read, Shape: name + "/1",
			Checks: []string{"TestDockerMissingFromShellText", "TestSnippetDockerReads", "TestSnippetSamplesMatchGoldens/" + name},
			Text:   map[snippet.Family]string{snippet.Unix: text},
			Parse:  dockerRows("docker "+verb, sortBy...),
		}
	}
	return []snippet.Builtin{
		list("docker-ps", "ps", "docker ps --format '{{json .}}'", "Names"),
		list("docker-images", "images", "docker images --format '{{json .}}'", "Repository", "Tag"),
		list("docker-stats", "stats", "docker stats --no-stream --format '{{json .}}'", "Name"),
	}
}

// dockerRows reads a docker list as today's command does: the rows sorted,
// and docker's failure as dockerExit names it (docker missing, no access
// to its socket).
func dockerRows(command string, sortBy ...string) func(snippet.Output, snippet.Family) (any, error) {
	return func(o snippet.Output, _ snippet.Family) (any, error) {
		list, ok := parseJSONLines(o.Stdout).([]any)
		if ok {
			dockerSortRows(list, sortBy...)
		}
		switch {
		case o.ExitCode != 0 && ok:
			return list, dockerSnippetExit(o, command)
		case o.ExitCode != 0:
			return nil, dockerSnippetExit(o, command)
		case !ok:
			return nil, errNotJSONLines
		}
		return list, nil
	}
}

// dockerSnippetExit is dockerExit for the docker snippets: snippet exec has
// no --sudo, so no access to docker's socket points to host ssh exec with
// --sudo, which runs the docker command as root. It never steers to the
// docker group: access to its socket is root on that server (Audit
// A-455-1).
func dockerSnippetExit(o snippet.Output, command string) *out.Error {
	e := dockerExit(snippetRun(o))
	if e.Code == "DOCKER_PERMISSION" {
		e.Hint = "the login user cannot use docker on this server; run `komando host ssh exec TARGET --sudo -- " + command +
			"`, or ask the person whether this user should have docker access"
	}
	return e
}
