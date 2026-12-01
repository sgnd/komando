package cli

import (
	"regexp"
	"strings"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/snippet"
	"github.com/sgnd/komando/internal/sshx"
)

// journalPreflight checks on the server that a journal can be read, and
// stops with a marker that journalResult turns into an error code. The
// journal is read by journald when systemd runs; without it, only journal
// files kept on disk can be read.
const journalPreflight = "command -v journalctl >/dev/null 2>&1 && { [ -d /run/systemd/system ] || [ -n \"$(find /var/log/journal /run/log/journal -name '*.journal' 2>/dev/null | head -n 1)\" ]; } || " +
	"{ echo '#komando:no-systemd'; exit 0; }\n"

// journalResult turns the preflight marker and journalctl's own messages
// into clear errors.
func journalResult(rr *sshx.RunResult) (any, *out.Error) {
	if marker(rr.Stdout) == "no-systemd" {
		return "", errNoSystemd()
	}
	if strings.Contains(rr.Stderr, "insufficient permissions") {
		// journalctl as a plain user, as it says itself: only root and the
		// adm / systemd-journal groups read the system journal
		return "", out.Errf(out.ExitRemote, "JOURNAL_PERMISSION", "read it as root with `komando host ssh exec TARGET --sudo -- journalctl -u UNIT`, or ask the person whether this user should read the whole journal",
			"this user may not read the system journal")
	}
	if strings.Contains(rr.Stderr, "No journal files were found") {
		return "", out.Errf(out.ExitNotFound, "NO_JOURNAL", "the service may log to a file: read it with `komando host ssh exec TARGET -- tail -n 200 /var/log/...`",
			"journald has no log files on this server")
	}
	if strings.Contains(rr.Stderr, "not seeing messages from other users") {
		return opsWarnings{data: rr.Stdout, warnings: []string{"you see only your own journal entries; read the whole journal as root with `komando host ssh exec TARGET --sudo -- journalctl -u UNIT`"}}, nil
	}
	return rr.Stdout, nil
}

// logResult is the shape of the log snippets (design 2.1): the lines as
// they came, and whether the output cap cut them.
type logResult struct {
	Lines     []snippetLogLine `json:"lines"`
	Truncated bool             `json:"truncated"`
}

type snippetLogLine struct {
	Text string `json:"text"`
}

// logLines splits a log's output into its lines.
func logLines(o snippet.Output, stdout string) logResult {
	r := logResult{Lines: []snippetLogLine{}, Truncated: o.Truncated}
	if stdout = strings.TrimSuffix(stdout, "\n"); stdout == "" {
		return r
	}
	for _, l := range strings.Split(stdout, "\n") {
		r.Lines = append(r.Lines, snippetLogLine{Text: l})
	}
	return r
}

// logLimitVar is the count of lines, as -n takes it.
var logLimitVar = snippet.Var{Name: "limit", Channel: snippet.Number, Pattern: regexp.MustCompile(`^[0-9]+$`), MaxLen: 5, Longest: "99999", Default: "200"}

// logsSnippets are the ready-made snippets that read a service's journal
// and a container's log (design 2.1). What the removed logs command also
// took (--since, --until, --grep, --priority, --file, --sudo, --follow,
// --timestamps, the whole journal) is read with `host ssh exec`.
func logsSnippets() []snippet.Builtin {
	return []snippet.Builtin{{
		Name: "logs", Type: "host", Replaces: "logs --unit", Reader: "KomandoCall+Logs.swift:78",
		Tier: capability.Read, Shape: "logs/1",
		Vars: []snippet.Var{{Name: "unit", Channel: snippet.Text, Pattern: regexp.MustCompile(`^` + svcUnitUnix + `$`), MaxLen: 256,
			Longest: strings.Repeat("a", 256), Required: true}, logLimitVar},
		Checks: []string{"TestSnippetLogsGoldens", "TestSnippetLogsErrors", "TestSnippetLogsValues", "TestSnippetLogsTruncated"},
		Text:   map[snippet.Family]string{snippet.Unix: journalPreflight + "journalctl --no-pager -o short-iso -u {{var:unit}} -n {{var:limit}}"},
		Parse: func(o snippet.Output, _ snippet.Family) (any, error) {
			d, e := journalResult(snippetRun(o))
			if e != nil {
				return nil, e
			}
			if w, ok := d.(opsWarnings); ok {
				s, _ := w.data.(string)
				return opsWarnings{data: logLines(o, s), warnings: w.warnings}, nil
			}
			s, _ := d.(string)
			return logLines(o, s), nil
		},
	}, {
		Name: "docker-logs", Type: "host", Replaces: "docker logs", Reader: "KomandoCall+Docker.swift:10-54",
		Tier: capability.Read, Shape: "docker-logs/1",
		Vars: []snippet.Var{{Name: "container", Channel: snippet.Text, Pattern: containerNameRe, MaxLen: 255,
			Longest: strings.Repeat("a", 255), Required: true}, logLimitVar},
		Checks: []string{"TestSnippetLogsGoldens", "TestSnippetLogsErrors", "TestSnippetLogsValues"},
		Text:   map[snippet.Family]string{snippet.Unix: "docker logs --tail {{var:limit}} {{var:container}} 2>&1"},
		Parse:  func(o snippet.Output, _ snippet.Family) (any, error) { return logLines(o, o.Stdout), nil },
	}}
}
