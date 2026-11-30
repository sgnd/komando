package cli

import (
	"context"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// svc.

var svcProps = []string{"Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState", "MainPID", "ActiveEnterTimestamp", "NRestarts", "MemoryCurrent", "Result", "ExecMainStatus"}

func parseSvcShow(_ *store.Host, s string) any {
	var units []map[string]any
	for _, block := range strings.Split(strings.TrimSpace(s), "\n\n") {
		u := map[string]any{}
		for _, line := range strings.Split(block, "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			key := snake(k)
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && k != "Id" {
				u[key] = n
			} else if v == "[not set]" || v == "" {
				continue
			} else {
				u[key] = v
			}
		}
		if len(u) > 0 {
			u["healthy"] = u["active_state"] == "active"
			units = append(units, u)
		}
	}
	return units
}

func snake(s string) string {
	var b strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			if i > 0 && !(s[i-1] >= 'A' && s[i-1] <= 'Z') {
				b.WriteByte('_')
			}
			b.WriteRune(r + 32)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// logs.

func (o *logOpts) source() string {
	n := strconv.Itoa(o.lines)
	since, until, _ := o.times() // check() has refused a bad one
	grep := ""
	if o.grep != "" {
		grep = " | grep -iE -- " + sshx.Q(o.grep)
	}
	if o.follow {
		if grep != "" {
			grep = " | grep --line-buffered -iE -- " + sshx.Q(o.grep)
		}
		switch {
		case o.container != "":
			c := o.dockerLogs() + " --tail " + n + " -f"
			if since != "" {
				c += " --since " + dockerTimeArg(since)
			}
			return c + " " + sshx.Q(o.container) + " 2>&1" + grep
		case o.file != "":
			return "tail -n " + n + " -F -- " + sshx.Q(o.file) + grep
		}
		c := "journalctl --no-pager -o short-iso -n " + n + " -f"
		if o.unit != "" {
			c += " -u " + sshx.Q(o.unit)
		}
		if since != "" {
			c += " --since " + sshx.Q(since)
		}
		if o.priority != "" {
			c += " -p " + sshx.Q(o.priority)
		}
		return c + grep
	}
	switch {
	case o.container != "":
		c := o.dockerLogs() + " --tail " + n
		if o.grep != "" {
			c = o.dockerLogs()
		}
		if since != "" {
			c += " --since " + dockerTimeArg(since)
		}
		if until != "" {
			c += " --until " + dockerTimeArg(until)
		}
		c += " " + sshx.Q(o.container) + " 2>&1"
		if grep != "" {
			c += grep + " | tail -n " + n
		}
		return c
	case o.file != "":
		if grep != "" {
			return "grep -iE -- " + sshx.Q(o.grep) + " " + sshx.Q(o.file) + " | tail -n " + n
		}
		return "tail -n " + n + " -- " + sshx.Q(o.file)
	default:
		c := "journalctl --no-pager -o short-iso"
		if o.unit != "" {
			c += " -u " + sshx.Q(o.unit)
		}
		if since != "" {
			c += " --since " + sshx.Q(since)
		}
		if until != "" {
			c += " --until " + sshx.Q(until)
		}
		if o.priority != "" {
			c += " -p " + sshx.Q(o.priority)
		}
		if grep != "" {
			return c + grep + " | tail -n " + n
		}
		return c + " -n " + n
	}
}

func logsCmd() *cobra.Command {
	var lo logOpts
	c := &cobra.Command{
		Use:   "logs TARGET",
		Short: "Read logs from journald, a file or a container",
		Example: `  komando logs web1 --unit nginx --since 30m --grep 'error|crit'
  komando logs @web --file /var/log/nginx/error.log -n 50 --sudo
  komando logs app1 --container api --since 10m`,
		Args: cobra.ExactArgs(1),
		RunE: inCall(func(cl *call, cmd *cobra.Command, args []string) error {
			return runLogs(cl, cmd.Context(), "logs", args[0], &lo, lo.sudo)
		}),
	}
	lo.bind(c)
	return c
}

// runLogs reads logs once, or streams them with --follow. `docker logs`
// goes through here too, so -f behaves the same everywhere.
func runLogs(cl *call, ctx context.Context, name, target string, lo *logOpts, sudo bool) error {
	command, err := lo.build()
	if err != nil {
		return err
	}
	if lo.follow {
		if !cl.dryRun() {
			if err := lo.followCheck(cl, ctx, target, sudo); err != nil {
				return err
			}
		}
		return followLogs(cl, ctx, target, command, sudo)
	}
	shown := lo.source()
	return runOps(cl, ctx, opsSpec{name: name, target: target, command: command, display: shown, sudo: sudo, raw: true,
		parse: func(_ *store.Host, rr *sshx.RunResult) (any, *out.Error) { return lo.result(rr) }})
}

// net.

// cron.
