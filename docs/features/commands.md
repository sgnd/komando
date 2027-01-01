# Running commands

Run commands and scripts on one or many servers, start long tasks, and save
commands you use often. [All docs](README.md)

## Run a command

```bash
komando host ssh exec web1 -- uptime
```

```text
 10:42:01 up 34 days,  2:11,  1 user,  load average: 0.12, 0.08, 0.05
```

Typed alone at your terminal, `komando host ssh exec` asks for the server (from your
list), then the command.

Everything after `--` is the command, and it runs on all picked servers in
parallel. One word is a line for the server's login shell, as `-c` is:
`exec @web -- 'df -h / | tail -1'`. Two or more words are the command and
its arguments as your shell gave them: Komando quotes each word for the
server's shell (sh, or PowerShell on a Windows server), so
`exec web1 -- grep -c -F 'a b' /etc/hosts` searches for `a b`, and an empty
word stays an empty argument. A `*`, `~`, `$`, `|` or `;` inside those words
is text on the server: for the server's shell to read it (a pattern, the
server's home folder, a variable, a pipe), give the line as one word
(`-- 'ls /var/log/*.gz'`) or with `-c`. Before the run Komando names each
such word (also one with `[` or a brace list such as `{a,b}`) on stderr and
in `meta.warnings`, by its number after `--` and the characters it holds,
because a command can succeed on the literal text and say nothing:
`-- rm -f '/tmp/*.log'` deletes nothing and exits 0. A word that starts
with `~/` is refused with `USAGE` before the run: no program reads it as
the home folder, and `mkdir -p` would make a folder named `~`. A lone `~`
(`tr '~' _`) gets the note only. A first word
`NAME=value` is the program's name on the server (exit 127): give the
variable with `--env NAME=VALUE`. On a Windows server PowerShell's own
commands get the words exactly, and read `*` and `~` in a path themselves.
Komando runs Windows PowerShell there (`powershell`, 5.1), which passes
words to a native program (an `.exe`) by its own rules: an empty word is
dropped, and a word with a `"` in it can reach the program split in two.
`policy check -- WORDS` reads the words as exec sends them to a Unix
server. Komando's own flags go before `--`: `exec web1 -- uptime --dry-run`
is refused, because `--dry-run` there would be part of the command and the
command would really run. When the command on the server takes such a flag
itself (`apt-get upgrade --dry-run`), give it as one string with `-c`.

The `--` is required: `komando host ssh exec web1 apt-get install -y nginx` is a
usage error (exit 2) and runs nothing, because Komando would read `-y` as
its own `--yes`. The same holds for every command that hands words to
another program: `cluster kubernetes exec`, `cluster kubernetes shell`, `cluster kubernetes raw` and `cache redis raw`.

```bash
komando host ssh exec @web -P 20 -- 'df -h / | tail -1'           # up to 20 servers at once
komando host ssh exec tag:prod --sudo -- systemctl is-active nginx
komando host ssh exec db1 --read-only -- 'df -h /var/lib/postgresql'   # SQL itself: komando database postgres query
komando host ssh exec web1 -c "grep -c -F -x 'a b' /tmp/list.txt"       # quotes inside: one string with -c
```

| Flag | What it does |
|------|--------------|
| `-c`, `--cmd 'COMMAND'` | Give the command as one string instead of after `--`. |
| `-s`, `--sudo` / `--sudo-user NAME` | Run as root, or as another user (uses the server's `--sudo-credential` password if set). |
| `-C`, `--dir PATH` | Run in this folder on the server. |
| `-e`, `--env KEY=VALUE` | Export a variable first (repeatable; a comma stays in the value). |
| `--timeout 10m` | Time limit per server (default 5m). |
| `-P`, `--parallel 20` | How many servers at once (default 10). |
| `--fail-fast` | Start no more servers after the first failure. |
| `--stream` | Print output live, as it comes, a whole line at a time (in JSON: one event per line). |
| `--stdin-file FILE` | Send a local file as the command's input (`-` = Komando's own input). |
| `--pty` | Give the command a terminal (some tools need one). |
| `--read-only` | Say the command only looks (see below). |

### Results and exit codes

Each server gets its own output, errors, exit code and run time. If the
command fails on any server, Komando exits 5. If Komando cannot connect or
log in, it exits 4, except when the server does not answer within
`--connect-timeout` (`CONNECT_TIMEOUT`): that exits 7, like other
timeouts.

With `-o text`, one server prints like `ssh`: its output, its errors, and a
closing `Error: server web1 failed (exit 3)` when it fails. Several servers
get a block each:

```text
=== web1 [ok, exit 0]
active
=== web2 [failed: exit 3]
[stderr] inactive
Error: 1 of 2 failed: web2 (exit 3)
```

With `--fail-fast`, servers that never started are reported as skipped, not
failed. With `--parallel 1`, servers run one by one, in name order. Output
longer than `--max-output` (256 KiB per stream) is cut, and Komando says so.

### When the connection drops

Sometimes the link to a server breaks while a command is running: the VPN
drops, the Wi-Fi changes, a firewall cuts the connection. Komando then
cannot know how the command ended. That server's result says so:

- error code `CONNECTION_LOST`, exit code 4 (other servers keep their own
  results; the worst exit code wins, as usual);
- the output that arrived before the break, with `exit_code` -1 (unknown);
- in text mode: `=== web2 [failed: connection lost, outcome unknown]`.

The command may still be running on the server, or it may already have
finished. Do not run it again yet (an upgrade or a migration twice can
hurt). First look, with a read-only command: its log file, `ps`,
or the change it should have made:

```bash
komando host ssh exec web2 --read-only -- 'tail -20 /var/log/unattended-upgrades/unattended-upgrades.log'
komando host ssh exec web2 --read-only -- 'ps -ef | grep -v grep | grep apt'
```

If the server stops answering (a VPN that went away without a word),
Komando notices within about a minute instead of waiting for `--timeout`.

This is different from:

| What happened | Error code | Exit |
|---------------|-----------|------|
| could not connect at all (the command never started) | `CONN_UNREACHABLE`, `CONNECTION_REFUSED`, `AUTH_FAILED`, ... | 4 |
| the link broke before the command started (it did not run) | `CONNECTION_LOST`, message says "it did not run" | 4 |
| the link broke while the command ran (outcome unknown) | `CONNECTION_LOST` | 4 |
| the command ran and failed | `COMMAND_FAILED` (per server: its `exit_code`) | 5 |
| the command ran longer than `--timeout` (Komando stopped it) | `TIMEOUT` | 7 |

On one Linux or Unix server a [session](#long-tasks-sessions) keeps running
on the server, keeps its output and exit code there, and `--attach ID` reads
on after a drop.

### Protected servers and `--read-only`

On a protected server, a command asks first (at your terminal Komando asks
you; an AI agent or a script adds `--yes` after a person agrees; see
[Safety](safety.md)), unless you add `--read-only` to say it only looks.

`--read-only` is a strict allowlist, on every server: the command runs only
when Komando knows every part of it only reads. Anything else is refused
with `READ_ONLY_VIOLATION`; drop `--read-only` and confirm the change
instead. What passes:

- Plain read tools: `cat`, `tail`, `head`, `ls`, `stat`, `df`, `du`, `free`,
  `uptime`, `ps`, `grep`, `wc`, `id`, `jq` and the like, also in a pipe, a
  `for` loop or after `sh -c`.
- Tools whose options decide, with the options Komando knows read: `find`
  without `-delete`/`-exec`, `sed -n`, `sort`, `awk` that only prints,
  `journalctl`, `dmesg`, `ss`, `tar -t`, `openssl x509`. A long option is written in full
  (`--quiet`, not `--qui`): a tool reads a shortened name as any option
  that starts with it, `sed --in` as `--in-place`.
- Commands with subcommands, in the forms that read: `systemctl status`,
  `is-active`, `list-units`, `show`; `docker ps`, `logs`, `inspect`,
  `stats`; `kubectl get`, `describe`, `logs`, `top`; `ip addr`, `ip route`;
  `iptables -L`/`-S`; `apt list`, `dpkg -l`, `rpm -q`; `nginx -t`,
  `sshd -T`. A subcommand Komando does not know is refused, not waved
  through.
- `sudo -n`, `sudo -u USER`, `timeout 10`, `nice`, `env NAME=VALUE`, `time`
  and `xargs` (with a plain read tool) in front of such a command, and
  `set -e`, `-u` and `-o pipefail`.

What does not pass, besides clear changes (`rm`, `tee`, `> file`,
`sed -i`, `systemctl restart`, `apt install`): a program Komando does not
know (your own tool, `curl`, `wget`, `nc`), `git` (a repository's own
config can run a program on `git status` or `git diff`), an option or
subcommand it has not heard of, `kubectl --kubeconfig` and other client
settings, `sudo -E`, unquoted braces (`{a,b}`), `${x@P}` and other
expansions bash evaluates, `let`, `printf -v`, `test -v`, `set -x`,
`psql` and `mysql` (nothing holds them to a read-only transaction; use
`komando database KIND query`, which is), and setting a variable with an upper-case
name (`PATH`, `PS4`, `TAR_OPTIONS`, `KUBECONFIG` ...: programs read such
names as settings or code) by `NAME=`, `export`, `read`, `for` or `-e`.
Use a name with a lower-case letter (`-e dir=/var/log -- 'du -sh $dir'`);
`LANG`, `LC_*`, `TZ`, `TERM` and `COLUMNS` are fine. A command that uses an
`-e` value has no double quotes: in `"$dir"` the value is one word Komando
cannot check. A value with `*`, `?`, `[`, `{`, `~` or a backslash is refused:
bash would expand it into names Komando cannot see. `kubectl config view --raw` is refused too: it prints the
kubeconfig's credentials. For a server's state, Komando's
own reads need no shell command at all: `komando snippet exec logs`,
`snippet exec docker-ps`. `cluster kubernetes exec` checks its `--read-only` the same way.

A command Komando cannot follow is refused the same way: `eval`, `source`,
a command name in a variable (`$X file`), a shell or python reading a
script it cannot see (`... | sh`, `python3 -c`). Text after `sh -c` or
`bash -lc` is checked like the command. With `--stdin-file`, the input is
checked too, so `--read-only --stdin-file check.sh -- 'bash -s'` works when
the script only looks. `exec --script --read-only` needs a shell as the
interpreter (`sh`, `bash -eu`). Script arguments (`--arg`, or words after
`bash -s --`) are refused under `--read-only`: put the values in the
script. An argument the check cannot see (`find /data $X`) is refused for
commands whose arguments decide what they do (`find`, `sed`, `sort`,
`kubectl` ...); `-e` values are filled in first. Other input (a CSV for
`wc`) is data and is not read as commands.

Komando blocks destructive commands (`rm -rf /`, `mkfs`, `reboot`,
`DROP DATABASE`, ...) everywhere unless a person allows them. See [Safety](safety.md).

### Pass a password to a command

A password for the remote command can come from the vault, so it is never
typed or shown: `-e DB_PASS=credential:prod-db`. Komando fills in the value on
the way to the server. It goes to the command on its input, not on its
command line, so other users of the server do not see it in `ps` and it is
not written to sudo's log. Values that are not from the vault are on the
command line as usual.

### Times, sizes and KEY=VALUE flags

Every flag that takes a time reads it the same way: a number and a unit,
such as `30s`, `10m`, `2h`, `1h30m` or `7d`. A number without a unit is
refused (`--older-than 30` could mean seconds or days), except `0`.

Every size flag (`--max-bytes`, `--max-output`) takes bytes (`1048576`)
or a size with a unit: `256KiB`, `10MB`, `1GB`. KB and KiB both mean
1024 bytes, MB and MiB both 1024 KiB.

A KEY=VALUE flag (`--env`, `--label`, `--option`) takes one pair each
time; repeat it for more: `--label team=ops --label env=prod`. A value
keeps its commas (`--option hosts=a,b`), and a second `KEY=` after a
comma is refused, so `--option a=on,b=x` is never read as one value.

### How many: `--limit`

Every list command takes `-n/--limit N`, the most items to show (in
`cluster` commands `--limit` only, since `-n` is the namespace there).
A command that runs on several servers counts per server. Without
`--limit` a list shows what it always did: everything, or the default
its help names (`audit` 50). `--limit 0` shows all where
the help says so. When a list stops at its limit, the JSON has
`meta.truncated: true` and `-o text` prints on stderr
`Note: showing the first N; --limit 0 shows all` (some commands put their
own cut note in their output instead).

### Other names

Help shows one name per command. Plurals and the words people often type
(`servers`, `databases`, `ls` for `list`) find the same command, and
`komando schema NAME` says which command a name runs.

## Run a local script

`komando host ssh exec TARGET --script FILE` sends a script file from this computer
to the servers and runs it. Nothing is left on the server's disk.

```bash
komando host ssh exec @web --script ./deploy.sh --arg v1.2.3 --sudo
komando host ssh exec db1 --script ./backup.py --interpreter python3
```

The interpreter comes from the script's `#!` line, or from `--interpreter`
(otherwise `sh`). `--arg` values reach the script as `$1`, `sys.argv[1]`,
`$ARGV[0]` and so on, for sh, bash, python, perl, ruby and node alike.
The script is sent as the interpreter's input, so `--stdin-file` and
`--pty` do not go with `--script`. Through `env` (`#!/usr/bin/env -S bash -e`), the program after env's own
options is the interpreter, with its arguments. A script that holds a value
Komando hid (`[hidden]`) is refused (`HIDDEN_VALUE`), as is such a file
given to `exec --stdin-file`.

`--dry-run` starts nothing on the server: Komando opens no connection to it
and sends no script. It reads the script file on this computer, checks it as
the real run would, and shows for each server the command that would run
(`remote_command`) and how many bytes it would get as input (`stdin_bytes`).
So a dry run does not show that the server answers or has the interpreter;
`komando test TARGET` checks the connection. The same holds for a dry run of
a command after `--` or in `-c`.

## Long tasks (sessions)

On one Linux or Unix server (no `--pty`), `exec` runs the command in a
*session* on the server. A session keeps running if you disconnect, and keeps
its output and exit code there. `exec` prints the session ID first (the first
JSON line), waits `--wait` (default 1 minute) and returns the output and the
exit code. When the run goes on, it exits 7 (`SESSION_WAIT_TIMEOUT`) with
`next_from`, the byte to read on from.

```bash
komando host ssh exec web1 -- 'tar czf /backup/www.tgz /var/www'
komando host ssh exec web1 --sudo --wait 10m -- 'apt-get update && apt-get -y upgrade'
komando host ssh exec db1 --script ./migrate.sh --arg v2           # a script from this computer
komando host ssh exec db1 --sudo-user postgres --stdin-file ./fix.sql -- 'psql app'
komando host ssh exec web1 --log-max 100MiB -- ./noisy.sh          # the server keeps at most this much output
komando host ssh exec web1 --attach ID                             # read the rest, wait --wait for the end
komando host ssh exec web1 --attach ID --offset 4096               # only what is new: next_from of the last read
komando host ssh exec web1 --attach ID1,ID2                        # several sessions on the same server
komando host ssh exec web1 --attach ID --stop                      # stop it (TERM; --signal KILL for a hard stop)
komando host ssh exec web1 --attach ID --remove                    # delete a finished session's folder
```

Good to know:

- `--attach` works on one server, the one the exec that started the session
  named.
- A session that ended and was read to its end is removed by the one who
  started it; the others are swept after 7 days.
- When the run left no process in its own process group, `exec` waits up
  to 20 seconds more for a server that is slow to write the output. When a
  run ends while its output may still be written (a process it started in
  the background still holds the output, or the server stays slow), `exec`
  says so in a warning (`meta.warnings` in JSON, with `next_from`): the
  output shown may be incomplete. The session then stays until a read finds
  the output whole, and `--attach ID --offset N` reads the rest once the
  writer is done; `next_from` then comes with exit 0 too. On a server
  without `setsid` Komando cannot tell and warns after 3 seconds. A process
  that holds the output in another process group (`setsid server &`) costs
  about 23 seconds before `exec` returns; with a `--wait` shorter than that,
  `exec` exits 7 and `--attach ID` gives the exit code.
- `--stop` and `--remove` are changes: a protected server asks first, and a
  read-only key may not use them, nor `--read-only` (`USAGE`). `--stop` works only from the computer that
  started the run (`SESSION_RECORD_MISSING` elsewhere); a run started with
  `--sudo` is stopped through sudo as the same user. `--remove` refuses a
  running session (`SESSION_BUSY`): stop it first.
- A stopped run keeps its output up to the stop, and `--attach ID` says it
  was stopped and with which signal. `--signal KILL` gives the run no
  ending: output the server still held can be lost. After a stop or the
  `--timeout`, when a process of the run outlives it and still holds the
  output open, up to 4 KiB of the run's last output can be lost: nothing
  writes into the session once it has ended. `--signal` takes TERM
  or KILL: a run in a session ignores INT and QUIT (it runs in the
  background) and HUP (nohup). A run still running 5 seconds after the
  stop gives `SESSION_STILL_BUSY`: it may still be ending, so wait for it
  with `--attach ID --wait`; use `--signal KILL` only when it traps or
  ignores TERM.
- The session merges stdout and stderr into one output: a single-server
  `exec` result has no separate stderr.
- `--sudo` uses the server's `--sudo-credential` password when it has one. The
  password is sent as input (never on a command line) and waits in a private
  file only the session's user can read. The run first asks sudo whether it
  needs a password: when it does not, the file is deleted unread; when it
  does, sudo reads it before the command starts. Either way the command can
  never read it.
- The session's folder is `~/.komando/sessions/ID` on the server, owned by
  the login user (folder 0700, files 0600). A folder that is a link, or that
  others can write, is refused (`SESSION_FOLDER_DENIED`).
- A run on several servers (`@web`), with `--pty`, or on a Windows server is
  not in a session: it ends with the connection. Run it once per server, or
  without `--pty`, to get one.
- When the connection drops (`CONNECTION_LOST`), a run in a session goes on:
  read it with `--attach ID`, never run it again.

## Snippets (ready-made and saved commands)

A snippet is a saved command. Komando comes with ready-made ones
(`health`, `disk`, `memory` and more; see [Health](health.md)), and you
can save your own next to them.

```bash
komando snippet list                                  # built-in and saved
komando snippet list --category saved                 # only your own
komando snippet create restart-app 'systemctl restart {{app}}' --needs-sudo
komando snippet create disk-of 'df -h {{path=/}}' --read-only --desc 'Disk use of a path'
komando snippet exec restart-app @web --var app=shop
komando snippet exec disk-of web1 --var path=/srv
komando snippet remove disk-of
```

- `{{app}}` is a blank you fill in with `--var app=...`. `{{path=/}}` has a
  default.
- Komando treats a snippet as a change, so a protected server asks first,
  unless you saved it with `--read-only` because it only looks. A read-only
  snippet is checked like `exec --read-only` when you save it. If, with its
  blanks filled in, it no longer passes that check, it runs as a change.
- A `--var` value may not start with `-`, because a program would read it
  as an option (`OPTION_LIKE_VAR`). Write a path like that as `./-name`. A
  number or a relative time (`-5`, `-2h`) is fine.
- A built-in name (`disk`, `health`, ...) cannot be reused. Replace one of
  your own with `--overwrite`.
- A `--var` the snippet has no blank for is refused (`UNKNOWN_VAR`), so a typo
  never runs the snippet with its default.
- `snippet exec --no-sudo` skips sudo even when the snippet asks for it.

## At your terminal: Komando asks for what is missing

There is one way to use Komando: `komando NOUN VERB [TARGET] [FLAGS]`.
At your own terminal, leave something out and Komando asks for it, one line
at a time, in the normal screen (your scrollback keeps it):

```text
$ komando host ssh show
   1  web1  ubuntu@10.0.0.5
   2  web2  ubuntu@10.0.0.6
TARGET: 1
$ komando host ssh show web1
...
Next time: komando host ssh show web1
```

- It asks only what the command needs: missing arguments, required flags,
  and the few values a command is useless without (the SQL of `database KIND query`,
  the command of `exec`). Labels are the real names: `CONN (database):`,
  `TARGET:`, `--old:`. `?` explains the question; Enter takes the default
  in brackets.
- Lists come from what Komando knows: a number picks a row, part of a name
  narrows the list, and a selector (`@web`, `tag:db`) or a new name is
  taken as typed. With one item that is not protected Komando uses it and
  says so (`Using prod-db (the only one of your databases)`); a protected
  one is never picked for you. With none it says how to add one.
- It then shows the whole line (`$ komando ...`). A read runs at once. A
  change asks `Run it? [y/N, d = --dry-run first]` (Enter is No; `d` shows
  what it would do and asks again). One that deletes for good asks you to
  type the name of what goes (or how many). A protected target asks its
  usual ``web1 (protected): about to run `komando ...`, which can change it. Continue? [y/N]`` instead.
- `komando host ssh add` (or `vpn KIND add`, `database KIND add`, `cache redis add`,
  `queue kafka add`, `storage s3 add`, `cluster kubernetes add`, `registry oci add`) typed alone
  asks that kind's own questions: which kind, a name, the address or the
  parts of the URL, the user, the port, how you log in, and whether it is
  production. A password is never asked here: the command asks for it
  itself, hidden (`--ask-password`). A password pasted with the address
  (`root:secret@10.0.0.5`) is taken out before it is drawn. After the add,
  `komando test` shows that it answers; if it does not, Komando says the
  commands to change, test again or remove it.
- Ctrl-C at a question stops it and nothing runs. Komando never adds
  `--yes`, `--allow-dangerous`, `--reveal` or `--write` for you.
- After a command you ran ends well, Komando may say what usually comes
  next, on one line on stderr with at most three commands (`Next: komando
  test prod-db`). Every add, edit, rename and rm has one. Nothing "next"
  is printed on stdout; scripts and agents read `data.next`. `komando host
  ssh show web1` (`database KIND show`, `vpn KIND show`, `group list GROUP`, `credential key show`,
  `credential password show`, `config get`) ends with the commands for
  that item.

`komando` alone shows the commands by group, START first. A command typed
in full runs as it always did. Nothing is ever asked of an AI agent, a
script, a pipe, a CI job (`CI` set), a dumb terminal (`TERM=dumb`) or JSON
output: they get the usual `USAGE` error that names what is missing.

## Interactive shell (for people)

```bash
komando host ssh shell web1             # log in, with a status line first
komando host ssh shell web1 --dry-run   # shows the server, address, user and --via path; connects nothing
```

`shell` logs you in to the server, through its `--via` path (VPN and
bastions) when it has one. Inside a shell you can type anything, so on a
protected server Komando asks `[y/N]` first, as `database KIND shell` does on a
protected conn. A shell needs a person at a terminal: agents and scripts
get `NEEDS_TERMINAL` and use `exec` instead.

### Where am I? (status lines)

When you type a command yourself, Komando prints one line saying where you
are working, before it connects. It does this for the commands you stay
inside: `shell`, `database KIND shell`, `cluster kubernetes shell`, `cluster kubernetes tunnel start`,
and `cluster kubernetes raw -- logs -f`.

```text
komando: shell on web1 (deploy@10.0.1.5) via vpn office → bastion
komando: shell on db1 (root@10.0.0.5) · PROTECTED
komando: psql on prod-db (read-only) via bastion
komando: forwarding 127.0.0.1:8080 → svc/api:80 on prod-k8s (Ctrl-C stops)
komando: following logs on web1, web2 (Ctrl-C stops)
```

- `via` is the way there: the VPN first, then the bastions.
- A protected server or database says `PROTECTED`, in red unless `NO_COLOR`
  is set.
- On a terminal that cannot show them (`TERM=dumb`, or a locale such as
  `LANG=C` that is not UTF-8), Komando writes the marks in its own lines
  (errors, hints, warnings) in ASCII: `+` for ✓, `x` for ✗, `*` for ●, `->`
  for →, `-` for ·. A result (a file, a row, a log line) is always shown as
  it is.
- When a `shell` or `database KIND shell` ends, one more line says how:
  `komando: left web1 (exit 0, 12m)` or
  `komando: connection to web1 lost after 3m`.
- When a command connects a VPN by itself, Komando says that the VPN stays
  up and how to stop it.

These lines go to stderr, and only to a person at a terminal. Agents,
scripts and pipes never get them, and the JSON output does not change.

## See what is still running

Some things keep running after the command that started them: a VPN (from
`vpn KIND start`, or connected by a command), a server login kept by
`komando test`, a tunnel, or an exec session on a server. `komando status` lists
them all:

```bash
komando status
```

```text
KIND    NAME                   DETAIL                                             SINCE
vpn     office                 used 3m ago, closes in 26m if unused               42m
login   web1                   kept for 7h more (`komando test web1 --end` ends it)   1h
aws     dev,ops                SSO login, kept for 3h more (`komando logout aws --profile dev` ends it)   1h
tunnel  t1108-195255-ab12cd34  127.0.0.1:5433 → prod-db                            2h
exec    mfrggzdfmztwq2lknnwg23tpobyxe43uovwgy3tjnrswy5dxnzsxs  web1: tar czf /backup/www.tgz /var/www             15m
exec sessions run on their servers: `komando host ssh exec TARGET --attach ID` shows how one ended or reads on
```

With nothing running it says
`nothing running: no VPN sessions, server logins, tunnels or exec sessions`.

- It contacts nothing, so it is quick and works offline.
- An exec session stays on the list until `komando host ssh exec TARGET --attach ID
  --remove` (or a read to its end by the one who started it) removes it.
  Whether it still runs is known only on its server, which `--attach ID` asks.
- Agents get the same as JSON (`vpns`, `logins`, `aws_logins`, `tunnels`,
  `exec_sessions`). `status --changed` gives `stamp` alone
  ([Read again only after a change](#read-again-only-after-a-change)).
- An idle VPN closes after `vpn_idle` (see [Settings](settings.md)).

### Show it in your shell prompt

`komando status --short` prints a short note such as `vpn:2 tun:1` (how
many VPNs and tunnels are up), or nothing when nothing is running, so your
prompt can show it all the time. Add it yourself; Komando never changes your
shell files.

zsh (also with oh-my-zsh), in `~/.zshrc`:

```zsh
setopt PROMPT_SUBST
RPROMPT='$(komando status --short)'
```

bash, in `~/.bashrc`:

```bash
PS1='$(p=$(komando status --short); [ -n "$p" ] && echo "[$p] ")'"$PS1"
```

starship, in `~/.config/starship.toml`:

```toml
[custom.komando]
command = "komando status --short"
when = true
```

It reads only the process numbers Komando keeps beside its store (no
names, no key, no network, nothing written), prints no JSON and never
fails, so it is safe to run on every prompt. It is a quick hint: a VPN that
crashed a moment ago can still show until the next Komando command.
`komando status` is the full check.

### Read again only after a change

`komando status --changed` prints a stamp that moves when Komando's records
(servers, credentials, settings, the audit log) or what runs (VPN sessions,
tunnels, logins) may have changed. An app or a script that shows Komando's
data keeps the last stamp, runs this often, and reads the rest again only
when the stamp is new:

```bash
komando status --changed -o json
```

```json
{
  "ok": true,
  "command": "status",
  "data": { "stamp": "3f9c0a61d2e84b7a9c15e2f0b6d47a83" },
  "meta": { "contract": 3, "version": "…", "duration_ms": 4 }
}
```

In text it prints the stamp alone. It is worked out from the files alone
(the store's file and the file of what runs, and Komando's version): it
never opens the store, so it asks for no key or passphrase and costs about
one start of Komando. A write, a change of what runs, a restore, a store
move and an update of Komando each move it.

It is a hint for redrawing a screen, not a check:

- The same stamp means the records most likely did not change. A write in
  the same instant with the same file size is the one it can miss, so read
  again on a slow timer too (for example every five minutes) and whenever
  the person acts.
- It does not see a VPN or tunnel process that ended on its own, or an
  AWS IAM Identity Center login made outside Komando (`aws sso login`):
  `komando status` is the full check.
- It never says that a value is current or that nobody else changed the
  store. It tells nothing a process of yours could not read from the
  files' own times.

`--changed` and `--short` answer different questions: give one of them.

## Limits

- The `--` before a command's words is required for every command that
  hands words to another program; Komando's own flags go before it.
- Output longer than `--max-output` (256 KiB per stream) is cut.
- `--timeout` is per server (default 5m); a session is the way past it (it goes on after `--wait`).
- `--read-only` runs only commands Komando knows only read, on every
  target; script arguments (`--arg`, words after `bash -s --`)
  are refused under it.
- `exec --script` cannot be combined with `--stdin-file` or `--pty`.
- A snippet `--var` value may not start with `-` (except a number or a time
  back from now).
- A built-in snippet name cannot be reused for your own.
- `shell` and the questions for missing arguments need a person at a
  terminal: nothing is asked of an AI agent, a script, a pipe, a CI job
  (`CI` set), a dumb terminal (`TERM=dumb`) or JSON output.
- `komando status` lists exec sessions from Komando's own records; only
  `host ssh exec TARGET --attach ID` asks the server.

## Troubleshooting

| Error code | What it means | What to do |
|------------|---------------|------------|
| `USAGE` | an argument is missing, or the command's words were not after `--` (exit 2) | read the example in the error; put the command after `--` |
| `COMMAND_FAILED` | the command ran and failed on a server (exit 5) | read that server's output and `exit_code` |
| `CONNECTION_LOST` | the link broke; the command may still run, or may have finished (exit 4) | look first with a read-only command; a run in a session goes on: `host ssh exec --attach ID` reads it |
| `CONNECT_TIMEOUT` | the server did not answer within `--connect-timeout` (exit 7) | check the address and the `--via` path |
| `TIMEOUT` | the command ran longer than `--timeout`; Komando stopped it (exit 7) | raise `--timeout`, or run it in a session (it goes on after `--wait`) |
| `READ_ONLY_VIOLATION` | `--read-only`, but the command changes something or Komando cannot follow it (exit 6) | drop `--read-only`; a protected server then asks first |
| `HIDDEN_VALUE` | a script or `--stdin-file` holds a value Komando hid (`[hidden]`) | put `credential:NAME` in `-e` instead |
| `SESSION_WAIT_TIMEOUT` | the run in a session is still going after `--wait` (exit 7) | `komando host ssh exec TARGET --attach ID --offset N` reads on |
| `SESSION_BUSY` | `--remove` on a running session | `--attach ID --stop` first |
| `SESSION_NOT_FOUND` | no session with that ID | the ID is the first JSON line of the exec; `komando audit` shows it |
| `OPTION_LIKE_VAR` | a snippet `--var` value starts with `-` | write a path like that as `./-name` |
| `UNKNOWN_VAR` | the snippet has no blank of that name | check its blanks with `komando snippet list` |
| `NEEDS_TERMINAL` | `shell` without a person at a terminal | use `komando host ssh exec` |
