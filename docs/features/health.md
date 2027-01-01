# Health and network checks

Find out what a server is, whether it is healthy, and what it can reach.
[All docs](README.md)

## Learn what a server is

```bash
komando snippet exec facts web1
```

Run the `facts` snippet first on a server you do not know. It reports the
OS, CPU, memory, disk, load, IP addresses, the package manager, the init
system and which tools are installed, so you (or your agent) know which
commands fit. It also lists what needs attention in `warnings`. Typed alone
at your terminal, `komando snippet exec` asks for the snippet, then the
server (from your list); `komando snippet exec facts @web` looks at many at
once.

The answer is JSON (`-o json`). Besides the basics (`os`, `os_version`,
`kernel`, `cpus`, `mem_total_mb`, `tools` ...), each server's `data` has
these fields:

| Field | Meaning |
|-------|---------|
| `os_support` | `status` (`supported`, `extended`, `unsupported` or `unknown`: `extended` is Ubuntu Pro ESM or Debian LTS), `standard_support_until`, `extended_support_until`, `extended_by` (`ubuntu-pro-esm`, `debian-lts`), `past_standard_support`, `esm_enabled` (Ubuntu), `dates_checked` |
| `updates` | `total`, `security`, `source`, `index_age_days`: pending updates, read from the server's package index as it is (Komando does not refresh it; the `pkg-security-refresh` snippet does) |
| `reboot_required`, `reboot_packages` | a reboot is needed, and for which packages (Debian and Ubuntu; `kernel` when needrestart sees a newer kernel than the running one); on dnf/yum from `needs-restarting -r` |
| `services_need_restart` | services that run old code, from `needrestart` (or `needs-restarting -s` on dnf/yum); `null` without either, or without sudo |
| `sudo_nopasswd`, `login_user` | the login user, and whether sudo works without a password: the same check as `komando test` |
| `key_exchange` | the SSH key exchange the connection used: `protocol` (`ssh`), `name`, `post_quantum`, and a `hint` with what to change on the server when it is not post-quantum ([Security standards](security-standards.md#post-quantum)); not there over WinRM |
| `disks` | every real file system: `mount`, `device`, `size_mb`, `used_mb`, `avail_mb` and `used_pct` |
| `docker` | `installed`, `version`, `daemon_reachable`, `server_version`, `swarm` (the role: manager, worker, none), `containers_running` |
| `pm2` | Node.js apps run by PM2, outside containers: `daemon_users` (every user running PM2), `apps` of the login user (`name`, `status`, `pid`, `restarts`, `cpu_pct`, `memory_mb`), `other_users` |
| `listening` | `source` (`ss`, `netstat` or `/proc`), `process_names` (`all`, `own` or `none`), `ports[]` (`proto`, `address`, `port`, `process`, `pid`). Without root or passwordless sudo, only your own programs have names |
| `custom_units` | `unit`, `enabled`, `active` for each service or timer added by hand under `/etc/systemd/system` (not from a package); `failed_units` counts failed ones |
| `warnings` | things an agent must not miss, in plain words |

Only names are kept, never command lines or environments (they can hold
passwords), and secret-looking text is hidden.

### Just the numbers, fast

```bash
komando snippet exec facts-only web1 -o json
```

`facts-only` runs just the quick probes, in about a second, for an app or a
script that polls: `load` (`load` 1, 5 and 15 minutes, `cpus`), `mem`
(`mem_total_mb`, `mem_available_mb`, `swap_total_mb`, `swap_free_mb`),
`disks` (`disks`, `disk_root_total_gb`, `disk_root_used_pct`) and `system`
(`os`, `os_version`, `os_pretty`, `uptime_sec`). No package index, Docker,
ports, units or sudo; the keys of the other sections are left out. A
read-only ssh-gate key runs it. A value the server does not have is null; a
server without `/etc/os-release` (macOS, BSD) gives `os` and `os_version`
from `uname`.

`facts` only reads. It never refreshes a package index or starts anything,
and it uses sudo only when sudo already works without a password (it never
asks for one).

### What "unknown" means

When Komando cannot read something, the JSON says `null`, never `0` or
`false`. This matters most for security updates: a server whose OS is past
its support gets no new security updates, so its package index shows none
pending. Komando reports those as unknown, with a warning, instead of a
reassuring `0`. Agents should read `warnings` first.

### Where the support dates come from

Komando has a small built-in table
for Ubuntu LTS, Debian, RHEL and its rebuilds (Rocky, AlmaLinux, Oracle
Linux, CentOS), Alpine and Amazon Linux, taken from each vendor's release
page (the sources are listed in `internal/cli/host_facts_support.go`). The JSON
shows the date it was checked (`os_support.dates_checked`). A release that
is not in the table, such as a short-lived Ubuntu release, is `unknown`. For
Ubuntu, Komando also asks `pro status` whether ESM is enabled.

## Check server health

Komando comes with ready-made checks (built-in snippets). Run one on any
target:

```bash
komando snippet exec health @web                  # uptime, load, memory, disk, failed services
komando snippet list                              # all of them, with what they run
komando snippet list --category security          # one category
komando snippet exec top-mem web1
komando snippet exec big-dirs web1 --var path=/srv
komando snippet exec oom all --var since=-2h
```

Typed alone, `komando snippet exec` asks for the snippet, then the target.

| Category (`--category`) | Snippets |
|-------------------------|----------|
| system | `health`, `disk`, `inodes`, `memory`, `big-dirs`, `big-files`, `cron-all`, `time-sync` |
| process | `top-cpu`, `top-mem`, `process`, `oom` |
| network | `connections`, `firewall` |
| web | `nginx-test`, `nginx-sites`, `apache-test` |
| security | `auth-failures`, `last-logins`, `sshd-config`, `sudoers` |
| maintenance (these change things) | `apt-clean`, `drop-caches`, `journal-vacuum` |

Some snippets have blanks with defaults, for example `big-dirs` takes
`--var path=/srv --var depth=2`. `komando snippet list` shows each snippet's
blanks. A time back from now is written with a minus (`since=-2h`), as
journalctl reads it.

Checks that have their own command are not in the table above:

| Check | Command |
|-------|---------|
| listening ports | `komando host ssh exec TARGET --sudo --read-only -- ss -tlnp` |
| a name in DNS | `komando host ssh exec TARGET -- getent hosts NAME` |
| a URL answers | `komando host ssh exec TARGET -c "curl -sS -o /dev/null -w '%{http_code}\n' URL"` |
| services, failed units | `komando snippet exec svc-list TARGET` |
| one service | `komando snippet exec svc-status TARGET --var unit=nginx` |
| journal errors | `komando host ssh exec TARGET --sudo -c "journalctl --no-pager -p err --since '1h ago'"` |
| pending updates | `komando snippet exec pkg-upgradable TARGET` |
| security updates | `komando snippet exec pkg-security TARGET` |
| containers | `komando snippet exec docker-ps TARGET` |
| a Kubernetes cluster | `komando test CLUSTER` |
| database sessions | `komando database KIND query NAME` on the server's session view |
| a cache | `komando test CONN` |
| Docker clean-up | `komando snippet exec docker-prune-preview TARGET` |

To save your own checks, see [Snippets](commands.md#snippets-ready-made-and-saved-commands).

## Check the network from a server

These checks run *from* your servers, so you see what they see:

```bash
komando host ssh exec @web -- nc -z -w 5 10.0.0.5 5432    # can each server open a TCP connection?
komando host ssh exec web1 -c "curl -sS -o /dev/null -w '%{http_code}\n' https://example.com"
komando host ssh exec web1 --sudo --read-only -- ss -tlnp  # PROTO ... ADDRESS PROCESS
komando host ssh exec web1 -- getent hosts api.example.com
komando host ssh exec web1 -- dig +short MX example.com   # MX, TXT, CNAME, NS ... (needs dig on the server)
```

- `ss` shows the listening ports; add `--sudo` to see the process names.
  Small systems such as busybox have `netstat` instead.
- `getent hosts` shows the addresses the server would connect to. `dig`
  takes the record type (A, AAAA, CNAME, MX, NS, TXT, SOA, SRV, PTR or CAA)
  and has to be installed on the server.
- The limits are the program's own: `nc -w 5` gives up on a port after 5
  seconds, `curl --max-time 15` on a URL after 15 seconds.
- A command that is not one Komando knows only reads is not read-only:
  protected servers ask for a yes first.

## Check when a certificate expires

Read a certificate file on a server, or the one a service answers with. Both
only read, and need `openssl` on the server:

```bash
komando host ssh exec web1 --read-only -- openssl x509 -in /etc/ssl/certs/example.pem -noout -subject -enddate
komando host ssh exec web1 --read-only -- openssl x509 -in /etc/ssl/certs/example.pem -noout -checkend 1209600   # 14 days, in seconds
komando host ssh exec web1 --read-only -- 'openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null | openssl x509 -noout -subject -enddate'
```

- `-enddate` prints the last valid moment: `notAfter=Jan  9 21:59:03 2027 GMT`.
- `-checkend SECONDS` exits 1 when the certificate expires within that time,
  so Komando exits 5. It also exits 5 when `openssl` is missing or cannot read
  the file: a script looks at that server's `stdout`, which says
  `Certificate will expire`, and at `stderr` for an error.
- `s_client` asks the running service, so an old date there after a
  renewal means the service has not loaded the new file. `-servername` picks the site when one address serves several.
- Add `--sudo` when only root may read the file.

## Limits

- `facts` uses sudo only when it works without a password; it never asks
  for one. Without root or passwordless sudo, only your own programs in
  `ports` have names.
- `facts` never refreshes a package index, so `updates` is as fresh as the
  server's own index.
- The support dates cover Ubuntu LTS, Debian, RHEL and its rebuilds, Alpine
  and Amazon Linux; any other release is `unknown`.
- `facts` keeps only names, never command lines or environments.
- Snippets with blanks refuse a `--var` value that starts with `-`, except a
  number or a time back from now (see [Snippets](commands.md#snippets-ready-made-and-saved-commands)).

## Troubleshooting

| Error code | What it means | What to do |
|------------|---------------|------------|
| `SNIPPET_NOT_FOUND` | no snippet of that name (exit 3) | see them with `komando snippet list`; some checks are commands (table above) |
| `UNKNOWN_VAR` | `--var` names a blank the snippet does not have | check the blanks with `komando snippet list` |
