# Services, logs, Docker, packages, users

Day-to-day server administration, with structured results instead of raw
terminal output. [All docs](README.md)

## Check and restart a service

Most Linux servers start and watch their services with systemd. systemd
calls each service a unit (`nginx`, `php8.2-fpm`).

Two snippets read a service, and `systemctl` through `host ssh exec`
changes it:

```bash
komando snippet exec svc-status @web --var unit=nginx          # state, main PID, restarts, memory
komando host ssh exec @web --sudo -- systemctl restart nginx
komando snippet exec svc-status @web --var unit=nginx          # active again?
```

Typed alone at your terminal, `komando snippet exec` asks for the snippet
(from the list), then the server.

```bash
komando snippet exec svc-list web1                             # every service, with its state
komando host ssh exec web1 --sudo -- systemctl enable --now nginx
komando host ssh exec web1 --sudo -- systemctl stop old-worker
komando host ssh exec web1 --sudo -- systemctl start worker
komando host ssh exec web1 --sudo -- systemctl disable --now old-worker
komando logs web1 --unit nginx                                 # the unit's journal (see Logs)
```

- `systemctl` runs as the server's own program, so there is no `--wait`:
  read `svc-status` afterwards to see that the service is active.
- A change through `host ssh exec` is a change like any other: a protected
  server asks first. `--dry-run` shows the line without running it.
- Stopping, disabling or masking the SSH server (`ssh`, `sshd`,
  `ssh.socket`) stops with `POLICY_BLOCKED` until a person adds
  `--allow-dangerous`: it locks you out.

After you write or change a unit file, reload systemd so it reads it:

```bash
komando host ssh exec web1 --sudo -- systemctl daemon-reload
```

A user's own units (`~/.config/systemd/user`) take `systemctl --user`, as
the login user and without sudo:

```bash
komando host ssh exec web1 -- systemctl --user restart syncthing
```

A user's manager runs only while they are logged in, unless lingering is
on. A person with sudo turns lingering on once: `loginctl enable-linger USER`
on the server.

## Logs

`logs` reads one source: the systemd journal (`--unit`), a file (`--file`)
or a Docker container (`--container`).

```bash
komando logs web1 --unit nginx --since 30m --grep 'error|crit'
```

Typed alone, `komando logs` asks for the server, then which log and from
how long ago.

```bash
komando logs web1 --unit nginx --follow                 # keep watching; Ctrl-C to stop
komando logs web1 --unit nginx -p err --since today     # errors and worse
komando logs @web --file /var/log/nginx/error.log -n 50 --sudo
komando logs web1 --container api --since 10m --timestamps
```

`komando docker logs TARGET CONTAINER` reads the same as `logs --container`. The flags are under
[Reference](#reference).

Without `--sudo`, the journal shows only your own entries, and komando warns
you. A log file that does not exist exits 3.

## Docker

```bash
komando docker ps web1                         # running containers (--all for stopped ones too)
komando docker logs web1 api -n 100
komando docker restart web1 api
```

```bash
komando docker stats web1                      # CPU, memory, network and disk use
komando docker images web1
komando docker inspect web1 api                # a container, image or other object in full
komando docker pull web1 nginx:1.27            # fetch an image
komando docker stop web1 api                   # also: start
komando docker rm web1 old-api --dry-run       # remove a container
komando docker exec web1 api -- php artisan migrate:status
komando docker compose web1 --dir /srv/shop -- up -d --pull always
```

- Reading (`ps`, `stats`, `images`, `inspect`, `logs`) needs nothing extra.
- `start`, `stop`, `restart`, `pull`, `compose up` and a `docker run`
  through `docker raw` change things, so a protected server asks first.
- Before `compose up` (or `create`, `run`, `start`, `restart`, `pull`,
  `build`), komando reads the compose file on the server (`--file`, or
  compose's own names in `--dir`; at most 1 MiB, without sudo). A service
  that gets the server (privileged, added capabilities or devices, the
  host's network or processes, a bind of `/` or the docker socket) needs
  `--allow-dangerous`, as does a file komando cannot read or one that
  pulls in files it does not check (override files are read too; see
  [Clusters](cluster.md) for the full list and the moment between
  komando's read and docker's).
- `rm`, `prune`, `compose down -v` and other deletes delete for good: at
  your terminal komando asks you to type the server's name; an AI agent or
  a script adds `--allow-dangerous` after a person agrees
  ([Safety](safety.md)).
- `docker exec` passes the command's words as written, with no shell, so
  the image needs no `sh`. For pipes or `&&`, write the shell yourself:
  `-- sh -c 'ls /data | wc -l'`. Add `--read-only` when it only looks; it
  is checked as for `exec`: only commands komando knows only read run.
- `docker raw TARGET -- ARGS...` runs any other docker subcommand, under the
  same rules.
- `--sudo` runs docker through sudo, when your user is not in the `docker`
  group.

### Free disk space (docker prune)

```bash
komando docker prune web1 --dry-run                          # what would go, with sizes and a total
komando docker prune web1 --older-than 30d --all --dry-run   # also unused tagged images, older than 30 days
komando docker prune web1 --older-than 30d                   # do it (asks you to type web1)
```

`docker prune` runs `docker system prune`: it removes stopped containers,
dangling images, unused networks and build cache.

- `--dry-run` changes nothing. It asks docker on the server (only commands
  that list) and shows each container, image and volume that would go, the
  build cache docker can free, and a total. Image sizes count shared layers
  in every image, so the space really freed can be less.
- `--older-than 30d` keeps everything created in the last 30 days (docker's
  `until` filter).
- `--all` removes every image no container uses, not only dangling ones;
  the next deploy pulls them again.
- `--volumes` also removes unused anonymous volumes. That is data: look at
  the dry run first. With `--older-than`, docker has no age filter for
  volumes, so komando reads when each unused anonymous volume was made and
  removes only the older ones by name (`docker volume rm`), after the
  prune; a volume whose age it cannot read stays. The answer lists them in
  `volumes_removed`.
- The real run deletes, so it is confirmed like `docker rm`.

## Packages

`pkg` works with apt, dnf, yum, apk, zypper and pacman; komando finds out
which one each server uses.

```bash
komando pkg upgradable all --refresh            # refresh the package index first
komando pkg install @web htop
```

Typed alone, `komando pkg install` asks for the server, then the packages.

```bash
komando pkg rm web1 htop
komando pkg installed web1 nginx openssl        # installed versions (all without names)
komando pkg upgrade web1 --dry-run              # what would be upgraded
komando pkg upgrade web1                        # everything, or name the packages
komando pkg update web1                         # only refresh the package index
```

- `install` and `rm` report what changed (`changed: false` when there was
  nothing to do). An unknown package exits 3 (`PACKAGE_NOT_FOUND`).
- `upgradable` says how old the package index is, and suggests `--refresh`
  when it is more than a day old. `--refresh` rewrites the server's package
  index as root, so it is a change: on a protected server `pkg upgradable
  --refresh` and `pkg security --refresh` need a yes, and a dry run never
  refreshes.
- Removing packages a server needs (openssh-server, sudo, systemd, libc
  and the like) needs `--allow-dangerous`, however the name is written
  (`openssh-server:amd64`, `sudo.x86_64`, `openssh.server`). On apt
  servers, removing a package that would take one of them with it
  (`libssl3` takes openssh-server) stops with `POLICY_BLOCKED` before
  anything is removed.
- Package names are exact names: no options, patterns or a trailing `-`.
  For a local `.deb` or `.rpm`, use `komando copy` and `komando host ssh exec`.

### Security updates

`pkg security` and `pkg upgrade --security` handle a patch round: only
security updates, one server at a time, with a look at each server before
and after.

```bash
komando pkg security @web --refresh              # what is pending, and each server's state
komando pkg upgrade @web --security --dry-run    # the plan, and any stop it would hit
komando pkg upgrade @web --security              # patch, one server at a time
komando pkg upgrade @web --security --keep-going # do not stop at a server that changed
```

- `pkg security` only looks. It lists the security updates (apt:
  packages from the `-security` pocket; dnf and yum: updates with a
  security notice; zypper: security patches; pacman: what `arch-audit`
  names, when it is installed) and the server's state: running containers, failed
  units, pending updates, whether a reboot is required, and services that
  still run old code (from `needrestart` or `needs-restarting`). These
  come from the same check as the `facts` snippet, so both say the same.
- Some repositories say nothing about which update fixes a security hole:
  apk, pacman without `arch-audit`, and dnf/yum repositories without
  security notices (for example CentOS). There `security_notices` is
  false, `unclassified_updates` lists every pending update, and
  `warnings` says why the security list is empty.
- It also judges the OS (`os_support`, as in the `facts` snippet). On an OS past
  end of life the list can be empty while the server is not safe: the
  repositories publish no new fixes for it. komando then says so in
  `warnings`.
- `pkg upgrade --security` installs only those updates. On apt servers komando uses
  `unattended-upgrade` when it is installed (it picks security origins and
  follows the server's own settings), otherwise `apt-get install
  --only-upgrade` of the listed packages; changed config files are kept.
  If the server's unattended-upgrades is set to reboot by itself, komando
  uses apt-get instead. dnf and yum run `upgrade --security`, zypper
  `patch --category security`. On a server without security notices, and
  on pacman (Arch supports no partial upgrades), it stops with
  `SECURITY_UNSUPPORTED` and changes nothing: use `komando pkg upgrade`.
- needrestart does not restart services during the run. The result lists
  the services that need a restart (`services_need_restart`): restart them
  with `komando host ssh exec TARGET --sudo -- systemctl restart UNIT` when
  it suits you.
- After each server komando compares its state with the one before. Fewer
  running containers, a newly failed unit or a removed essential package
  stop the round with `UNEXPECTED_CHANGE` (exit 8); the other servers stay
  as they are and are listed in `not_run`. komando waits up to a minute for
  containers to come back first. `--keep-going` goes on after a failure or
  a change.
- komando never reboots. `reboot_required` says when a server needs one;
  see [Reboot](#reboot).
- The upgrade runs detached on the server, so a dropped connection does not
  break it halfway. `--security` waits up to 30 minutes per server; `--timeout`
  changes that. After a `TIMEOUT` the upgrade goes on: run `pkg security`
  again later to see what is left.
- It is a change like `pkg upgrade`: a protected server asks first. An
  update that would remove an essential package stops with
  `POLICY_BLOCKED` before anything changes (apt servers).
- A stale package index hides new fixes: komando warns when it is more than
  a day old; add `--refresh`.

## Reboot

A reboot is `systemctl reboot` through `host ssh exec`. It is destructive,
so the power rule stops it with `POLICY_BLOCKED` until a person agrees and
adds `--allow-dangerous`.

```bash
komando host ssh exec web1 --sudo --dry-run -- systemctl reboot   # what would run, and whether it would be blocked
komando host ssh exec web1 --sudo --allow-dangerous -- systemctl reboot
komando test web1 --wait 10m                                      # waits until SSH answers again
```

- Reboot one server per command. komando no longer goes through a group
  one at a time or checks the boot ID: run the reboot on the first server,
  wait with `komando test SERVER --wait 10m`, then take the next.
- A reboot ends the connection, so the command may stop with
  `CONNECTION_LOST` (exit 4) although the server restarts.

## Users

komando has no command for accounts: `useradd`, `usermod` and `userdel` run
through `host ssh exec`, and the rules for locking an account and deleting
one still apply.

```bash
komando host ssh exec web1 -- getent passwd                   # NAME:x:UID:GID:comment:HOME:SHELL
komando host ssh exec web1 --sudo -- useradd --create-home --shell /bin/bash alice
komando host ssh exec web1 --sudo -- usermod --append --groups sudo alice   # wheel on RHEL and Alpine
komando host ssh exec web1 --sudo -- usermod --lock --expiredate 1 alice    # SSH keys stop working too
komando host ssh exec web1 --sudo -- usermod --unlock --expiredate '' alice
komando host ssh exec web1 --sudo --dry-run -- userdel --remove alice
```

- Write a user's key as that user (`su alice -c '...'`), not as root: a link
  in the home folder could then not point the write at a root file.
- Locking or deleting `root` or the user komando logs in as stops with
  `POLICY_BLOCKED` until a person adds `--allow-dangerous`: komando could not
  log in afterwards to undo it, and root is the account that repairs a
  server.
- `userdel` deletes for good: the rule stops it the same way. Try
  `--dry-run` first.
- `getent passwd` lists system accounts too; filter on the UID column.

## Scheduled jobs (cron)

A scheduled job is a crontab line. Read the entries with the `cron-all`
snippet or `crontab`:

```bash
komando snippet exec cron-all db1                           # system and users, every entry
komando host ssh exec db1 -- crontab -l                     # the login user's crontab
komando host ssh exec db1 --sudo -- crontab -l -u www-data  # another user's crontab
```

To add one, write a file in `/etc/cron.d` with `fs write`. `--if-changed`
makes it safe to run again, and `--backup` keeps the old copy:

```bash
komando fs write db1 /etc/cron.d/nightly-backup --sudo --mode 0644 --if-changed \
  --content '0 2 * * * root /usr/local/bin/backup.sh >> /var/log/backup.log 2>&1
'
komando fs rm db1 /etc/cron.d/nightly-backup --sudo         # remove it again (a delete: a person confirms)
```

- A file in `/etc/cron.d` has a user field after the five time fields and
  ends with a newline.
- `%` in the command must be written `\%`: cron reads a bare `%` as a
  newline.
- `crontab -l -u USER` needs sudo for another user.

## Sudo

Commands that change something use sudo unless you add `--no-sudo` (`pkg`,
`snippet exec`): add it when you log in as root. `host ssh exec` and the
commands that read use sudo only when you ask: `--sudo` for `host ssh exec`,
`logs` and `docker`.

When sudo wants a password komando does not have, or the login user may not
use sudo, the command stops with `PERMISSION_DENIED` and a hint that names
the fix (`komando host ssh edit web1 --sudo-credential web1-sudo`, see
[Sudo passwords](servers.md#sudo-passwords-and-the-vault)). A server with
no sudo at all gives `TOOL_MISSING` (add `--no-sudo` as root). The same
holds for `pkg`, every `docker` command with `--sudo` (as root, leave out
`--sudo`), and snippets that use sudo.

## Whole jobs, step by step

Every step is a command; a person and an AI agent type the same ones.

```bash
# a service misbehaves
komando snippet exec svc-list web1                   # what is broken?
komando logs web1 --unit nginx --since 30m --grep error
komando fs replace web1 /etc/nginx/nginx.conf --old A --new B --backup --dry-run
komando host ssh exec web1 --sudo --dry-run -- systemctl restart nginx
komando host ssh exec web1 --sudo -- systemctl restart nginx
komando snippet exec svc-status web1 --var unit=nginx   # active again?

# a patch round
komando pkg security @web --refresh                  # what is pending, and each server's state
komando pkg upgrade @web --security --dry-run
komando pkg upgrade @web --security                  # one server at a time
komando host ssh exec web1 --sudo --dry-run -- systemctl reboot   # when reboot_required says so

# a person joins, then leaves
komando host ssh exec web1 --sudo -- useradd --create-home --shell /bin/bash alice
komando host ssh exec web1 --sudo -- usermod --lock --expiredate 1 alice   # stops logins, keeps the files
komando host ssh exec web1 --sudo --dry-run -- userdel --remove alice

# a nightly job
komando fs write db1 /etc/cron.d/nightly-backup --sudo --mode 0644 --if-changed --content '0 2 * * * root /usr/local/bin/backup.sh
'
komando snippet exec cron-all db1
komando fs rm db1 /etc/cron.d/nightly-backup --sudo

# a full disk on a Docker server
komando snippet exec disk web1
komando docker prune web1 --older-than 30d --dry-run # what would go, and how much
```

## Limits

- The `svc-list` and `svc-status` snippets and `logs --unit` need systemd; a
  server without it (most containers) stops with `NO_SYSTEMD`.
- On apt servers only, `pkg rm` and `pkg upgrade --security` check whether
  an essential package would go with another one; other package managers
  are not checked this way.
- `pkg upgrade --security` does not run on apk, pacman, or dnf/yum
  repositories without security notices: komando cannot pick only the
  security updates there.
- `pkg` takes exact package names only; for a local `.deb` or `.rpm`, use
  `copy` and `exec`.
- komando never reboots as part of a patch round.
- On Alpine, `useradd`, `usermod` and `userdel` need the `shadow` package.
- `logs --unit` reads the system journal, not a user's own units.

## Troubleshooting

| Error code | What it means | What to do |
|------------|---------------|------------|
| `UNIT_NOT_FOUND` | no service of that name (exit 3) | check the name with `komando host ssh exec TARGET -- systemctl list-units` |
| `NO_SYSTEMD` | the server runs without systemd (exit 3) | read its logs with `--file` or `komando docker logs` |
| `PERMISSION_DENIED` | sudo wants a password komando does not have, or the user may not use sudo | store the sudo password: `komando host ssh edit SERVER --sudo-credential NAME` |
| `TOOL_MISSING` | sudo, or a tool the command needs, is not installed (exit 3) | as root add `--no-sudo`; on Alpine, `komando pkg install TARGET shadow` for `useradd` |
| `PACKAGE_NOT_FOUND` | no such package in the server's package index | check the name; `komando pkg update TARGET` if the package is new |
| `UNEXPECTED_CHANGE` | a server changed after patching (exit 8); the rest were not patched | check it with `komando docker ps` and `komando host ssh exec TARGET -- systemctl --failed`, then run again or add `--keep-going` |
| `TIMEOUT` | a `--security` upgrade ran longer than `--timeout`; it goes on | run `komando pkg security` later to see what is left |
| `POLICY_BLOCKED` | a delete, a reboot or removing an essential package without `--allow-dangerous` | check with `--dry-run`, ask a person, then add `--allow-dangerous` |

## Reference

`logs` flags (also for `docker logs`, where they fit):

| Flag | What it does |
|------|--------------|
| `-u`, `--unit UNIT` | Read the systemd journal of this service. |
| `--file PATH` | Read this log file. |
| `-c`, `--container NAME` | Read this Docker container's log. |
| `-n`, `--limit N` | The last N lines (default 200). |
| `--grep REGEX` | Only lines that match (extended regex, any case). |
| `--since` / `--until` | A time range: a time back from now (`30m`, `2h`, `7d`), `today`, `yesterday`, or a date (`'2026-01-02 10:00'`). For a container, `today` and `yesterday` are the server's own midnight. |
| `-p`, `--priority` | Journal priority and worse: `emerg` to `debug`, or 0-7. |
| `-f`, `--follow` | Keep printing new lines until Ctrl-C. |
| `-s`, `--sudo` | Read the whole journal or a protected file. As root, komando does not read a file through a link another server user made (`IS_A_SYMLINK`), and `--follow` keeps reading the file it opened. |
| `--timestamps` | Show when each container log line was written (with `--container` only; journal lines have their time already). |
