# Install, update, remove

komando is one program file. This page shows how to install it on macOS,
Linux and Windows, keep it up to date, turn on tab completion, and remove
it again.

## Install on macOS or Linux

Open a terminal (on macOS the **Terminal** app) and paste:

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/sgnd/komando/v0.35.1/install.sh | KOMANDO_VERSION=v0.35.1 sh
```

The line runs the installer of release v0.35.1 and installs exactly that
release.

Then check that it works:

```bash
komando version
```

It says `command not found`? The installer put komando in a folder your
terminal does not look in yet. Run the `export PATH=...` line it printed,
and add that line to `~/.zshrc` (macOS) or `~/.bashrc` (Linux) so it stays.

Want to read the script first? Download it, read it, then run it:

```bash
curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/sgnd/komando/v0.35.1/install.sh
less install.sh
KOMANDO_VERSION=v0.35.1 sh install.sh
```

The `install.sh` line in a release's `checksums.txt` is the hash of that
release's own copy of the script, the one at its tag
(`.../komando/vX.Y.Z/install.sh`). The copy on `main` moves on, so a pin by
that hash fetches the tag's copy, never `main`'s.

`KOMANDO_INSTALL_DIR=DIR` picks the folder. `KOMANDO_VERSION` picks the
version; without it (`sh install.sh`) the installer takes the newest release.

The installer installs a release only when it is signed with the komando
project's key, the check `komando update` makes: someone who replaced a
release's files cannot make it install them. It checks the signature with
OpenSSL 3, or with perl where there is none (macOS has perl; its own
`openssl` cannot check this kind of signature). A computer with neither
gets nothing installed and is told to install one. Releases up to 0.13.0
have no signature: the installer knows the checksums each of them was
released with, installs one (asked for with `KOMANDO_VERSION`) only when
its files match them, and says so.

## Install on Windows

1. Download `komando_windows_amd64.zip` (or `komando_windows_arm64.zip` on
   an ARM computer) from [Releases](https://github.com/sgnd/komando/releases).
2. Unpack `komando.exe` into a folder on your `PATH`.
3. Open PowerShell and run `komando version`.

What is different on Windows:

- komando keeps its data in `%USERPROFILE%\.komando`. It gives that folder
  an access list of its own: only your user and the system can open it.
  `komando doctor` warns when a file inside lets anyone else in.
- The vault key goes into Windows Credential Manager (see
  [Where komando keeps its data](settings.md#where-komando-keeps-its-data)).
- Paths use Windows form, for example a SQLite file
  `sqlite://C:\data\app.db`.
- Browser sign-ins (VPN and cloud logins) open your default browser, as on
  macOS and Linux.
- Known issue: on a Windows computer with an Intel processor that has AMX, an
  unexpected fault inside komando can end it with a Go runtime message
  (`exception dispatched below goroutine stack bottom`). It is a fault in Go's
  Windows runtime ([Go issue 81238](https://github.com/golang/go/issues/81238));
  normal use does not take such a fault, and it will be fixed when Go ships the
  fix.

You can also run the Linux version inside
[WSL](https://learn.microsoft.com/windows/wsl/install), with the macOS and
Linux steps above.

### Command line in WSL, the AI assistant on Windows

When komando is installed inside WSL and your AI assistant runs on Windows,
the assistant calls komando through `wsl.exe`:

```bash
wsl.exe -d <distro> -- bash -lc 'komando <command> -o json'
```

Tell komando once that an AI agent runs it there. Either add
`export KOMANDO_AGENT=1` to `~/.profile` inside WSL, or pass the variable from
Windows with `WSLENV=KOMANDO_AGENT/u` and `KOMANDO_AGENT=1` set in the
assistant's environment. Setting `KOMANDO_AGENT` to a value that is not empty
on the line is allowed too; clearing it is refused.

komando's agent guard reads `wsl.exe [-d <distro>] -- <command>` and
`bash -lc '<command>'` as the command inside them, and checks that command as
it checks any other. `komando agent skill install` installs the guard for
Claude Code, Codex, Cursor and Gemini CLI.

When the command line is installed only inside WSL, an assistant that
runs on Windows has no agent guard of its own: install the Windows build
too, or run the assistant inside WSL. [Safety](safety.md) says more.

## Other ways to install

- With Go installed: `go install github.com/sgnd/komando/cmd/komando@latest`.
- Check that a downloaded archive was built by komando's release workflow:

  ```bash
  gh attestation verify komando_linux_amd64.tar.gz --repo sgnd/komando
  ```

## Connect your AI agent

`komando agent skill install` gives the AI agents on this computer the
komando skill, and some of them also the guard that keeps secret files away
from them. Restart the agent afterwards.

| AI agent | Skill | Guard |
|----------|-------|-------|
| Claude Code | `~/.claude/skills` | yes |
| Codex, Cursor, Gemini CLI | `~/.agents/skills` | yes, where the agent's own folder exists |
| Cline | `~/.cline/skills`, where `~/.cline` exists | no |
| Kiro | `~/.kiro/skills`, where `~/.kiro` exists | no |
| Factory Droid | `~/.factory/skills`, where `~/.factory` exists | no |

With `--project` it uses the same folders inside the folder you are in.
`komando doctor` says when a skill is from another version.

OpenCode, Jules and Goose read an `AGENTS.md` file in your project: copy
[komando's](../../AGENTS.md) into it. komando knows Claude Code, Codex,
Cursor and Gemini CLI by itself; for every other agent, set
`KOMANDO_AGENT=1` in the agent's environment. [Safety](safety.md) says what the guard does.

## Update

```bash
komando update --dry-run   # is there a newer version? (changes nothing)
komando update             # install the newest release
```

`update` checks that the release is signed by the komando project,
downloads the release for this computer, checks it against the release's
signed checksums, runs the new program once to make sure it works here,
and only then puts it in place. If anything fails, the old komando stays.
Your servers, secrets and history in `~/.komando` stay as they are.

### When a newer release is out

`komando` alone, at a terminal, says so under its first line, with the
command to run; when komando is up to date it says nothing:

```text
A newer version is out: v0.35.1 (this is v0.26.0). Update with: komando update
```

- To know, komando asks GitHub at most once a day for the newest release's
  tag: the one request `komando update` makes too, to
  `https://github.com/sgnd/komando/releases/latest`. It sends nothing but
  the request and komando's version (`User-Agent: komando/VERSION`). It
  goes through your `HTTPS_PROXY` when one is set, as `komando update` does.
- The request runs in the background, at most once a day, when you run
  `komando` alone or `komando version` at a terminal. A script, a pipe,
  cron or JSON output never starts it, nor an AI agent, CI or root. No
  command waits for it. It is limited to 5 seconds, and a failure is not
  shown. The answer is kept in `~/.komando/newest.json`, apart from the
  store: reading it opens no store.
- `komando version -o json` gives the same answer as `newest` (`tag`,
  `newer`, `checked_at`), without a network call, for an app. An app that
  shows it sets `KOMANDO_UPDATE_CHECK=1` so that `version` may start the
  daily request for it. To check now, `komando update --dry-run` asks and
  changes nothing. Its `features` list says what an app may use of this
  komando beyond its commands and fields: `sign_in_to_app` is the VPN
  sign-in an app shows itself, `sign_in_to_app_questions` the VPN server's
  questions it answers ([VPN](vpn.md#a-sign-in-shown-by-the-desktop-app)).
- The line names a version and `komando update`, nothing else. komando
  never downloads or runs anything for it, and shows only a text that is a
  release tag (`v1.2.3`, or a pre-release such as `v1.2.3-rc.1`, shown only
  to a komando that is a pre-release itself).
- Turn it off with `komando config set update_notice off`, or with
  `KOMANDO_UPDATE_NOTICE=off` (also `0` or `false`) for one environment
  (containers, offline computers). Off, komando makes no request and shows
  no line. The setting is kept in the store and copied into
  `newest.notice`; the command that makes the store writes the copy. When
  the copy is missing or says something else than the store (a restore, a
  copy from another computer), the next command that reads the store writes
  it again; until then a missing copy counts as off.

After an update, run `komando agent skill install` again (without `sudo`), so
your AI agents get the skill of the new version. Until then
`komando doctor` says the skill is from another version.

- komando is in a folder only root may change, such as `/usr/local/bin`?
  Run `sudo komando update`. As root it writes nothing in `~/.komando`.
- On Windows the running `komando.exe` is renamed aside (Windows does not
  let a running program be replaced) and the new one takes its name.
- `komando update v0.35.1` installs that version (only releases after
  0.13.0 are signed; see below for older ones). Going back to an older
  version asks you first, because an older komando may lack safety checks
  the newer one has. An AI agent needs `--yes` and your "Allow once".
- `update` takes only a komando version. `komando update web1` is an
  error that points at `komando host ssh exec web1 --sudo -- COMMAND`, which
  runs the package manager on that server.
- Without a version, `update` never goes back, even when the newest
  release is older than the komando you run.
- A komando you built yourself from a commit between releases is not
  replaced (`SOURCE_BUILD`): build it again instead. One built at a release
  tag (`go install ...@v0.35.1`) counts as that release.
- Run as you, the update is written to the audit log like any other change.
- `update` installs only a release signed with the komando project's key,
  which is built into komando. The release workflow signs `checksums.txt`
  (as `checksums.txt.sig`), so someone who replaced a release's files
  cannot make `update` install them. An unsigned release stops with
  `RELEASE_SIGNATURE_NOT_FOUND`, a wrong signature with
  `RELEASE_SIGNATURE_INVALID`; nothing is changed. Do not work around either for a new release: report it
  ([SECURITY.md](../../SECURITY.md)). Releases up to 0.13.0 have no
  signature, so `komando update v0.13.0` stops too; to go back to one of
  them, use the install line with `KOMANDO_VERSION=v0.13.0`.
- The signature covers the version too. From 0.15.0 on, the first line of
  `checksums.txt` names the release and the day it was made
  (`komando-release v0.35.1 2026-12-31`). `update` and the install line
  install a release only as the version that line names, so the signed
  files of an older release cannot pass as a newer one
  (`RELEASE_SIGNATURE_INVALID`). 0.14.0 and 0.14.1 were signed before the
  line: they install only when asked for by version. Checking by hand with
  `sha256sum -c checksums.txt` (or `shasum -a 256 -c checksums.txt`) warns
  about this one line, and reports `install.sh` as missing and fails: its
  line is the hash of the release's own copy of the script (see above),
  which is not one of the release's files. Download that copy next to the
  archives first, and it checks too; or check only the files you have,
  with `sha256sum -c --ignore-missing checksums.txt`. The archives check
  either way.
- Known limit: someone who controls the download could serve a real, older
  release as the newest. `update` then says komando is up to date (it never
  goes back on its own), and the install line installs that release and
  prints its version and date. Check them against the
  [releases page](https://github.com/sgnd/komando/releases).
- To check the signed build provenance of a download as well, use
  `gh attestation verify` (see
  [Other ways to install](#other-ways-to-install)).
- It uses `HTTPS_PROXY`. `sudo` drops that variable; keep it with
  `sudo --preserve-env=HTTPS_PROXY komando update`.
- `--timeout` (default 10 minutes) limits the whole update. When GitHub
  answers with an error, it tries twice more.

Installed with `sudo` and the install line? Update the same way, with the
install line of the release you want:
`curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/sgnd/komando/v0.35.1/install.sh | sudo KOMANDO_VERSION=v0.35.1 sh`.
Without `sudo` the installer cannot write there, puts the new version in
`~/.local/bin`, and your terminal may keep running the old one.
`komando version` shows which one runs.

## Update to v0.35.1

v0.35.1 fixes security issues in the guard; after the update run
`komando agent skill install` once to refresh the guard hook
(`komando doctor` says when a hook needs it). Scripts and AI agents may see
the guard refuse some command lines that it allowed before, among them a
read on the same line after a git command that changes the working tree
(`checkout`, `pull`, `merge`, `rebase` and the like), and after `pax`, `jar`
or a recursive `wget`. It adds, removes or renames no command, flag, error
code, JSON field or exit code and does not move the store, so
`komando update v0.35.0` goes back, and brings back what v0.35.1 fixes
([CHANGELOG](../../CHANGELOG.md)).

## Update to v0.35.0

v0.35.0 fixes security issues in the guard; after the update run
`komando agent skill install` once to refresh the guard hook
(`komando doctor` says when a hook needs it). Scripts and AI agents may see
the guard refuse some command lines that it allowed before, among them
some `trap` forms, some container mounts of the home folder, and a build
in a folder the same line unpacks or clones unless it uses plain words
(`make`, `npm ci`, `go test ./...`); where a refusal is about a file, it says to name the file by its full path. It adds, removes or renames no
command, flag, error code, JSON field or exit code and does not move the
store, so `komando update v0.34.0` goes back, and brings back what v0.35.0
fixes ([CHANGELOG](../../CHANGELOG.md)).

## Update to v0.34.0

v0.34.0 fixes security issues in the guard and checks; after the update run
`komando agent skill install` once to refresh the guard hook
(`komando doctor` says when a hook needs it). It adds the error code
`COMPOSE_COPY_FAILED`, and the guard's refusals now start with
`komando's agent guard:` (was `komando guard:`). It removes or renames no
command, flag, error code, JSON field or exit code and does not move the
store, so `komando update v0.33.1` goes back, and brings back what v0.34.0
fixes ([CHANGELOG](../../CHANGELOG.md)).

## Update to v0.33.1

v0.33.1 is a security fix of the agent guard: it refuses more lines whose
quotes, comments or here-documents the shells end in different places,
allows a here-document word and a `#` only in plain forms, and reads
comments and here-document bodies a second time. It removes or renames no
command, flag, error code, JSON field or exit code and does not move the
store, so `komando update v0.33.0` goes back, and brings back the gaps in
the agent guard that v0.33.1 closes ([CHANGELOG](../../CHANGELOG.md)).

## Update to v0.33.0

v0.33.0 keeps a VPN session that an older komando started: a
`host ssh tunnel start NAME -D` through it is refused with
`VPN_RECONNECT_REQUIRED` (new) instead of stopping the session, and works
after you reconnect the VPN (`komando vpn KIND stop NAME`, then
`komando vpn KIND start NAME`). It checks an AI agent's local file paths
where the system opens them (a `..` after a link counts from where the link
leads), keeps an AI agent's SQLite file out of the account's own login
folders, and `host ssh exec` keeps a short command's output. It removes or
renames no command, flag, error code, JSON field or exit code and does not
move the store, so `komando update v0.32.0` goes back, and brings back the
gaps in the path checks and the agent guard that v0.33.0 closes
([CHANGELOG](../../CHANGELOG.md)).

## Update to v0.32.0

v0.32.0 lets the macOS app answer a VPN server's questions at a sign-in
through it (`--sign-in-to-app`, feature `sign_in_to_app_questions`), sends a
login that carries a person's answer only once, and makes a route's proxy
(`host ssh tunnel start NAME -D`, a VPN's own session) refuse the far end's
own addresses (`FAR_OWN_ADDRESS_DENIED`, new). It removes or renames no
command, flag, error code, JSON field or exit code and does not move the
store, so `komando update v0.31.0` goes back. A VPN session that v0.31.0 or
older started keeps working for a forward (`-L`); the first `-D` tunnel that
uses it stops it and starts a new one, so a VPN that needs a person's sign-in
asks for it once. After going back to v0.31.0, a session v0.32.0 started is
restarted before a forward through it reaches the far end's own addresses
again. From v0.33.0 on, a tunnel no longer stops such a session: the `-D`
tunnel is refused with `VPN_RECONNECT_REQUIRED`, the session keeps running, and
`-D` works after you reconnect the VPN yourself (`komando vpn KIND stop NAME`,
then `komando vpn KIND start NAME`).

## Update to v0.31.0

v0.31.0 asks a VPN server's questions of the person at `vpn KIND start` for
komando's own OpenVPN, IPsec and SSL VPN clients, asks which AnyConnect group to sign in to
(`--auth-group` saves it), and lets the macOS app show a GlobalProtect
sign-in. It adds the error code `VPN_LOGIN_FAILED`, `details.reason` and
`details.asks` on `VPN_LOGIN_REQUIRED`, `features` in `komando version` and
`auth_group` in `vpn anyconnect show`. It removes or renames no command,
flag, error code, JSON field or exit code and does not move the store, so
`komando update v0.30.2` goes back; v0.30.2 does not use a saved
`--auth-group` and asks no group.

## Update to v0.30.2

v0.30.2 makes a GlobalProtect browser sign-in work where it could not: a portal
that starts with a form gets a page on `127.0.0.1`, and over SSH or with no
display komando prints the address instead of opening a window you cannot see.
`vpn KIND status` adds `needs_login`. It removes or renames no command, flag,
error code, JSON field or exit code and does not move the store, so
`komando update v0.30.1` goes back.

## Update to v0.30.1

v0.30.1 stops repeating an address or a value typed in the wrong place: a URL is
shown by its scheme and hosts in every error, hint, warning and stop of its
command and in the audit record, and a flag that does not take a value is named
by what it takes. The text of those errors changes; their codes do not. It also
makes `list`, `show`, `status`, `export` and `test` read the store fewer times,
which shows with thousands of entries. It removes or renames no command, flag,
error code, JSON field or exit code and does not move the store, so
`komando update v0.30.0` goes back.

## Update to v0.30.0

v0.30.0 adds `komando site web`, which saves a web page by name with the route
that reaches it ([Web sites](sites.md)); lets the edit of a database, cache,
queue, storage, cluster, registry or site entry take several names or a
selector; and lets a protected mark be taken off an entry that shares its
server with another. The proxy komando serves for a route now checks where a
connection goes (new error `OWN_ADDRESS_DENIED`; [VPNs](vpn.md)). It adds
`origin` to the JSON of `list`, `show` and `add` for a site and the error
`SITE_URL_INVALID`. It removes or renames no command, flag, error code, JSON
field or exit code and does not move the store, so `komando update v0.29.0`
goes back.

## Update to v0.29.0

v0.29.0 refuses a reference to another secret store written in `--env` (only
`credential:NAME` is read there), applies the ssh-gate's rule for this
computer to every command that connects to a conn, and no longer repeats a
password typed in a URL, an address or a login name in an error. It adds a page of the JSON answers of backup, restore, user changes and
the queue commands ([JSON answers](answers.md)). It removes or renames no
command, flag, error code, JSON field or exit code and does not move the
store, so `komando update v0.28.0` goes back.

## Update to v0.28.0

v0.28.0 makes `komando list` say more about each row: `labels` with the
`tags`, `transport` (`ssh` or `winrm`) on a server, and `created_at` on every
row, and the text table gains a `LABELS` column. For an AI agent, more `raw`
commands on a cache ask a person first, as a value read does: the ones whose
answer tells whether a guessed value, member, field or channel exists, and
the memcached `stats` group that lists client addresses
([the cache page](caches.md) lists what asks and what stays free). It
removes or renames no command, flag, error code, JSON field or exit code and
does not move the store, so `komando update v0.27.0` goes back.

## Update to v0.27.0

v0.27.0 adds `komando cache redis key list` and `key read` to browse a
Redis cache ([List keys and read a value](caches.md#list-keys-and-read-a-value-redis)).
For an AI agent, a `raw` command on a cache whose reply can hold key
names or values, and `queue ... message list`, now ask a person first, as
`key read` does; an agent's dry run of a command a person must allow
prints the plan and reaches no server. `komando doctor --remove-old-copies`
removes the old copies of the store komando left beside it, after a
person's yes, and a store made on a computer without a keychain says where
its key is and offers a passphrase first. It removes or renames no
command, flag, error code, JSON field or exit code and does not move the
store, so `komando update v0.26.2` goes back.

## Update to v0.26.2

v0.26.2 makes `komando doctor --credential-duplicates` take the key as the
record to rename when a key shares its name with a password or a token,
whichever was changed last, so what uses the name keeps the password or
the token ([Where komando keeps its data](settings.md#where-komando-keeps-its-data)).
It removes or renames no command, flag, error code, JSON field or exit
code and does not move the store, so `komando update v0.26.1` goes back.

## Update to v0.26.1

v0.26.1 repairs a store that stopped every command with `STATE_CORRUPT`
because two credentials shared a name, which a new key could do from
v0.18.0: `komando doctor --credential-duplicates`, in your own terminal,
lists such names and gives the newer record a new name, after a copy of
the store ([Where komando keeps its data](settings.md#where-komando-keeps-its-data)).
It also refuses such a name from now on (`CREDENTIAL_EXISTS`), and
`komando` alone says when the saved data does not open. It removes or
renames no command, flag, error code, JSON field or exit code and does not
move the store, so `komando update v0.26.0` goes back.

## Update to v0.26.0

v0.26.0 adds the line that says a newer release is out, under the first
line of `komando` alone at a terminal, and `newest` in `komando version -o
json` for an app. To know, komando asks GitHub at most once a day, in the
background ([When a newer release is out](#when-a-newer-release-is-out));
`komando config set update_notice off` turns it off. It removes or renames
no command, flag, error code, JSON field or exit code and does not move the
store, so `komando update v0.25.1` goes back.

## Update to v0.25.1

v0.25.1 makes `komando doctor` fast again with many credentials: its check
for secrets that are common words read the whole vault once for each
credential, and now reads it once. It names the same secrets. It removes or
renames no command, flag, error code, JSON field or exit code and does not
move the store, so `komando update v0.25.0` goes back.

## Update to v0.25.0

v0.25.0 adds `komando status --changed`: a stamp that moves when komando's
records or what runs may have changed, for an app or a script that reads
again only after a change ([Read again only after a change](commands.md#read-again-only-after-a-change)).
It removes or renames no command, flag, error code, JSON field or exit code
and does not move the store, so `komando update v0.24.1` goes back.

## Update to v0.24.1

v0.24.1 makes commands faster when many credentials are saved. Before
printing a result, komando hides every value in its vault from the output;
it read the whole vault again for each value, and now reads it once. The
same values are hidden. It removes or renames no command, flag, error code,
JSON field or exit code and does not move the store, so
`komando update v0.24.0` goes back.

## Update to v0.24.0

v0.24.0 changes the agent guard only. For an AI agent's shell line, the
guard refuses the shapes the CHANGELOG lists, which it cannot read with
certainty (a program word that is a value, a glob or a `{a,b}` list as the
program, a variable read by a name the line builds, a list of variable
names, and the others), and says what to write instead. It also reads more of what a
line does: a variable that holds a printer's output or text the line
writes, the program after an assigned command output or a `{fd}>`
redirection, and backquotes nested in backquotes. It removes or renames no
command, flag, error code, JSON field or exit code and does not move the
store, so `komando update v0.23.1` goes back.

- **Your AI agents:** write the program's name or full path
  (`go test ./...`, `~/go/bin/golangci-lint run`) and read one variable by
  its name. A value the line or the environment sets stays allowed
  (`X=ls; $X -la`). Run `komando agent skill install` (without `sudo`) so
  your AI agents get the skill of this version, which says so.
- **You:** nothing changes for a person; the guard runs only for AI agents.

## Update to v0.23.1

v0.23.1 fixes `host ssh exec` on one Linux or Unix server: since v0.18.0 a
run in a session could return an empty or short output, with its exit code
and no warning, while the output was still being written. Now komando
waits up to 20 seconds more for a slow server, and when the output may
still grow it says so in a warning (`meta.warnings` in JSON) with the
`--attach ID --offset N` line that reads the rest. It removes or renames no
command, flag, error code, JSON field or exit code and does not move the
store, so `komando update v0.23.0` goes back. New: the field `partial` in
the audit log, on a run whose output may still grow.

- **Your scripts and AI agents:** `next_from` now also comes with exit 0,
  beside the warning: read the exit code first. A run that leaves a
  process holding the output in another process group (`setsid server &`)
  returns after about 23 seconds instead of 3. Run
  `komando agent skill install` (without `sudo`) so your AI agents get the
  skill of this version.
- **Output from v0.18.0 to v0.23.0:** komando cannot tell which runs were
  cut short. Where an output mattered, run the command again.

## Update to v0.23.0

v0.23.0 stops more destructive lines. A program that comes whole from a
variable or a command output, with the arguments of a destructive call
(`$RM -rf /srv/data`), stops on the new rule `unknown-program`, and a
destructive line behind `busybox`, `toybox`, `rtk`, `taskset`, `chrt` or
`caffeinate` stops as it does without them. apt's simulation
(`apt-get -s upgrade` and its other spellings) runs without a flag in the
shapes the rule `pkg-implicit-remove` knows. It removes or renames no
command, flag, error code, JSON field or exit code and does not move the
store, so `komando update v0.22.0` goes back.

- **Your scripts and AI agents:** a script that runs such a line adds
  `--allow-dangerous` after a person agrees; for an AI agent the flag opens
  the window on your screen. `komando policy check -- LINE` says what a
  line meets before you run it.
- **`VAULT_LOCKED`:** its hint has new words; the code and exit code stay.
- **`komando doctor`:** two new checks, `security:vault_pass_agent` and
  `security:code_signature` (macOS). Read
  [Settings and files, Limits](settings.md#limits) for who can read the
  vault's key and what you can do.

## Update to v0.22.0

v0.22.0 changes how `host ssh exec` and `host winrm exec` send two or more
words after `--`: each word reaches the server's program as your shell gave
it, instead of being joined into one line that the server's shell splits
again. It stores a command as its text with the secrets hidden, the names
of the commands that ran and a hash. It removes or renames no command,
flag, error code, JSON field or exit code and does not move the store, so
`komando update v0.21.0` goes back.

- **Your scripts and AI agents:** find each exec call with two or more
  words after `--` where a quoted word holds `*`, `?`, `[`, a brace list
  (`{a,b}`), `$`, a backquote, `|`, `;`, `&`, `<` or `>`, or starts with
  `~`, for the server's shell to read.
  Give that command as one word after `--`, or with `-c`:
  `-- ls '/var/log/*.gz'` becomes `-- 'ls /var/log/*.gz'`. Do not wait for
  a failure to find them: a command can succeed on the literal text
  (`-- rm -f '/tmp/*.log'` deletes nothing and exits 0). komando names each
  such word by its number before the run, on stderr and in
  `meta.warnings`.
- **Refused or failing now:** a word that starts with `~/` stops with
  `USAGE` before the run (`-- mkdir -p '~/backup'`), and a lone `~` gets
  the note only; a first word `NAME=value` (`-- VAR=1 make`) is the
  program's name and fails with exit 127, so give the variable with
  `--env NAME=VALUE`.
- **A script that reads `data.command` of exec's JSON:** it is now the
  stored text of the command, secrets hidden, for every JSON reader, as
  it was for an AI agent. Read `commands` for the names of what ran.
- **Windows servers:** komando runs Windows PowerShell (5.1). A native
  program (an `.exe`) gets the words by PowerShell's rules: an empty word
  is dropped, and a word with a `"` can arrive split in two.
- One word after `--`, `-c "COMMAND"` and plain words
  (`-- systemctl restart nginx`) work as before, and `meta.contract`
  stays 3. New: exec's `commands` and `command_sha256`, and the audit
  log's `remote_commands` and `remote_sha256`.
- **Your AI agents' skill:** run `komando agent skill install` (without
  `sudo`) so your AI agents get the skill of this version, which says how
  the words are sent and what is stored.

Then, by what you run now:

- **v0.21.0:** run `komando update`, then `komando agent skill install`
  and `komando doctor`.
- **An older release:** read [Update to v0.21.0](#update-to-v0210) first,
  then run the same three commands.
- **Back to v0.21.0:** `komando update v0.21.0` (it asks you first; an AI
  agent needs `--yes` and your "Allow once").

## Update to v0.21.0

v0.21.0 adds an SSH key given as its text and the key exchange in
`komando test`, and refuses every redirect from https to plain http. It
removes nothing and does not move the store, so `komando update v0.20.1`
goes back.

- **Your scripts and AI agents:** nothing to change. No command, flag,
  error code, JSON field or exit code is removed or renamed, and
  `meta.contract` stays 3. New: the error code `REGISTRY_STORAGE_DENIED`
  and the field `key_exchange`. Run `komando agent skill install` (without
  `sudo`) so your AI agents get the skill of this version.
- **A registry that serves its layers from storage over plain http:**
  `registry oci image copy` stops with `REGISTRY_STORAGE_DENIED`. Serve
  that storage over https, or let the registry serve its layers itself
  (registry:2: `storage.redirect.disable: true`).
- **An approval code you set up before:** it keeps working. Set it up
  again only if you want the longer secret.

Then, by what you run now:

- **v0.20.0 or v0.20.1:** run `komando update`, then
  `komando agent skill install` and `komando doctor`.
- **An older release:** read [Update to v0.20.0](#update-to-v0200) first,
  then run the same three commands.
- **Back to v0.20.1:** `komando update v0.20.1` (it asks you first; an AI
  agent needs `--yes` and your "Allow once").

## Update to v0.20.1

v0.20.1 fixes the interactive mode of v0.20.0: an add form from the menu
asks for a password and saves it, an edit changes only what you choose, and
the cursor is where you type. It changes no command, flag, error code or
JSON field and does not move the store, so `komando update v0.20.0` goes
back.

- **Your scripts and AI agents:** nothing to change. `meta.contract`
  stays 3. Run `komando agent skill install` (without `sudo`) so your AI
  agents get the skill of this version.

Then, by what you run now:

- **v0.20.0:** run `komando update`, then `komando agent skill install`
  and `komando doctor`.
- **An older release:** read [Update to v0.20.0](#update-to-v0200) first,
  then run the same three commands.
- **Back to v0.20.0:** `komando update v0.20.0` (it asks you first; an AI
  agent needs `--yes` and your "Allow once").

## Update to v0.20.0

v0.20.0 adds the interactive mode: `komando` alone, typed by a person at
a terminal, opens a menu of six groups (Q or Esc leaves it). It removes
nothing and does not move the store, so `komando update v0.19.0` goes
back.

- **Your scripts:** nothing to change. No command, flag, error code, JSON
  field or exit code is removed or renamed, and `meta.contract` stays 3.
  A script that runs `komando` alone while its input and output are your
  terminal now gets the menu: have it run `komando --help`. A script that
  matches the text of `--help` or of an error message reads new words
  (the [changelog](../../CHANGELOG.md), 0.20.0, Changed).
- **AI agents:** they never get the menu. Run
  `komando agent skill install` (without `sudo`) so they get the skill of
  this version.

Then, by what you run now:

- **v0.19.0:** run `komando update`, then `komando agent skill install`
  and `komando doctor`.
- **v0.18.0, v0.18.1 or v0.18.2:** read [Update to v0.19.0](#update-to-v0190)
  first: v0.19.0 removed four commands and raised the output contract to 3.
  Then run the same three commands.
- **The last 0.17 release or older:** follow
  [Update to v0.18.0](#update-to-v0180), and take the archive of v0.20.0
  for the dry run in step 1.
- **Back to v0.19.0:** `komando update v0.19.0` (it asks you first; an AI
  agent needs `--yes` and your "Allow once").

## Update to v0.19.0

v0.19.0 removes four commands: `fs`, `pkg`, `docker` and `logs`. It does
not move the store, so `komando update v0.18.2` goes back. Before you
update, look at what calls them:

- **Your scripts:** search them for the four commands (`fs`, `pkg`,
  `docker` with its aliases `container` and `ctr`, and `logs`) and for the
  error codes of those commands. The
  [changelog](../../CHANGELOG.md) gives the stand-in for each verb under
  0.19.0, Breaking. `meta.contract` is 3 now
  ([Will my scripts keep working?](output.md#will-my-scripts-keep-working)).
- **The Komando apps:** the Mac and iPhone apps built so far accept
  contract 2 only. With v0.19.0 they say "This komando speaks contract 3"
  and run nothing. On a computer that a Komando app uses, stay on v0.18.2
  until an app that accepts contract 3 is out.
- **AI agents:** an agent that calls a removed command gets `USAGE`
  (`unknown command`); for `docker` the hint names
  `komando host ssh exec SERVER -- docker ...`. The skill and
  `komando guide` of v0.19.0 point it at `host ssh exec`, `copy` and the
  snippets instead, once you run `komando agent skill install`.
- **An ssh-gate key made with `--read-only` and no `--network`:** it can no
  longer read logs or containers or list a folder, because `snippet exec`
  and `host ssh exec` are refused to it; it still reads one file with
  `komando copy SERVER:PATH -`. Add `--network` to its line where it must,
  or read them as a person. A phone's key on a server runs
  `komando ssh-gate status`, as in v0.18.2.

Then, by what you run now:

- **v0.18.0, v0.18.1 or v0.18.2:** run `komando update`, then
  `komando agent skill install` (without `sudo`) and `komando doctor`. If
  you start an agent with its settings folder moved by a variable
  (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`), run
  `komando agent skill install` in a shell where the variable is set.
- **The last 0.17 release or older:** the store moves to format 3, as it did in v0.18.0.
  Follow [Update to v0.18.0](#update-to-v0180) below, and take the archive of
  v0.19.0 for the dry run in step 1 (the dry run is the same).
- **Back to v0.18.2:** `komando update v0.18.2` (it asks you first; an AI
  agent needs `--yes` and your "Allow once"). The store is the same, and
  the removed commands answer again.

## Update to v0.18.0

v0.18.0 moves the store to a new format (format 3). It moves only one way:
you type `komando doctor` in your own terminal (not over SSH), read the
plan and answer `y`. The Komando app does the same through komando's
approval window. Every other command changes nothing on a store that has
not moved, and says to run `komando doctor`. A store that holds something
the move cannot take stops it, and the fix for that is made with the last
v0.17 release. So look first:

1. Run the dry run of the new version beside the one you have. It reads
   the store and changes nothing. Download the archive of v0.18.0 for your
   computer from [Releases](https://github.com/sgnd/komando/releases),
   unpack it into a new folder `komando-v0-18-0` and run there:

   ```bash
   ./komando doctor --dry-run
   ```

   On Windows: `.\komando.exe doctor --dry-run`.
2. It says `the move to format 3 would go ahead`: update with
   `komando update`, then run `komando doctor`. It shows the plan (the
   counts, the backup it makes first, that the v0.17 releases no longer open
   the store after the move, and the way back) and asks
   `Move the store to format 3 now? [y/N]`. Only `y` moves it; anything
   else changes nothing.
3. It says `the move to format 3 would stop`: it lists each field and the
   steps under `to fix it`. They name the last v0.17 release with its install
   line, the two commands to run there, and the update after them. Do them,
   then run step 1 again.
4. Delete the folder `komando-v0-18-0`.

Updated already? Run `komando doctor --dry-run` first: it never moves the
store. Then `komando doctor` and answer `y`. If the move stops, it writes
nothing, makes no backup and gives the same steps.

Back to the last v0.17 release after the move: install it, stop komando,
move `store.db` aside, copy the backup
`store-v0-17-backup-YYYY-MM-DD-HHMMSS.db` to `store.db`, then run that
release's `komando doctor --accept-old-copy` in your own terminal.

The backup holds every secret as it was before the move. Once the moved
store works for you, `komando doctor --remove-old-copies` in your own
terminal shows it with its size and age and removes it after your yes.

## Tab completion

Press Tab to complete commands, flags and the names of your servers,
conns, groups and tags. Turn it on once, then open a new terminal:

```bash
echo 'source <(komando completion zsh)' >> ~/.zshrc          # zsh (macOS)
echo 'eval "$(komando completion bash)"' >> ~/.bashrc        # bash (Linux)
echo 'eval "$(komando completion bash)"' >> ~/.bash_profile  # bash on macOS
```

For fish and PowerShell, see `komando completion --help`.

## Remove komando

1. Stop what komando still runs. `komando status` lists it;
   `komando vpn KIND stop NAME` (once for each VPN it lists) and `komando host ssh tunnel stop --all` stop it.
2. Take the skill and the guard out of your AI agents:
   `komando agent skill uninstall` (add `--project` in a folder where you ran
   `agent skill install --project`).
3. Keep a copy of `~/.komando` if you may need your servers or secrets
   again (see [Move to another computer](import.md#move-to-another-computer)),
   then delete the folder. Is the vault key in the system keychain? If you
   keep the copy, first run `komando config vault keychain --off`, or the copy
   cannot be opened later. Otherwise remove the keychain item named
   `komando vault ...` (macOS: the Keychain Access app; Windows:
   Credential Manager).
4. Delete the program: `rm "$(command -v komando)"` (with `sudo` when it is
   in `/usr/local/bin`; on Windows delete `komando.exe`), and the
   `export PATH=...` line you added, if any.

## Troubleshooting

| Error | What it means | What to do |
|-------|---------------|------------|
| `NOT_WRITABLE` (exit 8) | komando's folder belongs to root | run the `sudo` command the hint gives |
| `VERSION_NOT_FOUND` (exit 3) | no such release, or none for this computer | see the [list of releases](https://github.com/sgnd/komando/releases) |
| `CONN_UNREACHABLE` (exit 4) | GitHub cannot be reached | check the internet connection and `HTTPS_PROXY` |
| `TIMEOUT` (exit 7) | the download took longer than `--timeout`; nothing changed | `komando update --timeout 30m` |
| `CHECKSUM_MISMATCH`, `BAD_RELEASE` (exit 1) | the download is damaged or does not run here; nothing changed | try again; report it if it happens again |
| `SOURCE_BUILD` | this komando was built from source between releases | build it again from source |
