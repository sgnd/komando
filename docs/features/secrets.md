# Secrets

Save a password, key passphrase or token once, then point to it as
`credential:NAME` instead of typing it. Komando shows a saved value only to a
person who asks with `--reveal` (`credential password show`, `credential key show`), at a terminal
or after "Allow once" in Komando's window, and never to an AI agent.

## Save a password and use it

```bash
komando credential password add web1-pass                          # type or paste it after the prompt, nothing is shown
komando host ssh edit web1 --credential web1-pass
komando test web1
komando credential list                                   # names, when they changed, what uses them
```

`komando credential list -o json` prints `data.credentials`: one row per saved
credential with `name`, `kind` (`password`, `token` or `key`), `updated_at` and
`used_by`. A row never holds a value. `add` saves a new name as the kind of the
leaf you used (`credential password add` or `credential token add`); a name that
is saved already keeps its kind, and a rename keeps it too.

Typed alone, `komando credential password add` asks for the name, then the value
(hidden).

## Save one

At your terminal, `komando credential password add NAME` asks for the value and hides it
as you type or paste:

```text
Paste or type the value for web1-pass, then press Enter (it stays hidden):
```

Paste it *after* the prompt appears. Text typed before it appears was
already shown on the screen, so Komando does not use it, and says so:
`Note: what was typed before this question showed was not used.` If that
text was the secret, clear the screen and type it again. A value of
several lines (a key, a certificate) goes in on stdin:

```bash
komando credential password add web1-pass                   # asks, hidden
komando credential password add db-pass --from-env DB_PASS  # from an environment variable
pbpaste | komando credential password add vpn-pass          # from the clipboard (xclip -o on Linux)
komando credential token add tls-key < server.key        # a value of several lines
```

- A value on the command line (`komando credential password add NAME VALUE`) is refused
  with `SECRET_IN_ARGS`: it would stay in your shell history.
- A paste of more than one line at the prompt stops with `USAGE` and
  stores nothing: the shell would otherwise run the other lines.
- An empty value (an empty pipe, an empty variable, Enter at the prompt)
  stops with `USAGE` and stores nothing.
- From a pipe, the line break at the end is not part of the value. Spaces
  are kept; Komando warns when the value starts or ends with one.
- `credential password add` on a name that exists replaces its value. When a protected
  server or conn uses it, Komando asks you first; an AI agent or a script
  adds `--yes` after a person agrees.
- `credential password add NAME --new` only stores a new secret: when NAME is in the
  vault already, it stops with `SECRET_EXISTS` (exit 8) and the stored
  value stays. The value comes in as without `--new`. When several
  Komando commands store the same name with `--new` at once, exactly one
  stores it and the others stop with `SECRET_EXISTS`. With `--dry-run` it
  says the same: `SECRET_EXISTS` for a taken name, `"action":
  "would_store"` for a free one.

```bash
komando credential token add api-token --new --from-env TOKEN   # never replaces one
```

## Use one

Every credential flag (`--credential`, `--sudo-credential`, `--psk-credential`
and `--passphrase-credential`) takes the name of a saved credential:

```bash
komando host ssh edit web1 --sudo-credential web1-sudo
komando database postgres add prod-db postgres://app@10.0.0.5/shop --credential prod-db-pass
komando credential key add work ~/.ssh/id_work --passphrase-credential work-pass
komando host ssh exec web1 --env DB_PASS=credential:prod-db-pass -- ./migrate.sh
```

A credential flag takes the name of a saved credential and nothing else:
a reference to another store (`env:VAR`, `op://`) there is refused with
`USAGE`, and the value is not repeated. The same holds for one command
(`--env`): it takes a written value or `credential:NAME`, and a value that
starts like a reference to another store (`env:`, `file:`, `vault:`, `aws-sm:`,
`gcp-sm:`, `azure-kv:`, `op://`, `bw://`, `kdbx:`) is refused with `USAGE`,
because Komando does not read it there and the program would get that text.
Outside password managers are coming soon as read-only providers under
`credential` (see
[Passwords from your password manager](servers.md#passwords-from-your-password-manager)).

## Run a program on this computer with one

```bash
komando credential run --env PGPASSWORD=credential:prod-db-pass -- psql -h 10.0.0.5 -U app shop
komando credential run -e AWS_SECRET_ACCESS_KEY=credential:aws-ci -e AWS_REGION=eu-west-1 -- terraform plan
```

`komando credential run` starts the program after `--` on this computer, with the
`--env` values in its environment. Komando reads `credential:NAME` from the
vault right before the program starts, so the value is never in the command
line or your shell history. The program starts without a shell, and gets
your environment without Komando's own `KOMANDO_*` variables and the
values that unlock the vault.

- A vault value the program prints shows as `[credential:NAME]`.
- Komando exits with the program's exit code. On Linux and macOS, a
  program ended by signal N makes Komando exit 128+N (143 for `SIGTERM`),
  as a shell does.
- `SIGTERM` or `SIGHUP` to Komando goes on to the program, so it does not
  run on with the secrets. Ctrl-C at the terminal reaches the program by
  itself, once. A second Ctrl-C ends Komando at once and ends the program
  first. On Windows Komando ends the program.
- On Linux the program gets `SIGTERM` when Komando dies, even by
  `SIGKILL`. On macOS and Windows a Komando killed that way leaves the
  program running with the secrets.
- Komando waits 3 seconds after the program exits for its output to end.
  A background process the program left behind that still holds the
  output is cut off then, and Komando exits.
- Output lines longer than 256 KiB are cut, but never inside a hidden
  value up to 1 MiB or a masked pattern such as `password=...`. A private
  key open at the cut is hidden from its `BEGIN` line through its `END`
  line (at most 16 KiB more).
- The audit log records the program's path, the variable names and the
  secret names, never a value.
- `--dry-run` shows the program's path and which secret goes into which
  variable, and reads no value. It asks nobody: the approval the real run
  needs is in `meta.would_need` and `meta.would_be_blocked`.
- A reference of any form (`credential:`, `env:`, `file:`, `vault:`, `op://`,
  ...) in the program's arguments is refused: put it in `--env`. A
  `file://` URL is not a reference and passes. This is a guard against
  mistakes, not a security boundary: Komando never resolves a reference in
  the arguments. It finds `credential:` anywhere, but the other forms only at
  the start of an argument or after an `=`, so `-penv:PW` is passed on as
  written.
- An AI agent needs a person's yes for every secret (`SECRET_DESTINATION`):
  the program could print a value in a form masking does not know. The
  window names the secrets, the program's full path, the other `--env`
  variables, and says when any program of yours could replace the program.
- In an AI agent's run with secrets, the program gets `HOME`, `USER` and
  `LOGNAME` from your account (`USERPROFILE` on Windows), not from the
  agent's environment, plus `LANG`, `LC_*`, `TERM`, `TMPDIR`, `TZ`, the
  Windows system folders, a system `PATH` and its `--env` values. A pager,
  editor, askpass helper or proxy the agent set could otherwise hand the
  values on.
- In that run the agent's plain `--env` values may add variables but never
  replace one Komando sets (`HOME`, `PATH`, `USER`, `LANG`, `LC_*`, ...,
  in any case), and may not set what decides which code or settings the
  program loads (`USAGE`): `LD_PRELOAD`, `DYLD_*`, `NODE_OPTIONS`,
  `PYTHON*`, `BASH_ENV`, a pager (`*PAGER`), `EDITOR`, `VISUAL`, an askpass
  helper, an rc file (`PSQLRC`, `*RC`), a proxy (`*_proxy`), `GIT_*`,
  `SSH_*`, `XDG_*`, a tool's config file (`KUBECONFIG`, `DOCKER_CONFIG`,
  `*_CONFIG_FILE`, `AWS_*_FILE`, `NPM_CONFIG_*`), a toolchain that picks
  binaries (`CC`, `CXX`, `GOFLAGS`, `GOTOOLCHAIN`, `CARGO_*`,
  `RUSTC_WRAPPER`, `JAVA_HOME`, `MAVEN_OPTS`, `GRADLE_OPTS`) and the like.
  Variables such as `PGHOST`, `AWS_REGION` or `TF_VAR_*` pass. The window shows the plain `--env` values.
- On Linux, when your account is not in `/etc/passwd` (only LDAP or sssd
  knows it), Komando cannot read your account's `HOME`. The program then
  gets an empty temporary `HOME` that Komando removes afterwards, and
  Komando says so on stderr.
- If the program file changes between the check and the start, Komando
  stops (`TOOL_MISSING`) and the program does not run. On Linux Komando
  starts the file it checked, through the open file.
- Accepted risk: a program in a folder any program of yours can write
  (Homebrew's, npm's, `~/.local/bin`) is not refused, because that is where
  tools like `wrangler` live. For an AI agent the window names its full
  path and warns that it can be replaced, and the person decides.
- A secret that a protected server, conn or VPN uses asks a person at a
  terminal too, as a change on a protected server does.

## Check one

```bash
komando credential password show web1-pass      # does it exist, what uses it, a warning about spaces (no value)
```

Komando has no command that compares a typed value with the stored one. A
person who doubts a value sets it again with `credential password add`, or
reads it with `credential password show --reveal`.

## See a value again

```bash
komando credential password show web1-pass --reveal            # print it (a person, at a terminal)
komando credential password show web1-pass --reveal | pbcopy   # or copy it
komando credential key show deploy --reveal > deploy.key     # the private key of a key komando made
```

- **At a terminal** Komando prints the value: you typed the command.
- **From a program without a terminal**, such as the Komando Mac app (coming
  soon), Komando first asks you in its own window, naming the
  secret, the command and the programs that started it ("Started from:
  Komando"). It shows the value only after **Allow once**: on macOS
  followed by Touch ID, an Apple Watch or your login password; elsewhere, with `komando config
  approval-code` on, the window also asks for the 6-digit code. A Linux or BSD desktop gets
  that window only with the approval code, and with no screen it stops
  with `REVEAL_NEEDS_TERMINAL`: run it in a terminal.
- **Komando never shows an AI agent a value or a private key**, not even
  with your yes: Komando refuses with `REVEAL_NEEDS_TERMINAL` and opens no window. The
  agent uses `credential:NAME` in a command instead. A key through `ssh-gate`
  (the iPhone and iPad app) is refused too.
- A dry run shows no value and asks nobody.
- Every value shown goes in the audit log, as `credential.password.reveal`,
  `credential.token.reveal` or `credential.key.reveal`, with how you allowed it (`via`: `terminal` or `window`) and
  the programs that started Komando (`started_from`); every refusal goes
  there too, with the secret's or key's name. The value never does.
- `credential key show --reveal` prints only keys Komando keeps in its sealed store
  (made with `credential key create`, or pasted or piped in with `credential key add NAME`);
  for a key added from a file it names that file.

## Rename and remove

```bash
komando credential password rename vpn-password office-vpn-pass --dry-run   # what would change
komando credential password rename vpn-password office-vpn-pass             # every server, conn, key and VPN follows
komando credential password remove old-pass other-old-pass                      # all of them, or none
```

- `credential password rename` points every server, conn, key and VPN that used `credential:OLD`
  at `credential:NEW` in the same step (conn URL options such as
  `?ca=credential:OLD` too). Scripts and files of your own are not changed.
- When NEW exists, add `--overwrite`; what uses NEW then gets the value of
  OLD. When a protected server or conn uses NEW, Komando asks you first
  (`--yes` for an AI agent or a script).
- `credential password remove` is refused while anything uses a name (`SECRET_IN_USE` lists
  what does); point those at another secret first, or rename it.
- A deleted secret has no copy, so at your terminal you type the secret's
  name first (several: how many). An AI agent or a script adds
  `--allow-dangerous` after a person agrees (`POLICY_BLOCKED` otherwise).

## Where they are kept, and the key

Secrets are sealed with AES-256-GCM in `~/.komando/store.db`. The key that
opens them is in the OS keychain (macOS keychain, Linux Secret Service,
Windows Credential Manager), or in `~/.komando/store.key` where there is no
keychain, or comes from a passphrase in `KOMANDO_VAULT_PASS`. The keychain and
the passphrase keep the vault from a copy of `~/.komando` (`store.key`
travels with it). None of them keeps it from a program that runs as your
user, an AI agent's shell included: see
[Settings and files](settings.md#limits) for who can read the key and what
you can do.

What seals them, and what that means for a copy someone keeps:

| Part | How |
|------|-----|
| each value | AES-256-GCM under the value key, inside its record; the record is sealed again under the row key |
| those keys | HKDF-SHA256 from the store's key, one label per use ([Keys made from the store's key](settings.md#keys-made-from-the-stores-key)) |
| the store's key | 32 random bytes (keychain or `store.key`), or scrypt (N=2^17, r=8, p=1) from your passphrase |

No public key is used for any of this, so a quantum computer running Shor's
algorithm has nothing to break in a copied store. Grover's algorithm at best
halves the strength of a symmetric key: about 128 bits stay of AES-256. A
passphrase is only as strong as you make it. Where Komando does use public
keys (SSH, TLS, the file for the phone, VPNs), see
[Security standards](security-standards.md#post-quantum).

```bash
komando doctor                       # which of the three is in use, and any warning
komando config vault keychain              # move the key from store.key into the keychain
komando config vault keychain --off        # move it back into store.key (komando asks first)
komando config vault passphrase            # give the store a passphrase, or change it
komando config vault passphrase --off      # back to a random key in store.key (komando asks first)
komando config vault passphrase --dry-run
```

Komando uses the keychain on its own only when a new store makes its key,
and to keep the store's change count beside a key that is there. It leaves
the keychain alone with `KOMANDO_KEYCHAIN=off` (CI, containers, test runs),
where there is no keychain tool, and on a Mac whose user has no default
keychain (a changed `HOME`): the key then goes into `store.key`, and
`komando doctor` says so. It never makes macOS ask where to keep it.
An AI agent's `KOMANDO_KEYCHAIN=off` still lets Komando read and raise the
change count: an agent cannot switch off the old-copy check that way. Nor
can an agent point Komando at another keychain: its `KOMANDO_KEYCHAIN`
path (a keychain file on a Mac) is not used, so its calls keep the key and
the count in the login keychain. Komando opens a store whose key is in your
own keychain file only for your commands, never for an agent's; other
programs of yours can still read that file's items while it is unlocked.

These commands change where the key is, so only a person at a terminal runs
them (`NEEDS_PERSON` for an AI agent or a script); `--dry-run` previews them
for anyone. `--off` turns a check off, so Komando asks first; a script adds
`--yes`. Details: [Settings and files](settings.md#where-the-vaults-key-lives).

Komando takes `KOMANDO_VAULT_PASS` and the password managers' unlock
variables out of its environment when it starts, so no program it runs
inherits them (see [Environment variables](settings.md#environment-variables)).

## For AI agents

No command shows a stored value to an agent: output shows `[credential:NAME]` or `[hidden]`. That hiding is a best effort, not a wall (see [Limits](#limits)): Komando hides a stored value as it is written, also base64 or URL encoded, and a value that also sits on a server or in a table the agent can read may come back in another form. To keep a value from an agent, keep it off the servers it works on, name the columns that hold personal data in `mask_columns`, and limit the database user's rights.

| The agent wants to | It runs | Or it gets |
|---|---|---|
| store a password the user knows | asks the user to run `komando credential password add NAME` | `NEEDS_PERSON` |
| store a token a program made | `echo "$TOKEN" \| komando credential token add NAME` or `--from-env VAR` | |
| add an SSH key | `komando credential key add NAME FILE` for a key file; for a key's text, asks the user to run `komando credential key add NAME` and paste it | `NEEDS_PERSON`, also with a pipe |
| preview a change | the same command with `--dry-run` | `meta.would_be_blocked` names what the real run needs |
| use a secret | `credential:NAME` in a flag | `SECRET_DESTINATION`: a person allows where it goes |
| rename, remove | `credential password rename`, `credential password remove` | |
| read a value | asks the user (`credential password show --reveal`, `credential key show --reveal`) | `REVEAL_NEEDS_TERMINAL`, `NEEDS_PERSON` |

The agent never asks for a password in the chat: the hint names the
command the user runs in their own terminal. A private key's text does not
pass through an agent even in a pipe, unlike a token: an agent would pipe it
from its own context (then the key is in the transcript) or from a file
(then `credential key add NAME FILE` adds that file).

## Limits

- Hiding a value in a server's output is a best effort (see
  [Safety](safety.md#limits)); a value an agent must never see belongs
  off the servers and tables it can read.
- A vault value that is a common word (such as `shared`) is hidden
  wherever that word appears, Komando's own notes included. That is the
  safe side: the value never shows. `credential password add`, `import`, `vpn KIND add` and
  `doctor` warn about a value of only letters shorter than 10 characters,
  or a common password; use a longer value, or add digits or symbols.
- A vault whose key is in the keychain opens only where that keychain is
  unlocked. A copied folder opens its secrets only with a passphrase (see
  [Move to another computer](import.md#copy-the-folder-everything-with-passwords)).
- A program that runs as your own user, an AI agent's shell included, can
  read the key on every platform; see [Settings and files](settings.md#limits)
  for who can read it, and what you can do.

## Troubleshooting

| Error | What it means | What to do |
|-------|---------------|------------|
| `SECRET_IN_ARGS` (exit 2) | the value was on the command line | `komando credential password add NAME`, then type it after the prompt |
| `USAGE` (exit 2) | an empty value, or a paste of several lines | type it again, or give several lines on stdin: `komando credential token add NAME < FILE` |
| `SECRET_NOT_FOUND`, `SECRET_UNRESOLVED` (exit 3) | no secret by that name, or a reference that cannot be read | `komando credential list` |
| `SECRET_EXISTS` (exit 8) | `credential password rename` to a name that is taken, or `credential password add --new` of a name that is stored | pick another name; to replace it, add `--overwrite` (rename) or run `komando credential password add NAME` without `--new` |
| `SECRET_IN_USE` (exit 8) | `credential password remove` of a secret something still uses | point those at another secret, or `credential password rename` it |
| `NEEDS_PERSON` (exit 6) | only a person can do this (`credential password add` for an agent, `config vault keychain`, `config vault passphrase`) | the person runs it in their own terminal |
| `VAULT_LOCKED` (exit 1) | the vault has a passphrase and `KOMANDO_VAULT_PASS` is not set | run the command in a terminal no AI agent uses, with `KOMANDO_VAULT_PASS` set only there and not in a shell profile (an AI agent asks the user) |
| `VAULT_DECRYPT` (exit 1) | `KOMANDO_VAULT_PASS` is not this vault's passphrase | set the right one; nothing was lost. `komando doctor` says which mode is in use |
| `VAULT_KEY` (exit 1) | the key is missing: `store.key` is gone, or the keychain item is on another computer | restore `~/.komando/store.key` from a backup, or run `komando config vault keychain` on the computer whose keychain holds the key |
| `KEYCHAIN_SLOW` (exit 1) | the keychain did not answer in time, so nothing was changed | run it again in a moment; `komando doctor` if it keeps happening |
| `KEYCHAIN_FAILED` (exit 5) | the keychain could not be read, so Komando could not check that the store is the newest copy; nothing was changed | a person unlocks the keychain (an AI agent asks the user), then run it again; on a computer with no working keychain, a person sets `KOMANDO_KEYCHAIN=off` |
