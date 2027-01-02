# Safety

The seatbelts komando puts on every command, who is asked before a risky
one runs, and what to do when one stops you.
[All docs](README.md) · [Security standards](security-standards.md)

## Protect production

Mark a server or conn as protected, and komando asks before every change on
it:

```bash
komando host ssh edit web1 --protected        # komando asks before every change on web1
komando database postgres edit prod-db --protected # the same for a database
komando policy check 'rm -rf /'           # would this be blocked? (exit 6 if so)
komando audit list -o text                     # what was done, and by whom
```

Typed alone, `komando host ssh edit` asks for the server, then what to change.

When you change web1 later, komando asks first:

```text
web1 (protected): about to run `komando host ssh exec web1 -- systemctl restart nginx`, which can change it. Continue? [y/N]
```

An AI agent or a script is not asked: it adds `--yes` after a person
agrees (see [When you are at the terminal](#when-you-are-at-the-terminal)).

## The seatbelts

| Seatbelt | What it does |
|----------|--------------|
| **Dangerous-command filter** | Blocks commands such as `rm -rf /`, `mkfs`, `reboot`, `DROP DATABASE`, `curl … \| sh`, flushing the firewall and stopping SSH, on your servers, in pods and in databases. See them all with `komando policy list`. |
| **Protected servers and conns** | Any change on it needs a yes. For the entry itself that means re-pointing it (address, port, user, key, password, `--via`), replacing a secret it uses (a protected VPN's key, pre-shared key or profile too), renaming it, removing it and turning protection off (a replace with `--overwrite` keeps the mark); its tags, groups, labels and notes change without one. Commands that only look can say so with `--read-only` and run without a yes. Anything at the same address and port (a `user@address` target, a second name, a name that resolves to the same IP, a second conn to the same database server, the SSH server behind a protected `sftp://` conn) is protected too, whichever VPN or bastion it goes through. Turning protection off on one of them takes its own mark off and says which others still protect it; one edit of all of them (`komando database postgres edit pg1 pg2 --protected=false`) clears them together, with one yes. An entry protected only through another one has no mark of its own: changing where it points, renaming or removing it asks no yes, while every command run through it still does. With many targets, komando checks all of them before it runs anything: one protected target stops the whole command before the first one runs (at a terminal, komando asks once), and the error names every protected target. A command never stops halfway because of protection. |
| **Read-only by default** | `database KIND query`, `cache redis raw` and `cluster kubernetes raw` only read unless you add `--write`. On PostgreSQL, MySQL, Oracle and ClickHouse the database itself enforces it (a read-only transaction, or ClickHouse's readonly=1); SQL Server always rolls the SQL back. On Snowflake, BigQuery and MongoDB komando's own check of each statement keeps it a read: for a hard guarantee, connect with a user that may only read. See [databases](databases.md). |
| **Dry run** | `--dry-run` shows what would run and whether it would be blocked (`meta.would_be_blocked`). It is never blocked itself, with one exception: an AI agent's command with `KOMANDO_HOME` set to another folder stops, dry run or not (see the usual data folder, below). It never opens the approval window, so for an AI agent `--reveal` does not count in a dry run (output stays masked), and an agent's preview connects with `--host-key-policy off` ignored. |
| **Safety settings** | Turning off the audit log or server identity checks, moving the vault key out of the keychain, removing a deny rule, or an AI agent setting a `--proxy-command` (a program on this computer) needs a yes. |
| **Server identity** | If a server's fingerprint changes, komando refuses to connect (`HOSTKEY_MISMATCH`). |
| **Safe edits** | A copy to a server writes the whole file at once (never half-written). As root (`--sudo`), komando follows no link another server user made, and does not write into a folder another user can change, since that user could swap the file for a link while root writes (`SHARED_FOLDER_CONFLICT`). |
| **Sealed vault** | Passwords are sealed with AES-256-GCM, with the key in the OS keychain (or, where there is none, in a file beside the store; `komando doctor` warns). Only names are ever shown. Only a person can see a value through komando: at a terminal, or from the Komando Mac app (not released yet) after **Allow once** in komando's window (`credential password show --reveal`, `credential key show --reveal`); an AI agent gets no komando command that shows one, and every value shown is in the audit log ([See a value again](secrets.md#see-a-value-again)). The seal does not keep out a program that runs as your user, which can read the key ([Limits](#limits)). `credential password rename` renames inside the vault, so a value never has to be shown or typed again. The approval code's key can only be changed with `komando config approval-code` (`RESERVED_SECRET`). See [Secrets](secrets.md). |
| **Secrets hidden in output** | A best effort (see [Limits](#limits)). If a vault secret shows up in what a server sends back (a `.env` file, a log line, `env`), komando prints `[credential:NAME]` instead, also when it is base64- or URL-encoded. Values shorter than 6 characters are not hidden. So that this hiding cannot tell an AI agent which of its guesses is a secret, a vault value in an agent's own arguments, script or input is not hidden in that command's output, and the command answers as it would for any other value; it is written to the audit log, where you see the guessing. |
| **Encoded data you cannot read** | A person cannot review base64 or hex. When the command or script an approval window shows carries a block of encoded data (64 or more characters of base64, base32 or hex, lines in a row such as a heredoc or `a+="…"` pieces counting as one block, or 16 or more `\xNN` or octal escapes), the window adds a risk line: `Risk: Encoded data (base64), 3,012 bytes (about 2,259 decoded) in lines 4–43; it cannot be reviewed here`. One 64-digit hash alone on a line that names it (`sha256sum -c`, `sha256:`) and public PEM blocks (a certificate, a public key) do not count. A script or command that holds a private key (its `BEGIN … PRIVATE KEY` line is enough, or a PuTTY key file header) is refused for everyone (`ENCODED_SECRET_INVALID`): keep the key in the vault and pass it with `komando credential run`. One that decodes hidden text and runs it is stopped by the deny rule `decode-run` (`win-decode-run` for PowerShell): `base64 -d` (also inside a flag cluster such as `-di`), `basenc -d`, `python3 -m base64 -d`, `xxd -r`, `openssl enc -d`, `printf` with escapes or `%b`, `rev` or a rot13 `tr` piped into a shell or interpreter, `eval "$(… base64 -d)"`, `python -c 'exec(b64decode(…))'`, a decoded file that a later step runs, and `FromBase64String` with `iex` or `[scriptblock]::Create`. It needs `--allow-dangerous` and your yes, like the other rules. The match is on the text: a path built from variables can slip past it, and the risk line still shows the blob. To send a file, copy it first (`komando copy`, which records its SHA-256), then approve a short script that runs it by its path. |
| **History** | Every action is in `komando audit list` (see [below](#history)). |

## What the rules are for

The destructive-command rules (`komando policy list`) are a net for
commands written plainly: they stop `rm -rf /var/lib`, `reboot` or
`DROP DATABASE` before it runs. They read a command as far as komando can
read it. They are not a sandbox: a line can be written so that no rule
reads it. What a rule's hit asks for depends on who runs the command, on
a server that is not protected:

| Who runs it | A line a rule stops | A line no rule reads |
|---|---|---|
| You, at a terminal | you type the answer komando asks for, or add `--allow-dangerous` | runs |
| A script | needs `--allow-dangerous` | runs |
| An AI agent | needs `--allow-dangerous`, which opens a window on your screen | runs, and no window opens |

So for an AI agent the rules are what puts a destructive command in front
of you on a server that is not protected. A server that matters is marked
protected. There komando asks before every command it does not know only
reads, whatever the rules read in it, for all three callers: `host ssh
exec` on a Linux or a Windows server, and `snippet exec`. Only a command
run with `--read-only` that komando knows only reads, or a snippet saved
with `--read-only` whose filled-in command komando knows only reads, runs
there without the question.

## When you are at the terminal

Who is asked depends on who runs the command:

- **You, at a terminal:** komando asks you first, and runs the command
  only after your answer.
- **An AI agent or a script:** komando never asks. The command stops with
  exit 6 and a code (`PROTECTED_TARGET`, `POLICY_BLOCKED` ...), and the hint
  names the flag the real run needs: `--yes`, or `--allow-dangerous` for a
  step that cannot be undone. The agent or script adds that flag after a
  person agrees.
- **An AI agent that adds the flag:** komando opens an "Allow once" window
  on your screen, and the command runs only when you click it (see
  [Seatbelts for AI agents](#seatbelts-for-ai-agents)). A script's flag
  counts as it is.
- **A CI job** (`CI` set) is never a person, even on a terminal: nothing
  is asked there.

At a terminal komando asks in one of three ways:

- A change on a protected server, conn or VPN:
  ``web1 (protected): about to run `komando host ssh exec web1 -- systemctl restart nginx`, which can change it. Continue? [y/N]``.
- A step that cannot be undone: `This <what it does>.`, and you type the
  name of what goes: the key, file, secret, topic or image when one goes
  (`Type the name session:42 to continue`), how many when several go
  (`Type 37 (objects under daily/ in backups) to continue`), or the
  server's or conn's name for a step on the whole target (a reboot, a
  restore, a command the filter blocks). Never the word yes. On a
  protected target the same question says so, and your answer covers the
  protection too: komando asks once.
- A change that turns off one of komando's own checks (`config set audit
  off`, `host_key_policy off`, removing a deny rule, going back to an
  older komando):
  `This turns off a komando safety check: <what>. Continue? [y/N]`.

More about the questions:

- A `--proxy-command` or a cluster's login program that matches a rule
  says `Blocked by policy: ...` and asks you to type the server's or
  conn's name to run it anyway, this once.
- When komando asked you for a missing argument, it asks `Run it? [y/N,
  d = --dry-run first]` before the command runs. One that cannot be
  undone (deleting data or files, a reboot, stopping sshd, `copy --sync
  --delete`) then asks you to type the name of what goes, once, instead of
  answering `Run it?`. One rule
  table decides which: every command that stops an AI agent as dangerous
  asks you for the name.
- No is the default; Enter or Ctrl-D is a no, and nothing runs. A no
  exits 6, like a stop: `Cancelled. Nothing was changed.` (`DECLINED`
  when komando asked before the command ran, else the stop's own code).
  Ctrl-C stops komando there instead: `Stopped.`, exit 1 (`CANCELLED`).
- A yes counts for that one command only, as `--yes` or
  `--allow-dangerous` would, and `komando audit list` records it with
  `confirm: tty` and what you said yes to.
- Some stops have no flag and are never asked: `HOSTKEY_MISMATCH`,
  `NEEDS_PERSON`, `SSH_GATE_NETWORK_REQUIRED`, `SSH_GATE_READ_ONLY`, `SSH_GATE_REFUSED`,
  `STORE_OLD_COPY` and `REVEAL_NEEDS_TERMINAL`. Only a person runs those
  commands, in their own terminal.

Every stop a flag lifts has the same hint, naming every flag the real run
needs: an AI agent reads `check with --dry-run, ask the user; once they
agree, run it again with --yes`, a script gets its own command line with
the flags filled in.

## What needs a yes

Every command has a risk tier. The tier says what an AI agent or a script
must add, and what komando asks you at your terminal. A command not in the
table below only reads, or makes a change you can undo.

<!-- tiers: made by TestTiersDoc from risk.go; KOMANDO_UPDATE_TIERS=1 writes it -->

| Tier | What | An AI agent or a script needs | A person at a terminal |
|---|---|---|---|
| read | looks only | nothing | nothing |
| change | can be undone, or only komando's own list | nothing | typed in full: runs; filled in: `Run it?` |
| protected | a change on a protected server, conn or VPN | `--yes` (PROTECTED_TARGET) | `NAME (protected): ... Continue? [y/N]` |
| dangerous | cannot be undone, or an outage | `--allow-dangerous` (POLICY_BLOCKED) | types the name of what goes, the count, or the target |
| safety | weakens komando's own checks | `--yes` (SAFETY_SETTING, OPEN_BIND, SECRET_DESTINATION) | `This turns off a komando safety check: ... Continue? [y/N]` |
| person | only a person at a terminal | no flag: NEEDS_PERSON and friends | the command itself |

Every row of the rule table (`risk.go`). A command without a row has its
kind's tier: read, or change. "when the ..." rows are decided at run time.

| Command | When | Tier | Flag |
|---|---|---|---|
| `queue kafka message delete` | always | dangerous | `--allow-dangerous` |
| `copy` | with --sync --delete | dangerous | `--allow-dangerous` |
| `host ssh edit` | when --proxy-command matches a destructive rule | dangerous | `--allow-dangerous` |
| `host ssh add` | when --proxy-command matches a destructive rule | dangerous | `--allow-dangerous` |
| `policy edit` | unless it only switches the rule on | safety | `--yes` |
| `host ssh add` | with --proxy-command, when an AI agent runs it (the proxy command runs on this computer) | safety | `--yes` |
| `host ssh edit` | with --proxy-command, when an AI agent runs it (the proxy command runs on this computer) | safety | `--yes` |
| `import` | SOURCE kubeconfig, when an AI agent imports a context whose login runs a program or sends a file of this computer | safety | `--yes` |
| `login` | always | person |  |
| `login aws` | always | person |  |
| `import` | SOURCE komando, when the file is sealed (export --sealed): a person types its passphrase | person |  |
| `group remove` | GROUP alone: deleting a group of more than 3 members (CONFIRM_REQUIRED) | change | `--yes` |
| `queue kafka topic delete` | always | dangerous | `--allow-dangerous` |
| `storage s3 object delete` | always | dangerous | `--allow-dangerous` |
| `registry oci image delete` | always | dangerous | `--allow-dangerous` |
| `registry oci image prune` | always | dangerous | `--allow-dangerous` |
| `database postgres restore` | always | dangerous | `--allow-dangerous` |
| `database postgres user add` | always | dangerous | `--allow-dangerous` |
| `database postgres user edit` | always | dangerous | `--allow-dangerous` |
| `credential password remove` | always | dangerous | `--allow-dangerous` |
| `credential token remove` | always | dangerous | `--allow-dangerous` |
| `credential key remove` | with --delete-file | dangerous | `--allow-dangerous` |
| `host ssh exec` | when the command matches a destructive rule | dangerous | `--allow-dangerous` |
| `snippet exec` | when a step matches a destructive rule | dangerous | `--allow-dangerous` |
| `cluster kubernetes exec` | when the command matches a destructive rule | dangerous | `--allow-dangerous` |
| `cluster kubernetes raw` | when the cluster command deletes something or scales to 0 | dangerous | `--allow-dangerous` |
| `cache redis raw` | when the cache command deletes data (DEL, FLUSHALL, ...) | dangerous | `--allow-dangerous` |
| `database postgres query` | when the query deletes data (DROP, DELETE without WHERE, KILL, ...) | dangerous | `--allow-dangerous` |
| `credential key uninstall` | when it is the key komando logs in with | dangerous | `--allow-dangerous` |
| `import` | when an imported proxy command matches a destructive rule | dangerous | `--allow-dangerous` |
| `policy remove` | always | safety | `--yes` |
| `config set` | when the setting turns a check off | safety | `--yes` |
| `vpn wireguard edit` | with --mfa=false | safety | `--yes` |
| `update` | when it installs an older version | safety | `--yes` |
| `host ssh tunnel start` | when it listens on an open address | safety | `--yes` |
| `config vault keychain` | when it turns the keychain off | safety | `--yes` |
| `import` | when an AI agent imports a server with a proxy command | safety | `--yes` |
| `snippet create` | with --overwrite --read-only, when it makes an existing snippet read-only | safety | `--yes` |
| `host ssh trust` | when an AI agent pins a first host key while host keys are strict | safety | `--yes` |
| `registry oci add` | when the address turns TLS off (plain HTTP) | safety | `--yes` |
| `credential run` | when an AI agent hands a saved secret to a program | safety | `--yes` |
| `storage s3 object link` | when an AI agent makes a link (a person allows --reveal) | safety | `--yes` |
| `agent skill uninstall` | when it removes komando's guard from an AI agent's settings | safety | `--yes` |
| `config approval-code` | always | person |  |
| `ssh-gate` | always | person |  |
| `config vault passphrase` | always | person |  |
| `config vault keychain` | without --off | person |  |
| `host ssh shell` | always | person |  |
| `database postgres shell` | always | person |  |
| `cluster kubernetes shell` | always | person |  |
| `credential certificate add` | always | person |  |
| `credential key install` | with --public-key-file | person |  |
| `host ssh trust` | with --reset | person |  |
| `database postgres backup` | when an AI agent runs it (the file holds every row, secrets included) | person |  |
| `export` | with --sealed | person |  |
| `export` | with --for-phone | person |  |
| `host ssh edit` | with --protected=false or --unset protected | safety | `--yes` |
| `database postgres edit` | with --protected=false or --unset protected | safety | `--yes` |
| `cache redis edit` | with --protected=false or --unset protected | safety | `--yes` |
| `queue kafka edit` | with --protected=false or --unset protected | safety | `--yes` |
| `storage s3 edit` | with --protected=false or --unset protected | safety | `--yes` |
| `cluster kubernetes edit` | with --protected=false or --unset protected | safety | `--yes` |
| `registry oci edit` | with --protected=false or --unset protected | safety | `--yes` |
| `site web edit` | with --protected=false or --unset protected | safety | `--yes` |
| `vpn wireguard edit` | with --protected=false or --unset protected | safety | `--yes` |

<!-- end of tiers -->

## Seatbelts for AI agents

komando recognizes Claude Code, Codex, Gemini CLI and Cursor by the
environment variables they set (a variable that is there counts, whatever
its value, also `0` or empty), and also by the processes above it: when
a program above komando in the process tree (its parent, the shell the agent
runs, the agent itself) has those variables, or runs a harness komando knows by
name (`claude`, `codex`, `cursor-agent`, `gemini`, `opencode`, `openhands`,
`goose`, `aider`, `cline`, `kiro`, `kimi`, `droid`, `copilot`, or an npm package such as
`claude-code`, `gemini-cli` or `@github/copilot` named in its command line), komando counts as the
agent's too, even when the agent cleared the variables in the command it
started (`env -i komando ...`). This is checked on macOS and Linux. On macOS, komando cannot read the
environment of Apple's own programs (`/bin/sh`, `zsh`), so there it relies on the
harness's name and command line. For a command line, komando reads the first 8
entries after the program, skips those that start with `-`, and matches the
first other entry (for `-m`, the module after it). A harness that is not on the
list, that is started under another program name with its script further along
the command line, or whose command line komando cannot read, is known only by its variables. A
terminal that sshd gave to a login from this computer (`SSH_CONNECTION` names a
loopback address, such as 127.0.0.1, 127.0.0.2 or ::1) is not a person's: komando treats it as a script. It adds these rules for them. For any other
agent, set `KOMANDO_AGENT=1` (or `AI_AGENT=1`) in the environment it runs
commands in, so these rules apply to it too. Scripts and you at your
terminal are not affected by them.

| Seatbelt | What it does |
|----------|--------------|
| **A person allows the risky flags** | When an agent adds `--yes`, `--allow-dangerous` or `--reveal`, komando opens a window on your screen with the whole command, why komando stops it (the matched rule, the protected servers), the servers it runs on and, when the command line does not show it, the program on this computer it lets run. For `host ssh exec --script FILE` and `exec --stdin-file FILE` it also shows the first 16 digits of the file's SHA-256 and every line of it, never a part: a file longer than the window takes (200 lines on macOS, whose window scrolls and allows only after the last line; 40 lines on Windows and Linux; lines over 100 characters count once per wrapped piece) or 16 KB, one that is not valid text or holds bidi or zero-width characters, and one that looks like it holds a password, key or token gets no window, and the agent asks you to run the command yourself; a script, SQL file or input that is only too long ends with its own code, `SHORTER_SCRIPT_REQUIRED`, a message with the counted number and advice for that kind of body, so the agent splits it instead of treating it as a refusal. The SQL of `database KIND query --file` is shown the same way, and so is the command a snippet fills in (`snippet exec`), with a note when it runs with sudo: a saved snippet can be replaced between two runs, so you allow what runs, not a name. Content a command stores or sends from a file or from stdin (`queue KIND message create --from`, a copy to a server with `copy`, the `-f` and `--from-file` files of `cluster kubernetes raw`, a pg_dump archive for `database KIND restore`) is shown whole when it fits. A named file that is only too long, or is not text (an archive, an image), is named by its size and SHA-256, with a note that its content is not shown, so you can check the file first; content on stdin that is too long, and content that holds invisible characters or looks like it holds a password, gets no window. A folder (`copy -r`, `copy --sync`) is shown as the list of its files, each with its size and SHA-256; a list longer than 40 lines gets no window. The plain SQL of `database KIND restore` is code, like `database KIND query --file`: shown whole (a `.gz` unpacked) or no window. Indentation past 16 spaces is named as `(+N)`, so deep YAML keeps its nesting. `import` checks the secrets it would replace the way `credential password add` does. Your yes covers what that window showed: when a later check of the same command brings a script, a rule or a protected target the window did not have, komando asks again, with it in the window. A yes to `--reveal` and a yes to `--yes` or `--allow-dangerous` never answer for each other. A destructive change on a protected target asks once, in a window that names both flags. The window is a plain system window with no icon: the action as its title, then who asks, `Status: Protected`, one `Risk:` line per reason in plain words, `Skips:` for a check the other lines do not name, `Options:` for every flag that changes what runs or where (an `--env` value never), and `Command:` with what runs, then any script whole. The window never grows past the screen: on a script too tall for it, the title, those lines and the buttons stay in place and the command and script scroll. Its scroller is always drawn, a line says how many lines there are, and **Allow once** works only after you have scrolled to the last line. Without a mouse: the script has the focus when the window opens, so the arrows, Page Up, Page Down, Home, End and Space scroll it at once. Tab and Shift-Tab move the focus to **Deny** and, once it is on, **Allow once**, with a ring around the part that has it. On macOS no key presses a button: Space and Return on a focused button do nothing, so a stray key cannot answer for you; click **Deny** or **Allow once**, or press Esc or Cmd-W to deny. Keys do not allow. Click **Allow once**, or use Voice Control ("click Allow once") or the Accessibility Keyboard; the window says so when you press Return, or Space on **Allow once**. When nothing scrolls, **Deny** has the focus. A click on the script gives it the focus back. The command and script shown in the window cannot be copied (they keep each flag on one line); copy the command from your terminal. On Windows and Linux, **Deny** is the default button and the Esc key. On Windows, a script box that scrolls (on a screen too small for the window) keeps **Allow once** off until you have scrolled it to its last line with the keyboard or mouse; until then **Deny** is the default button, and with a code field **Allow once** becomes the default once it is on. It runs only when you click **Allow once**. Line breaks, tabs, control characters, long runs of spaces and characters that draw nothing show as escapes (`$'a:\n  b: 1'`, `\u3164`), which your shell reads back as the same text. In the SQL of `database KIND query`, the window hides a password literal in user statements (`ALTER ROLE ... PASSWORD '...'`, `IDENTIFIED BY '...'`, `SET PASSWORD = '...'`, `WITH PASSWORD = '...'`) and a plain literal for a secret-named column, one whose name ends in a secret word such as `password`, `token` or `api_key` (`refresh_token`, `apiKey`, `password_hash`, but not `token_type`, `public_key` or `commit_hash`; the list is in [the statement window](../design/sql-window-mask.md)) (`token = '...'`, an `INSERT ... VALUES` item), when each statement of the SQL is such a user statement or an `UPDATE`, `DELETE`, `SELECT` or `INSERT` with no function call, `CASE`, subquery or variable. They show as `[hidden]`. The rest of the statement shows in clear, and the statement runs as typed: the window never hides text that runs. SQL with a backslash shows whole in clear. A command that cannot be shown whole (longer than 500 characters, invalid text, or with bidi or zero-width characters) gets no window: the agent is told to make it shorter or ask you to run it. On macOS, **Allow once** is followed by Touch ID, an Apple Watch or your login password (the prompt reads "komando: allow" and the target, or "komando: show" and the secret for a reveal); the command runs only when that check succeeds, and a cancelled or failed check, or none within 50 seconds, is a no. A click alone, by you or by a program, is not enough there, so the macOS window has no code field and ignores `komando config approval-code`. On Linux, BSD and Windows, `komando config approval-code` makes the window also ask for the 6-digit code from your authenticator app (see [Settings](settings.md#ask-for-a-code-before-an-agents-risky-command)); on Linux and BSD the request shows in a window of its own, with a second window for the code, and one request at a time. On a Linux or BSD desktop (X11 or Wayland), where another of your programs can press the window's buttons, the code is required: without it komando opens no window, and the agent asks you to turn the code on or to run the command yourself. On macOS any program with Accessibility permission can press buttons through System Events, but it cannot answer Touch ID, an Apple Watch or your login password, so a terminal that has it gets the window too. Only where the device-owner check cannot run (komando asks macOS first, without a prompt; an error counts as cannot) does a terminal with Accessibility permission (or one komando cannot check) get no window, and the agent asks you to run the command yourself. Windows keeps the plain window, which counts only a real mouse or keyboard. With no screen (an SSH session, a server, `KOMANDO_NO_DIALOG` set), the agent is refused and asks you to run the command in your own terminal. A window nobody answers closes after 2 minutes; the agent is told nobody answered (not that you clicked Deny) and asks you whether to try again. The window stays open when another app takes the focus and comes back to the front; only **Deny**, Esc, the close button or Cmd-W (all a Deny) and that 2-minute timer end it. The agent's error says how you said no: `details.denied_by` is `click` for **Deny** or the close button and `key` for Esc or Cmd-W, and for a key the agent asks you whether it was a slip before it tries again. If the window itself fails before anyone answers (its helper program crashes or prints nothing), the command is still refused, with the error `APPROVAL_WINDOW_FAILED`; the agent is told nobody clicked Deny, not to ask you again, and to update komando or ask you to run the command yourself. |
| **Personal data hidden from agents** | On protected servers and conns, email addresses, phone numbers, card numbers and IBANs in what an agent reads (a database row, a cache value, a log line, a file) show as `[hidden: email]`, `[hidden: phone]`, `[hidden: card]` and `[hidden: iban]`. See [Personal data](#personal-data). |
| **Hidden values are never written back** | `copy`, and `exec` with `--script` or `--stdin-file`, refuse text that still holds `[hidden]` (`HIDDEN_VALUE`). `exec` does not read the words typed after `--`, so a `printf` or `sed` that writes `[hidden]` into a file is not stopped: an agent must not change a line whose value is hidden, and a person sets it. An agent can rename a secret with `credential password rename` (every reference follows) without seeing it. |
| **A person decides where a secret goes** | Once a value is on a server the agent controls, it could come back in a form komando does not recognise (reversed, in hex, cut in pieces). So when an agent sends a secret somewhere, it needs `--yes`, and the window names the secret and the place (`SECRET_DESTINATION`): `host ssh exec --env K=credential:NAME`, the saved password `database KIND user add` or `database KIND user edit` gives a database user, and a password or pre-shared key reference (`credential:`, `env:`, `file:`, ...) that `host ssh add`, `host ssh edit`, `database KIND add`, `database KIND edit` (and the same on each other type), `vpn KIND add`, `vpn KIND edit` or an import attaches to a server, conn or VPN, or a server, conn or VPN with one that moves to another address, port, VPN server, `--via` path or proxy command. Moving a jump server counts for everything behind it: an agent that gives a server a new address, port, `--via` or proxy command is asked about each password that other servers and conns send through it. Moving a VPN counts the same way: an agent's `vpn KIND edit` of its address, portal, server or profile, `vpn KIND add --overwrite`, an import that replaces it, or a new profile in the vault, is asked about each stored password that servers and conns send through it (their `--via` way goes through the VPN, jump servers included); a server with only a key sends none. So does a secret that decides whom komando trusts: an agent that replaces an OpenVPN VPN's profile in the vault (`credential password add`, `credential password rename --overwrite`) is asked as for `vpn KIND edit` (the window names the new servers), and one that replaces, or makes, the CA certificate a WinRM server or a conn is checked against (`?ca=credential:NAME`), or points a WinRM server at another one, needs your yes too (`SAFETY_SETTING`). Edits that keep the place (a tag, a user name) ask nothing. A server's own env value from the vault (`host ssh edit --env KEY=credential:NAME`) is left out of an agent's commands, with a warning on `host ssh exec`, unless the agent adds `--yes` and you allow it. A dry run never asks: it says what the real run would need. |
| **A person decides about weaker connections** | An agent that adds a conn whose URL turns the network protection down, or edits one so that it does, needs `--yes` and your yes in the window (`SAFETY_SETTING`): `sslmode=disable`, `allow` or `prefer` (PostgreSQL), `tls=false`, `preferred` or `skip-verify` (MySQL), `encrypt=false`, `encrypt=disable` or `tls=skip-verify` (SQL Server), `tls=false` or `tls=skip-verify` (Oracle, ClickHouse, registry, FTPS), `tls=skip-verify` or `insecure=1` (Kafka, RabbitMQ, NATS, SQS, Pub/Sub), `insecure=1` (FTP, Redis, memcached), an `http://` endpoint (BigQuery), and going from `rediss://`, `memcacheds://` or an `https` endpoint to one without TLS. |
| **The usual data folder** | `KOMANDO_HOME` moves komando's data. In a new folder komando would know none of your protected servers, deny rules or pinned host keys, and would write the audit log there. So an agent's command with a `KOMANDO_HOME` other than `~/.komando` stops (`NEEDS_PERSON`), a dry run too: a preview in another folder would still connect, without your pinned host keys, and would preview nothing real. No flag and no window lets it through, because the approval code you may have switched on is kept in your usual folder, not in that one. komando makes and writes nothing in the other folder, so this stop is in no audit log. The agent is told to take `KOMANDO_HOME` out and run the command again, which then uses your own folder. `komando agent skill uninstall`, which takes the agent guard out, stops the same way. If you keep komando's data elsewhere, make `~/.komando` a link to that folder: a link to the same folder counts as `~/.komando`. `HOME` does not move it for an agent: komando takes an agent's home folder from the computer's user database, so `HOME=/tmp/x komando ...` still uses your `~/.komando` (and the guard refuses that line). Setting both, `HOME=/tmp/x KOMANDO_HOME=/tmp/x/.komando`, is another folder like any other `KOMANDO_HOME`: it stops. You, at your own terminal, may set `HOME`, and komando follows it. An account the user database does not know (on Linux komando also asks `getent`, so LDAP and sssd accounts count) leaves komando nothing to check `HOME` against: an agent's command then needs your yes in the window (`SAFETY_SETTING`). |
| **No guessing a secret** | No command says whether a value is the stored one: for an agent it would answer yes or no to guesses. `credential password show` tells an agent only whether the value starts or ends with a space, never its length or a hash of it (a hash of a short password can be guessed offline). |
| **Secret files stay on the server** | An agent cannot copy a file that is secret by its name (`.env`, private keys, `credentials`, `shadow`, ...) to this computer (`SENSITIVE_FILE`); folder copies leave them out. It can read them with `host ssh exec TARGET --read-only -- cat PATH`, masked. A stream to stdout (a destination of `-`) keeps the same rules before a byte is written: text with secret values as `[hidden]`, a binary file refused when it holds a vault value, a secret or personal data komando hides, and anything over 16 MB refused, as bytes on stdout cannot be taken back. Any other text file an agent downloads (`copy`) is saved the way a read through `host ssh exec` shows it, with secret values as `[hidden]`, and the result says `masked`; such a copy is never uploaded back (`HIDDEN_VALUE`). Binary files and files over 16 MB are copied as they are, unless they hold a vault value, or the target hides personal data from agents (see [Personal data](#personal-data)). |
| **Secret files stay on this computer** | komando does not read `~/.komando`, private keys, other tools' secret folders or files that are secret by name for an agent when a command takes a local file (`--stdin-file`, `script FILE`, `copy`, `database KIND query --file`, `cluster kubernetes raw -f`) (`SENSITIVE_FILE`); folder copies check each file and leave those out. That holds for the same file by another name: a link, a hard link, or other upper and lower case on macOS. You allow a project secret such as `.env` with `--reveal`; komando's own data and another process's environment never go. Imports (`komando import kubeconfig`, `pgpass`, `docker`, ...) may read credential files, because they put the secrets into komando's vault, and komando shows no vault value to an AI agent. The files a kubeconfig names (client key and certificate, CA, token file) are the exception: for an agent they may come from `~/.kube` (in any case on macOS and Windows) or anywhere else, but not from `~/.ssh` or another tool's secret folder, so an agent's import never copies your SSH key into the vault. A `file:` or `env:` password reference cannot point at komando's data, a private key, another tool's secret folder or the password of a secret store either. No reference, for anyone, reads the approval code's key (`RESERVED_SECRET`). Nor does an agent's command write there: `copy` (and its `--sync --delete`), `database KIND backup --to`, `export --to` and `cluster kubernetes raw NAME -- cp` never save a file into komando's folder, `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube`, `~/.docker`, `~/.gnupg`, `~/.password-store` or the keychains, also through a link (`SENSITIVE_FILE`, no flag: you run such a command in your own terminal). |
| **Guard on this computer** | `komando agent skill install` adds a guard to Claude Code, and to Cursor, Gemini CLI and Codex where you use them, in the settings folder each agent reads: the one its variable names when it is set in the shell you install from (Cursor's hooks stay in its default folder), else the default one. Before the agent reads a file or runs a shell command, komando checks it and stops reading `~/.komando`, private keys, `.env` files and other tools' secret folders (`~/.kube`, `~/.aws`, the keychain), printing every variable with the shell's own commands (`env`, `printenv`, `set`, `export`, `declare`, `typeset`, and `ps` with the environment flag; a program an agent writes, or a value hidden on purpose, is not stopped), changing or clearing the variables komando knows an agent by (`CLAUDECODE=0`, `unset`, `env -u`, `env -i`, `read`, `sudo komando`; setting `KOMANDO_AGENT` to a value that is not empty stays open) or `KOMANDO_HOME`, setting, clearing or unsetting, on a line that runs komando, a variable that moves where komando or an agent keeps its files (`HOME`, `USERPROFILE`, `XDG_RUNTIME_DIR`, `XDG_STATE_HOME`, `XDG_CONFIG_HOME`, `LOCALAPPDATA`, `APPDATA` and the agents' settings variables; other programs may change them), searching or archiving a folder that holds them (`grep -r ~`, `tar -C ~ ...`), and running `ssh`/`scp` around komando. It reads the command inside `wsl.exe -- <command>` and `bash -lc '<command>'` as a command (see [Command line in WSL, the AI assistant on Windows](install.md#command-line-in-wsl-the-ai-assistant-on-windows)). It reads relative paths from the agent's working folder, follows `cd`, and counts a glob such as `~/.komand?/*` as the path it could match; quoted patterns (`grep '.*' f`) are not globs. Some `[ ]` lists that the guard reads differently from the shell (`[!x]`, `[[:alpha:]]`, `[a-]`) are refused, and so is a brace list of more than 64 names. A check that does not finish in 3 seconds, or stops with an internal error, refuses the call. The hook line names komando by its full path and runs the guard through `sh`: when the guard cannot answer (komando is removed, is not a program, or fails) the call is refused, so the agent never goes on unchecked. The guard also refuses an agent's change to the agents' hook settings and folders (`~/.claude/settings.json`, `~/.codex/hooks.json`, `~/.gemini/settings.json`, `~/.cursor/hooks.json` and the like, and where the agent's own variable moves its settings folder: `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME` (a home that holds the folder) and `CURSOR_CONFIG_DIR`; the guard knows an agent's settings folder the same way the installer does, and the default folder stays kept too), to the komando program the hook runs, and to any file named `komando` (an agent builds its own copy under another name, such as `go build -o komando-dev`); a command that is not only a reader is refused when its line names one of those files anywhere, in code given to `python3 -c` or in a variable. Reading them stays open. The files a line writes (a redirect, or a file or folder of a program that writes, such as `cp`, `tee`, `sed -i`, `tar -C` or `git -C`) are checked as the shell will name them. A path with `..` after a link is checked both where the system opens it, from where the link leads, and where a tool that tidies the path first opens it, as the agent's Write and Edit tools do. A quoted word with a space is checked as a path when it is one from its first letter (`cat "/Users/First Last/.ssh/id_rsa"`, also in a home folder whose name holds a space); text that only mentions a path starts with a word and stays text (`git commit -m "see ~/.ssh/config"`), and the refusal of a word with a space says so; a name the guard cannot know before the line runs is refused unless the rest of the name keeps it away from those files (see [Limits](#limits)). Removing, moving or changing the mode or owner of a whole folder (`rm -r`, `mv`, `trash`, `chmod -R`, `chown -R`, `chgrp -R`, `find -delete`) is refused when the folder is or holds komando's data, a key folder, another tool's secret folder, the agent's own settings folder (the home folder's, or the project's it works in) or the komando program (`rm -rf ~`, `mv ~/.ssh /tmp/k`); another clone or worktree that holds its own agent folder is ordinary work. The guard reads the command line, not a script file an agent writes and then runs. `komando doctor` checks every agent's hook line and its program; a hook set up by an older version is set up again with `komando agent skill install`, and `komando update` says when one is left. On Windows the hook runs the guard through Windows PowerShell and refuses the call when the guard cannot run. Skip it with `--no-guard`. |
| **Protected folders that are links** | The guard and komando's own writers check a protected folder or file by where it really is, not only by its name. When a dotfiles manager (stow, chezmoi, a synced folder) makes `~/.aws`, `~/.ssh`, `~/.config`, an agent's settings folder or its hook settings file a link, a write where the link leads is refused as a write to the protected name is, also when the place the link leads to is not made yet, and the refusal names the protected folder (`~/.aws leads to ~/dotfiles/aws`). The same holds for a file of such a folder that is a link on its own while the folder is a plain one (`~/.ssh/config`, `authorized_keys`, `authorized_keys2`, `rc`, `environment`, `known_hosts`, `~/.kube/config`, `~/.aws/config` and `credentials`, gpg's `gpg-agent.conf`, `gpg.conf`, `dirmngr.conf` and `scdaemon.conf`, docker's `config.json`): a write where it leads is refused. A read there gets the answer a read by its name gets, except for the settings files that hold no secret (gpg's conf files and the aws config, like ssh's config), which stay readable where they lead. A recursive read of a folder that holds where a file with credentials leads (the kube config, the aws credentials, docker's `config.json`) is refused: `grep -r`, `tar` or `cp -r` of `~/clusters` when `~/.kube/config` leads there. A written path that is itself a link is read where it leads, made yet or not. Other files in the same dotfiles repo stay open. The hook reads the links once, when it checks the line: a link that something other than the checked line makes or changes afterwards (a program the line runs, a background job) is not seen; komando's own writers check again just before they write. On Windows a junction is not followed (see below). |
| **No writes where the guard keeps secrets** | An agent may read an ssh config, `known_hosts`, `authorized_keys`, a public key or docker's settings, but, by the ordinary commands that write (an edit, a redirect, `tee`, `cp`, `mv`, `ln`, `sed -i`, `rm`) and by its Write and Edit tools, writes nothing in `~/.ssh`, `~/.docker`, komando's folder or another tool's secret folder, and neither reads nor writes komando's run folder (approval window files, its lock, a restore's checked copy: `~/Library/Application Support/komando/run` on macOS, `%USERPROFILE%\AppData\Local\komando\run` on Windows, `~/.local/state/komando/run` on Linux and BSD, in the account's home folder from the system's user database: no variable moves it, so komando's own writers keep it in that place; the guard also refuses the places those variables would name): what ssh, docker and komando trust there runs later as you. Known limit: program text an agent gives to an interpreter on the line (`python3 -c`, `perl -e`, `node -e`) is not read as a write yet. An agent's hook scripts (the `hooks` folder in its settings folder, the home's or a project's) are kept by the same rule as its hook settings file; its notes, skills and memory there stay open. A settings folder that the agent's variable moves is kept exactly as the default one, no less and no more: the guard and komando's own writers (a download or backup an agent saves on this computer) refuse there what they refuse in the default folder, and its notes, skills and memory stay open there too. The GitHub CLI's hosts file (`~/.config/gh/hosts.yml`, its login token when no keychain keeps it) is kept from reads by name, also where `GH_CONFIG_DIR` or `XDG_CONFIG_HOME` of the agent tool moves it; a recursive read aimed directly at its folder, and the commands that print a stored token (`gh auth token`, `git credential fill`, `kubectl config view --raw` and the like), are not stopped yet; a value an agent sets only on its own command line is not seen. Nor does an agent write what runs later as you, without the agent: the shell start files (the list of the [server mode](#a-phones-key-on-a-server-server-mode), also where `ZDOTDIR` moves zsh's), the folders `~/.config/fish`, `~/.config/environment.d`, `~/.config/systemd` and `~/.config/autostart`, git's settings (`~/.gitconfig`, `~/.config/git`), the GitHub CLI's folder and `~/Library/LaunchAgents`, also where `XDG_CONFIG_HOME` or `GH_CONFIG_DIR` of the agent tool moves them. Refused are its Write and Edit tools, a redirect, `tee`, `sed -i`, and `cp`, `mv`, `install` or `ln` to such a file or into the folder it is in (`cp dotfiles/.zshrc ~/`), also where a link leads. It may read them and copy from them. The agent gives you the exact line or command, and you run it. `git config` with its global or system option written out in full, or with `--file` naming such a file, sets only plain settings (`user.*`, `init.defaultBranch`, `pull.*`, `push.*`, `fetch.*`, `rebase.*`, `color.*`, `safe.directory` and the like); a setting that may name a program (an alias, `core.editor`, `core.hooksPath`, `credential.helper`) is yours to set. Known limit: other ways to reach git's settings (an abbreviated option, `GIT_CONFIG` or `GIT_CONFIG_GLOBAL` on the line, `GIT_DIR`) are not read yet. `gh config set editor`, `pager` and `browser`, a `gh alias set` with its shell option or an expansion on the line that starts with `!`, and `gh alias import` are refused the same way. A line that changes where a shell reads its start files (`ZDOTDIR` or `BASH_ENV` set, `ENV` set for an interactive shell the line starts, `HOME` moved for a shell that reads its start files from it: zsh, fish, a login or interactive shell) is refused: start the shell without changing where it reads its start files. A quoted here-document a line writes to a file and then runs by that same name (`bash`, `sh`, `source` or `.` of it, the file as the program, or `sh -c "$(cat FILE)"`) is read like the line's own commands; another spelling of the file is not followed. |
| **Folder words the guard follows** | The guard reads a relative name from the folder the shell is really in. An option form of a directory command that does not change the folder (`pushd -n`) is read as no move, and so is `cd`, `chdir`, `pushd` or `popd` behind a program that runs outside the shell (`env`, `nohup`, `nice`, `timeout` and the other wrappers). An option no shell knows for the command, `command` before `cd` and a `CDPATH` set in front of `cd` make the folder unknown. After a folder the guard cannot know, a relative name that a command reads is refused when a part of it names a protected folder or file, as a relative name a command writes is; a recursive read is also refused for the folder itself or one above it. A `..` goes up from where the folder before it leads when the program opens the path, which the guard cannot know when a command before it on the line (or one that runs alongside it, on a pipe or in the background) can make, move, remove or link over that folder or one above it, or when a glob names it: the name after such a `..` is read as one after a `cd` the guard cannot follow, and so is a quoted `~`'s folder (`'~/x'` is `x` in a folder named `~`, not in the home folder, and so is `$(printf '~')/x`) or one of the shell's folder stack (`~-`, `~1`). |
| **komando through sudo or doas** | `sudo` and `doas` start a program with a fresh environment, so komando would not see the variables that mark an AI agent and would take the agent for a person at the keyboard. The guard refuses komando run through them: directly, through a shell or another program they start (`sudo sh -c 'komando ...'`, `sudo find -exec komando`), or behind a program it cannot name (`sudo $K`). It lets the line through when it can prove the variables are kept: `sudo -E` or `sudo --preserve-env` with no list, and no `-i`. `doas` keeps nothing, so it is always refused. Programs that only handle komando's file (`cp`, `mv`, `rm`, `ls`, `curl` and the like) are not refused. Run komando without `sudo`; it does not need root on this computer. |

### What the guard is for

The guard is a seatbelt against the mistakes of an AI agent: a command that
reaches for a credential, the vault or an agent's hook settings by accident,
or because a web page or a file told it to. It stops the ordinary command
lines that would touch a protected place, and reads the command of a command
output (`$(...)`, a backquote) as a line of its own, also inside double
quotes. It reads a command line as well as
it can, which is best effort: a line can be written so that the guard does
not read it. The guard reads a line's text: it cannot promise that no line
gets past it. For some shapes it cannot read with certainty it refuses the
line and asks for the plain form: a program that is a value it cannot read
before the line runs, a glob or a `{a,b}` list as the program, a variable
read by a name the line builds (`${!NAME}`, `${!1}`, a nameref to a built
name, zsh's `(P)` flag), an assignment to an element of a shell's command
table, `find -exec` with `{}` as the program, interpreter, awk or jq code
that reads the whole environment by a spelling the guard knows, a list of
variable names (bash's `compgen`, zsh's `set +`), a line with arithmetic in
a form the guard knows and an array index with a command in it, `read`,
`mapfile` or `readarray` that take text the line writes in a way the guard
cannot follow (`-d`, `-n`, `-N`, a backslash without `-r`, a separator for
several names) and a part of an array they fill whose name follows `${` or
`$` directly (a slice, another operator after the subscript, zsh's range),
a `~` next to a quote or a backslash, which bash and zsh read in different
ways (`~"/x"`), a command output whose end the shells read in different
ways, and a line with a quote or a `$( )` left open. macOS `sh` and `bash`
(version 3.2) end a command output at a `)` that has no `(` of its own,
such as a case pattern's (`case x in a)`), and read a comment or a
here-document inside it as part of its command; other shells end it later.
So a `$(...)`, a process substitution or a backquote output in double
quotes is refused when it holds such a `)`, or a comment or here-document
whose quotes or parentheses are not in pairs: give each case pattern its own
`(` (`case x in (a) ...;; (b) ...;; esac`) or write the choice with `if`,
and keep that text in pairs or write it to a file first. A `'` left open
in such a comment or here-document is refused too, so write a commit
message that holds one to a file and use `git commit -F FILE`. The shells
also read some parts of a line in ways of their own, and a line that holds
one is refused: a `(`, `)`, `{`, line break or a `#` that starts a word,
unquoted inside `${...}`; a `'`, `$'` or `"` anywhere inside a `${...}`
that stands in double quotes; a `$'...'` that holds a `\'`, which `dash`
has no reading for; any `$[...]`, which `dash` reads as plain words;
arithmetic that holds a quote, or whose parentheses are not in pairs or
stand beside a `${` or a backquote; and a backquote inside a backquote
output that has no `\` before it. Set such a value on a line of its own
first and use the plain variable (a quoted pattern keeps its meaning
without the outer quotes: `y=${x#"$prefix"}`, then `"$y"`), write a `'` in
`$'...'` as `\x27`, and write `$((...))` for `$[...]`. The guard also
reads each line a second time: with its comments cut out, also after the
`))` of an arithmetic command, and with the body of a here-document whose
word is not quoted, its `\` and line breaks joined, read as the command
outputs in it, which run. A body ends only at a line that is its word,
with tabs in front of it only for `<<-`; a `<<` body that holds its word
with tabs in front of it is refused. A `#` is allowed only where
every shell reads it alike: at the start of a line or after a blank, a
tab, `;`, `&` or `|`, where it starts a comment, and inside a word right
after a letter, a digit or one of `$_./:=@%+,~`, where it is part of the
word. Any other `#` is refused: put a blank before a comment, and quote a
`#` inside a word (`'a#b'`). A `#` in quotes, in `${...}` (`${#x}`,
`${x#y}`) or in arithmetic (`$((16#ff))`) is read as before. A `<`
followed by one or more `\` and a line break is refused, since macOS `sh`,
bash and `dash` read a `<<` there (`zsh` refuses the line), also inside a
backquote output: write `<<` as two characters. A here-document word is allowed only when it
is plain: letters, digits, `_` and `-`, bare (not digits alone), in
`'...'`, in `"..."` or after one `\`, with a blank, a line break or an
operator but no `(` right after it. Any other word is refused, and so is
an end line that is the word only once a `\` and line break join it to
the line before: write the word plainly (`<<'EOF'`). Refused too: a
here-document whose word is not quoted, that holds a `$` or a backquote
and that a shell reads as code (`sh <<EOF`, `cat <<EOF | sh`), since the
line's shell expands it first: quote its word. Each of these closes the
shapes named, not every way to write them. A hook input it cannot read is refused too. It does not stop a script an agent
writes and then runs, because it reads the command line and not the file, and
it does not stop a value hidden on purpose, such as a name put together while
the line runs in a way the guard cannot follow. It is not a wall against an
agent that works against you: an agent runs as your own user (see
[Limits](#limits)). Since v0.18.1 it follows each form of a directory
command, and v0.18.2 knows an agent's settings folder when a variable moves
it; the [limits](#what-the-guard-does-not-stop-yet) below name what is still
open.
Keep what must never be read or changed by an agent out of reach with the
means your system gives you (another user, a locked folder, a hardware key),
not by the guard alone.

If a protected folder is a link, upgrade. A dotfiles manager (stow, chezmoi, a
synced folder) often makes `~/.aws`, `~/.ssh`, an agent's settings folder or
its hook settings file a link to a folder in a dotfiles repo. Every release
from v0.15.0 up to the last 0.17 release checked the `~/.aws` and `~/.ssh`
stores by name only, and so did every release from v0.17.2 up to the last 0.17
release for an agent's settings folder and hook settings files (they were not
protected before v0.17.2), so a write or a read where such a link leads was
not stopped. Update every computer where an AI agent works with komando to
v0.18.0.

### What the guard does not stop yet

As of v0.29.0 these are not stopped, and each stays on that list until a
release says it is closed:

- Program text an agent gives to an interpreter on the command line
  (`python3 -c`, `perl -e`, `node -e`), and a script an agent writes and then
  runs, are not read as a write or as a read: what such code reads is not
  checked. Only code that names komando, an agent's hook settings or the
  variable that moves an agent's settings folder, and code that reads the
  whole environment, is refused, and a line the code hands a shell written
  out as a string is read like a line. Both are lists of known spellings:
  code that puts a name or a line together while it runs is not read.
- A folder that program code (`python3 -c`, a script) moves away and puts a
  link in place of, before a `..` after it on the same line: the guard reads
  that `..` from where the folder leads when it checks the line. A folder that
  is not there yet, and one the commands that move, remove, copy or link
  (`mv`, `rm`, `cp`, `ln`, an archive, git) change, are read.
- The commands that print a stored token (`gh auth token`,
  `git credential fill`, `kubectl config view --raw` and the like).
- A recursive read aimed directly at the GitHub CLI's folder
  (`~/.config/gh`); a read of its `hosts.yml` by name is refused. A
  recursive read of the ssh folder or docker's folder is refused where it
  names the folder, and the agent's Grep tool also follows a link to it; in
  a shell line, a link to such a folder that is already there and is written
  without a slash is not followed yet.
- Command lines that go through a shell start file, through a `sudo` form the
  guard does not read (a program given by a command's output, a shell fed by
  its input), through `su` or `pkexec`, or through a word that is only put
  together while the line runs are not all stopped.
- After a directory command whose folder the guard cannot know, a recursive
  `grep` or `rg` whose folder is a variable or a command's output, a redirect
  on a compound command or inside a loop, `find ... -exec` and a file of a
  folder that runs at login written from inside that folder's parent are not
  read as the plain forms are.
- The ways to reach git's settings other than its global or system option
  written out in full, or its file option naming such a file (an abbreviated
  option, `GIT_CONFIG`, `GIT_CONFIG_GLOBAL`, `GIT_DIR`), a gh alias whose
  expansion comes from the input, and a LaunchAgents file written by
  `defaults write`.
- A start file that a shell's option names (`bash --rcfile FILE -i`) is not
  read, unless the same line writes it. `HOME` set in front of a shell is not
  noticed when an option with a value (`-o`, `+o`, `-O`) stands before `-i`
  or `-l`, nor in front of `csh` and `tcsh`, whose start files are then read
  from the other folder; the text a line gives those two is read.
- On Linux, a folder on a file system that ignores case (ext4 with casefold)
  is read in the case it is written: `~/.SSH` is not read as `~/.ssh`. On
  macOS and Windows every case is read.
- In zsh with extended globbing on in the user's start file, `#`, `~` and `^`
  in a word are not read as globs.
- `copy -r` from a server or conn without `--overwrite`, and `copy --sync`
  without `--delete`, can replace a local file whose name differs from the
  source's only by case or accent spelling on macOS and Windows (the
  [changelog](../../CHANGELOG.md) lists it under Known issues).

### What the guard cannot do on Windows

On Windows the hook line runs komando's guard through Windows PowerShell, and refuses the call when the guard cannot run, as `/bin/sh` does on macOS and Linux. `komando doctor` says when a hook still uses the older line; `komando agent skill install` replaces it. The hook needs Windows PowerShell: when PowerShell cannot start at all, the hook cannot refuse. Where PowerShell runs in ConstrainedLanguage mode (AppLocker, WDAC), the hook refuses every call. On every system, an agent applies its own time limit to a hook, and some agents go on when a hook takes longer than that limit. An AI agent there can still do two things it cannot do on macOS and Linux:

| What an agent can do on Windows | Why | What to do |
|---|---|---|
| Change the komando program when other users of the computer may write to it | `komando doctor` cannot read Unix modes on Windows, so it gives no warning | keep komando in a folder only you can change |
| Write where a protected folder leads when that folder is a junction | the guard follows symbolic links as on macOS and Linux, but not a junction: the hook checks a path through a junction by its name only, and komando's own writers refuse a write into a protected folder a junction leads to only when that folder exists (by the folder's identity) | make such a folder a symbolic link, not a junction |

The guard refuses an agent's change to its hook files and to komando also when the path is written with `\`, as in PowerShell and cmd (`Remove-Item C:\Users\me\.claude\settings.json`, `Remove-Item C:\tools\komando.exe`). Like on every system it reads the command line only: a script file the agent wrote, or an encoded PowerShell command (`-EncodedCommand`), is not read.

### An agent on Windows and komando inside WSL

The guard hooks live in the home where `komando agent skill install` ran. When komando is installed only inside WSL, an AI agent that runs on Windows and calls it through `wsl.exe` runs without komando's guard. `komando doctor` inside WSL says so. Install the Windows build and run `komando agent skill install` there, or run the agent inside WSL.

### The approval window in Indonesian

The approval window speaks English or Indonesian. `komando config set approval_language id` picks Indonesian, `en` English. The default, `auto`, picks Indonesian when your system language is Indonesian: on Windows the display language; on macOS and Linux `LC_ALL`, `LC_MESSAGES` or `LANG` (the first that is set), and on a Mac where none is set, the first of your preferred languages. The setting changes only the words; what the window asks and allows stays the same, so it needs no yes.

| English | Indonesian |
|---|---|
| komando needs your OK | komando minta persetujuan Anda |
| Change web-1 / Run a command on web-1 / Run a query on web-1 | Ubah web-1 / Jalankan perintah di web-1 / Jalankan query di web-1 |
| Asked by Claude Code | Diminta oleh Claude Code |
| Targets: / Status: Protected | Target: / Status: Dilindungi |
| Risk: Deletes a system folder recursively (rm -rf) | Risiko: Menghapus folder sistem secara rekursif (rm -rf) |
| Skips: / Options: / Command: / Script: | Pengecekan dilewati: / Opsi: / Perintah: / Skrip: |
| Deny / Allow once | Tolak / Izinkan sekali |
| komando: allow web-1 (the Touch ID prompt) | komando: izinkan web-1 |

The command, the script, server names and the agent's name are never translated. A rule you added yourself keeps your words. When a built-in rule's English reason changes, the window shows the new English reason until its Indonesian words are written again, so a translation never says less than the rule.

### Compared with Teleport's per-session MFA

Teleport can ask for a second factor when a person starts a session
([per-session MFA](https://goteleport.com/docs/zero-trust-access/authentication/per-session-mfa/),
read on 2027-01-02). It and komando's approval window answer different
questions, and you can use both.

| | Teleport per-session MFA | komando's approval window |
|---|---|---|
| Asks when | a new connection starts: one `tsh ssh` call, each `kubectl` command, a `tsh db connect` | an AI agent adds `--yes`, `--allow-dangerous` or `--reveal` to a command |
| Protects against | a stolen Teleport certificate on disk | a risky command from an agent that works through komando |
| The person proves who they are with | a WebAuthn device or a check by the identity provider; a one-time code is not accepted | Touch ID, an Apple Watch or the login password on macOS; the approval code (a one-time code) on Linux and BSD; on Windows a click, and the approval code where it is set up |
| Where it holds | on the Teleport cluster, by role or for the whole cluster (`require_session_mfa`) | on the computer komando runs on; a program that runs freely as you can go around it ([Limits](#limits)) |

komando's window shows the whole command and why it was stopped. It is not a
login check: a command that needs none of those flags opens no window.

## Add your own rules

```bash
komando policy create 'terraform\s+destroy'           # a Go regular expression; prints its id
komando policy list                                  # built-in rules and your deny rules, with ids
komando policy remove 'terraform\s+destroy'              # remove it again
komando policy remove custom-1a2b3c4d                    # or remove it by its id
komando policy check 'terraform destroy'             # exit 6 when it would be blocked
komando policy check --conn-kind postgres 'delete from users'   # rate SQL, Redis or MongoDB instead
```

A rule matches the command the way the shell reads it, so quotes and
backslashes inside a word (`r\m`, `/e""tc`) do not hide it. A custom
pattern that is not a valid regular expression blocks every command until
you fix or remove it; `komando doctor` and `policy list` name it.

Built-in rules cannot be removed, but a person can switch one off (below).
A custom rule's id (`custom-` and eight
letters and digits) is made from its pattern, so it stays the same when
another rule is removed. A pattern that matches empty text (`.*`) is
refused: it would block every command. Removing a rule turns a check off,
so komando asks first (a script adds `--yes`).

## Switch a rule off

```bash
komando policy show docker-prune                                # what it stops and where it is off
komando policy edit docker-prune --off --add-server build1        # off on one server
komando policy edit pkg-remove-essential --off --add-group lab  # off on the servers of a group, as it is now
komando policy edit docker-prune --rm-server build1               # on again on that server
komando policy edit docker-prune --off=false                    # on again everywhere
```

Any rule can be switched off, a built-in rule or one of yours. With
`--add-server` or `--add-group` the rule is off only on those servers: a
command that also runs on another server is still stopped. A group counts
as the servers in it when you switch the rule off; a server added to the
group later is still checked. A server you remove drops out of the switch.
`--off` without `--add-server` and `--add-group` switches the rule off on
every server.

Switching a rule off turns a check off, so komando asks first, naming the
rule, the servers and what it will no longer stop. An AI agent may ask for
it: the approval window opens on your screen, and the agent cannot answer
it. A rule that keeps the others working is stricter: you type the rule's
name at a terminal, even with `--yes`; with no terminal it is refused, and
an AI agent's request for one is refused with the command for you to run
yourself (`NEEDS_PERSON`). Those rules are the evasion detectors
(`check-failed`, `decode-run`, `base64-pipe-sh`, `curl-pipe-sh`, and on
Windows `win-encoded`, `win-decode-run`, `win-download-run`), the rules for
the root folder, devices and disks (`rm-root`, `rm-cd-root`,
`find-delete-root`, `rm-system-dir`, `chmod-root`, `chown-root`, `mkfs`,
`dd-device`, `redirect-device`, `wipefs`, `win-rm-root`, `win-format`,
`win-registry-hive`, `win-backups`), the authentication files
(`passwd-files`, `passwd-files-write`), a container given the server
(`docker-host`), and the ways in (`sshd-stop`, `win-remote-access`,
`firewall-drop-all`). Switching a rule on again (`--off=false`, `--rm-server`,
`--rm-group`) asks nothing.

A rule that is off is never silent: `policy list` and `policy show` show
where it is off, `policy check` names it, `komando doctor` warns for every
rule that is off (the rules above first), and the audit log keeps every
switch as `policy.edit` with the servers before and after.

`policy check` exits 6 when the command would be blocked, so it works in an
`if`. `--conn-kind` rates a statement for a conn kind instead: `postgres`,
`mysql`, `sqlserver`, `oracle`, `clickhouse`, `snowflake`, `bigquery`,
`sqlite`, `redis`, `memcached` or `mongodb` (a command document as JSON).
It exits 6 too when the statement is destructive, which `database KIND query` and
`cache redis raw` refuse without `--allow-dangerous`.

## Personal data

Customer data in production should not end up in an AI model. On protected
servers and conns, an AI agent sees personal data hidden in what it reads
from them: `database KIND query` rows (also with `-o csv`), `cache redis raw`,
`storage s3 object read`, `exec`, the `logs` snippet and the other commands that show
data from a server or resource. komando's own inventory (server addresses,
conn URLs) is never hidden.

| Shown as | What komando looks for |
|----------|------------------------|
| `[hidden: email]` | an email address (not `git@...` or `noreply@...`) |
| `[hidden: phone]` | a phone number in international form: `+`, the country code, 8 to 15 digits |
| `[hidden: card]` | a payment card number: a card network's first digits, its length, and a valid check digit |
| `[hidden: iban]` | an IBAN with valid check digits |
| `[hidden: column]` | any value in a database column you name (below) |

```bash
komando config set mask_personal all             # on every server and conn
komando database postgres edit staging-db --option mask_personal=on   # on this conn, whatever the setting
komando database postgres edit prod-db --option 'mask_columns=name address birth_date'
komando config set mask_personal protected       # back to the default (komando asks first)
```

- The `mask_personal` setting is `protected` (the default), `all`, or
  `off`. Showing agents more (`all` to `protected`, or `off`) turns a
  check off, so komando asks first; a script adds `--yes`.
- A conn that hides personal data (`mask_personal=on`, `mask_columns`, or
  another conn to the same database that does) hides it on its servers
  too: the servers on its `--via` path and the server its URL names. What
  an agent reads there (`exec` output, `copy`) shows personal
  data hidden, whatever the setting.
- Names and street addresses have no shape komando can find, so name the
  columns that hold them in `mask_columns`, split by spaces. Setting it
  also turns personal data hiding on for that conn.
- A query that names a hidden column could rename it (`name AS customer`),
  compute from it (`upper(name)`) or ask about it (`WHERE name LIKE 'A%'`),
  and komando cannot tell which results come from it. So an AI agent's
  `database KIND query` that names one anywhere stops with `REVEAL_NEEDS_PERSON` (exit 6): a person
  allows it with `--reveal`.
  `SELECT *` shows the column as `[hidden: column]` beside the others. On
  MongoDB the names are fields, hidden at any depth, and a command that
  names one stops the same way.
- This stops ordinary queries, not a database that builds the name while
  it runs (whole-row values, dynamic SQL, a view that renames the column).
  For a column an agent must never read, give the conn's database user no
  right to read it.
- The same data is not handed over another way. For an AI agent, where
  personal data is hidden: `copy` saves files with it
  hidden; `database KIND backup` stops with `NEEDS_PERSON` (a dump
  cannot be masked; a person runs it in their own terminal). A value that is not text is shown as base64; when it
  holds a secret or personal data, the whole value reads `[hidden]`.
- A file komando cannot show with personal data hidden stops an AI
  agent's `copy` or `cluster cp` with `SENSITIVE_FILE`:
  a binary file whose text holds a secret or personal data, a binary file
  over 256 KiB (too large to check), and any file over 16 MiB. A person
  allows it with `--reveal`.
- The hiding follows the database, not the conn's name: a second conn to
  the same database (same server address and database name) hides as
  much. A conn to the same server under another address (a host name for
  an IP, a tunnel's `localhost` port) is not recognised as the same, nor a
  SQLite file under another path (`~/app.db` and its full path, a link, other
  upper and lower case on macOS). On PostgreSQL the hiding is per database;
  on MySQL, SQL Server, ClickHouse, MongoDB and the others, whose conns read
  every database of the server, it covers the whole server.
- Taking a column out of `mask_columns`, turning `mask_personal` off, or
  replacing (`database KIND add --overwrite`, `import --overwrite`) or removing
  such a conn shows agents more: an AI agent needs a person's yes for it
  (`SAFETY_SETTING`), as for the setting. `mask_columns` takes column
  names without the table, and the options are written in lower case.
- A person decides when an agent sees the real values: with `--reveal`,
  which a person allows in the approval window, the agent sees them for
  that one command.
- A masked value is not written back: a `database KIND query --write`,
  a `cache redis raw --write`, a `copy` and an `exec` script or
  `--stdin-file` that still holds `[hidden: ...]` stops with `HIDDEN_VALUE`.
  The words typed after `--` on `exec` are not read for it.

## History

Every action is in the audit log: time, who ran it, which AI agent asked,
whether a person allowed it, the targets and the command. A command is
stored in three fields, and its syslog copy and an AI agent's or a
script's JSON hold the same:

| Field | What it holds |
|---|---|
| `remote` (JSON: `command`) | The command's text. Anything that looks like a secret is hidden (`TOKEN=VALUE`, `"password": "VALUE"`, a URL's password, the value after a secret's option, and the password word of the programs komando knows: a list of known programs, best effort, such as `mysql -pVALUE`, `docker login -p` or `echo PASSWORD \| sudo -S`), and where komando cannot be sure where a value ends it hides more: to the end of the word, or the whole command. `[hidden]` stands for a value, `[hidden: a script of N bytes]` for a script whose commands are hidden. This is a best effort: a secret komando does not recognise, such as a password given as a plain word, stays (see [Limits](#limits)). |
| `remote_commands` (JSON: `commands`) | The names of the programs that ran, as the safety checks read the command, also inside `sh -c` and `$( )` (best effort). A name that looks like a secret, or that komando found inside a hidden value, is `?`; a last `?` means komando could not read all of it. |
| `remote_sha256` (JSON: `command_sha256`) | The SHA-256 of the command exactly as the server's shell got it, before komando's own `--env`, `--dir` and `--sudo`; for a command run without a shell (`cluster kubernetes exec`, `credential run`), of its words quoted for sh. With the original, a person can show what ran, and two runs of the same command can be matched. It is left out when the text hid anything: beside the hidden text, the hash would let a reader try guesses for the hidden value. A short command can be found from its hash; its names are stored anyway. |

The person who approves a command still sees it whole. Every change to
the inventory and to safety settings is there too: servers, conns, groups,
keys, secrets (names only), `config set` (old and new value) and
`policy create`, `policy remove` and `policy edit`.

Each record names the command that ran (`command`, its ID) and its place
in the safety tables (`safety_key`: type, area, verb). A record of
something that happened inside a command adds its name (`event`) from one
closed list: `host.key-pinned`, `secret.set` (a password typed with
`--ask-password`), `login.host`, `test.end`, `export.sealed`,
`doctor.accept-old-copy`, `doctor.reseal-meta`, `doctor.credential-rename`,
`doctor.end-old-jobs`, `doctor.remove-old-copies`, `proxy.refused` (a
route's proxy refused a client: the route and the code, never the destination), `upload`, `download`,
`sync`, `delete`. `audit list --command` finds a record by the start of its
command or event, or by an ID with the same safety key: the IDs of
v0.17 still find the records written then, and those of now.
Records already written are never changed.

```bash
komando audit list -o text                 # one line per entry, newest 50
komando audit list -n 0                    # all entries
komando audit list --failed                # only failed or blocked actions
komando audit list --target @web           # only these servers or conns
komando audit list --command exec          # only one command family
komando audit list --since 2h              # everything in the last two hours
komando audit list --since yesterday --until today   # all of yesterday
komando audit check                  # check the chain
```

Each record carries the hash of the one before, so `komando audit check`
(and `komando doctor`) notice a record that was edited, added or removed
outside komando. If the audit log cannot be written, komando refuses to run
(`AUDIT_UNAVAILABLE`). Set `KOMANDO_ACTOR` to choose the name recorded for
you or your agent. An agent's environment can set that name to anything, so
its records keep the agent itself (`agent`) and your computer account, read
from the system (`os_user`), and mark the name as the one it claims
(`actor_claimed`); `komando audit list -o text` shows it as
`Claude Code (as claude)`. A command that sends a script or content records its full SHA-256
(`body_sha256`), so you can match the 16 hex characters the approval
window showed to the exact file. What the hash covers:

| Command | `body_sha256` is the SHA-256 of |
|---|---|
| `host ssh exec --script`, `--stdin-file`, `database KIND query --file`, `queue PROVIDER message create` | the file as sent |
| `snippet exec` | the filled-in command, with no newline added |
| `copy` of one file to a server | the bytes as they are sent, for every caller. If an agent's window showed other bytes (the file changed after you saw it), the upload stops with `FILE_CHANGED` before the file on the server is touched, and the stop is in the audit log |
| `copy` of a folder to a server | the list the window shows: each file's name, size and SHA-256, one per line |
| `database KIND restore` | the bytes the restore reads (a `.gz` unpacked), taken in the same read that seals the file, for every caller. The restore reads a private copy that matched the seal whole, so a `FILE_CHANGED` leaves nothing behind: the database is untouched and the copy is removed. Each part of the copy is checked again as the restore reads it: another program that writes into the copy stops the restore at that part, before any changed byte is sent |
| `cluster kubernetes raw -f`, `--from-file` | all the files joined, in the order given; each file is read once, so the window and the cluster get the same bytes | To keep SQL text out of the history, see
`audit_sql` in [Settings](settings.md#settings).

## A key that runs komando and nothing else

To reach komando on this computer from another device (another computer, or
the Komando app on your phone when it is released), give that device's SSH key only komando:
`komando ssh-gate line` prints the line for `~/.ssh/authorized_keys`.

```bash
komando ssh-gate line --name phone ~/phone.pub                  # may read and change
komando ssh-gate line --name phone-read --read-only ~/phone.pub  # only reads, no network
komando ssh-gate line --name phone-net --read-only --network ~/phone.pub  # reads, network checks too
komando ssh-gate line --name ops --shell-access ~/ops.pub       # may change, and open a shell on a server
```

The key asks `komando ssh-gate status` which it is: ssh-gate answers it
itself, with the key's name, `read_only`, `network` and `shell_access`.

The line starts with `restrict,command="/full/path/komando ssh-gate --name
phone"`. Add it to `~/.ssh/authorized_keys` of the account komando runs as,
instead of the key's plain line. `restrict` turns off port, agent and X11
forwarding and the terminal (OpenSSH 7.2 or later). A `--shell-access`
line starts with `restrict,pty,`: `pty` gives the terminal back, for the
shell only (see **Shell keys** below). For that key, sshd then runs
`komando ssh-gate` whatever the key asks for, and:

| Seatbelt | What it does |
|----------|--------------|
| **Only komando** | The key's command must be one komando command (`ssh HOST komando list -o json`), with at most `KOMANDO_AGENT=NAME` before it. ssh-gate splits it into words like a shell, but runs no shell and expands nothing: an unquoted `;`, `\|`, `&`, `>`, `<`, `$`, backquote or line break is refused, and so is `$` or a backquote inside double quotes (`SSH_GATE_SYNTAX`); put such an argument in single quotes. Any other program, a login shell, `scp` or `sftp` is refused too (`SSH_GATE_REFUSED`). ssh-gate is for keys that sshd starts it for: started by an AI agent on this computer, it runs nothing (`SSH_GATE_REFUSED`); the agent runs komando directly, under its own rules. |
| **komando treats it as an AI agent** | Secret values stay `[hidden]`. `--reveal` and `--allow-dangerous` are refused, and so are commands for a person at a terminal (`host ssh shell`, `database KIND shell`, `cluster kubernetes shell`, `config vault passphrase`, `login aws`, `config approval-code`); a `--shell-access` key may open `komando host ssh shell SERVER` (see **Shell keys**). `--yes` on a protected target needs a person on this computer, which the key is not: change protected servers here. No approval window opens for a key. |
| **Nothing written here** | Every key, read-only or not, runs commands on servers, never one that writes on this computer: a file it saved here could be `~/.ssh/authorized_keys` or a shell startup file. So `copy` to a folder here (except `copy TARGET:PATH -`, which streams to the key's own output and is a read, allowed for a read-only key too), `database KIND backup` and `export --to` are refused, and so is any change to komando's own setup: servers, conns, VPNs, groups, settings, policy rules, secrets, keys, snippets, `agent skill install`, `import`, `host ssh trust`, `host ssh tunnel start` and `stop`, and `update` (`SSH_GATE_REFUSED`). Change those here, as a person. Every key, read-only too, is also refused every command, reads included, on a target that is this computer: a sqlite conn, which is a file here (`VACUUM INTO`, `ATTACH` and `database KIND restore` write any file), and a server, conn or cluster at `localhost`, a `127.x` or `::1` address, one of this computer's own addresses (its LAN IP), any link-local address (`169.254.0.0/16`, `fe80::/10`) or address written with a zone (`%en0`), a cloud metadata address (`169.254.169.254`, `fd00:ec2::254` and the like: it hands out the machine's own credentials), a multicast or broadcast address, or this computer's name. Through such a target `host ssh exec` would be a shell here (`--read-only` is a filter, not a sandbox), `copy` would read any file here, a private key too, and Postgres `COPY TO PROGRAM` or `pg_read_file`, Redis `CONFIG SET dir` and a Kubernetes `hostPath` volume run programs or read and write files here. For a conn every host in its URL counts, a list (`a,b`), Postgres `?host=` and `?hostaddr=`, and a socket path. `cluster kubernetes raw -- cp POD:PATH DST` and `credential key install --set-default` are refused too. A target the gate cannot find, or whose name komando cannot look up from this computer, is refused, for a read as for a change; so is a name that resolves to any address of this computer (`ip6-localhost`, a public name that points at 127.0.0.1). The key's run looks the name up once and connects only to the addresses it judged, so DNS cannot answer the check one address and the connection another, and an address a server hands back (a Kafka listener, a Mongo member, a Redis redirect, an FTP data port) is judged the same way. A change komando adds later is refused until it is known to act on servers only. No key makes komando read a file here either: `host ssh exec` with `--script FILE` or `--stdin-file FILE`, `database KIND query --file`, `database KIND restore --from` and `copy` from a path here, and `cluster kubernetes raw NAME -- apply -f`, `--from-file` or `cp` to a pod are refused (`SSH_GATE_REFUSED`): the file could be a private key, and the server's answer would hand it back. Send the content on the key's own input instead (`--script -`). |
| **Read-only keys** | With `--read-only` the key runs only commands komando counts as reads (the `kind` in `komando schema`): `host ssh exec` (also with `--script`) and `cluster kubernetes exec` need `--read-only`, `database KIND query`, `cache redis raw` and `cluster kubernetes raw` no `--write`, and a snippet must be marked read-only. `storage s3 object link` and `cluster kubernetes tunnel start` are changes (`kind: change`), since they hand out access or open a port here: a read-only key is refused them (`SSH_GATE_READ_ONLY`), a full key runs them. |
| **Read keys stay off the network** | Reaching the network is no write, but it is a way out: what a key reads could leave in a URL or a DNS name. So a `--read-only` key runs only komando's own reads of the servers and conns in your list (`status`, `database KIND query`, `cache redis raw`, `cluster kubernetes raw`, ...). It is refused `host ssh exec`, `cluster kubernetes exec` and `snippet exec`, whose programs (`curl`, `nslookup`, ...) can connect anywhere (`SSH_GATE_NETWORK_REQUIRED`). Since v0.19.0 that leaves a read key without `--network` no way to read a log: the command `logs` is gone, and the snippets `logs` and `docker-logs` run through `snippet exec`. Add `--network` to the line for a key that must read logs, or read them as a person. A read komando adds later is refused until it is known to stay on listed targets. SQL and cache commands that reach another server or a program are writes, so `database KIND query` and `cache redis raw` refuse them without `--write`: Postgres `COPY ... TO PROGRAM` and `dblink`, MySQL `INTO OUTFILE`, `LOAD DATA` and `LOAD_FILE`, SQL Server `OPENROWSET`, `OPENQUERY`, linked-server names (`lnk.db.dbo.t`) and the functions that read a file path (`\\HOST\share`), ClickHouse `url()`, `remote()` and `s3()`, Oracle `UTL_HTTP` and XML the query builds (a DTD can name a URL), BigQuery `EXTERNAL_QUERY`, MongoDB `$out` and `$merge`, Redis `MIGRATE` and `REPLICAOF`. Add `--network` to the line for a read key that may run them. |
| **Shell keys** | A line made with `--shell-access` (only for a key that may change things, not with `--read-only`) lets the key open a login shell on one server: `ssh -t HOST komando host ssh shell SERVER`, word for word, with at most `KOMANDO_AGENT=NAME` before it. sshd gives the key a terminal only when it asks for one (`ssh -t`), and ssh-gate lets no shell through without it. The server must be one in your list, named as it is written there: no `user@host`, address, group, pattern or other spelling. A protected server, a Windows server (added with `--os windows`, or over WinRM) and a server that is this computer are refused, and so are any other word or flag (`--yes`, `-o`, `--dry-run`), the `ssh` and `connect` spellings, `database KIND shell` and `cluster kubernetes shell` (`SSH_GATE_REFUSED`). Every other command gets the answer a key without `--shell-access` gets. While you have deny rules of your own (`komando policy create`), no key opens a shell on any server (`SSH_GATE_REFUSED`): komando does not see what is typed in a shell, so a shell would get past them. On every other server the gate allows, a shell key is full control of that server, as the account komando logs in with there: what is typed is outside komando's per-command policy, masking and audit. Give such a key only to a device you would give that login to. The shell ends after 30 minutes with no input and no output (`SHELL_IDLE_TIMEOUT`), and when the key's terminal changes size, the server's terminal follows. The audit record of each command such a key sends has `shell_access: true`, and each shell session has two more: one when it starts and one when it ends, with the key's name (`ssh_gate`), the server (`hosts`) and `session` (`start` or `end`). The end record adds `duration_ms`, why it ended (`end`: `exit`, `idle`, `hangup` when the key's connection closed, `lost` when the server's broke, or `error` when the shell never opened) and, after `exit`, the shell's `exit_code`. ssh-gate opens the shell in its own process, after its checks; `komando host ssh shell` run any other way still needs a person at a terminal. If that process is killed, there is no end record; the start record still shows the session. |
| **Every command in the history** | Each command a key runs or is refused is in `komando audit list`: the key's name (`ssh_gate`), what it sent (`ssh_command`, secret-looking values hidden), the address it came from (`client`) and, when refused, why. What the command then changes is recorded as from `ssh-gate key NAME`. This record is written even when the `audit` setting is off; when it cannot be written, nothing runs. In `komando audit list` text, line breaks and terminal escapes in what a key sent show as `\n` and `\x1b`, so a key cannot add or hide rows. |

Give each device its own key and name, so `komando audit list` tells them apart
and you can remove one line to lock one device out. The key reaches komando
as the account it logs in to: use that account for komando only, or one
with only the permissions komando needs.

## A phone's key on a server (server mode)

The lines above are for a key on the komando computer. A phone (the iPhone
app) logs in to a server itself, as a named user there, and runs komando on
that server through the same gate in server mode (`ssh-gate --here`). A
person installs its key from the komando computer:

```bash
komando credential key install web1 --user anna --public-key-file komando-phone-anna.pub
komando credential key install web1 --user anna --public-key-file komando-phone-anna.pub --from-address 10.0.0.0/8
```

The line it writes in `anna`'s `~/.ssh/authorized_keys` on `web1` is always:

```
restrict,command="/usr/local/bin/komando ssh-gate --here --name komando-phone-anna"[,from="10.0.0.0/8"] ecdsa-sha2-nistp256 AAAA... komando-phone-anna
```

No flag writes a phone's key without the gate. Only a person at a terminal
runs this form (`NEEDS_PERSON` for an AI agent or a script; the gate on the
komando computer refuses it for every key).

| Check before the line is written | Refused with |
|----------------------------------|--------------|
| The file holds exactly one public key line, no options, no private key; its comment names the key (`komando-phone-DEVICE`, 1 to 64 letters, digits, dots, dashes or underscores) | `KEY_INVALID` |
| `--user` is a plain user name, the user exists on the server and its uid (read with `id`, not by name) is not 0 | `USAGE`, `KEY_USER_INVALID` |
| `--from-address` holds only addresses, networks and host patterns, so nothing can end the quoted `from=""` | `USAGE` |
| komando is installed on the server; the line names its real path (symlinks resolved), with no character that needs quoting | `KOMANDO_MISSING`, `GATE_BINARY_INVALID` |
| That komando is one the user cannot replace: owned by root, not group or world writable, and every folder above it the same, outside the user's home | `GATE_BINARY_INVALID` |
| The folders of the PATH the gate gives its commands (`/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`) are owned by root and not group or world writable: a program the user put there would run at the gate's next command | `GATE_BINARY_INVALID` |
| That komando has the server mode | `GATE_UNSUPPORTED` |
| The key has no other line in `authorized_keys` or `authorized_keys2` (sshd uses the first line that matches) | `KEY_LINE_CONFLICT` |

komando writes the line as that user (`sudo -n -u USER` when it logs in as
another one, never as root), never through a symlink, and adds a line break
first when the file lacks one. The output and the audit record carry the
key's SHA256 fingerprint; the inventory does not keep it yet.

`from=` matches the address the server sees the phone connect from. A host
name or pattern there matches only when the server's sshd has `UseDNS yes`,
which is not its default: with `UseDNS no` it never matches, so give
addresses or networks.

Through such a key the gate runs komando on that server only:

| Rule | What the gate does |
|------|--------------------|
| **The gate protects itself** (a) | No command through the key writes, moves, removes or changes the mode of: the gate's own program; `~/.ssh` and in it `authorized_keys`, `authorized_keys2`, `config`, `rc`, `environment`; the shell start files `.profile`, `.bash_profile`, `.bash_login`, `.bashrc`, `.bash_logout`, `.zshenv`, `.zprofile`, `.zshrc`, `.zlogin`, `.zlogout`, `.shrc`, `.kshrc`, `.mkshrc`, `.cshrc`, `.tcshrc`, `.login`, `.logout`, `.xprofile`, `.xsession`, `.xsessionrc`, `.xinitrc`, `.pam_environment` and the folders `.config/fish`, `.config/environment.d`, `.config/systemd`, `.config/autostart`; the AI agents' folders where komando's guard lives (`.claude`, `.codex`, `.cursor`, `.gemini`, `.agents`); komando's own folder (settings, rules, audit). Each is checked as named and as its symlinks resolve, a folder that holds one counts (a rename moves what is in it), and a file with other names (a hardlink) is refused. `SSH_GATE_REFUSED` naming the path, even for a command the key could otherwise run. |
| **Its program cannot be swapped** (b) | `credential key install --public-key-file` checks it before it writes the line (above). |
| **The command is data** (c) | The command the phone sends is split into words without a shell and nothing is expanded, as on the komando computer. An empty command (a plain login) is refused: no shell opens. `KOMANDO_AGENT=NAME` before komando is refused for this key: the audit log names it by its line alone. |
| **Few commands** (d) | Only `ssh-gate status` and `version`. Up to v0.18.2 the list also named the file reads, the logs and the packages, which the server mode never ran; since v0.19.0 the commands `fs`, `logs` and `pkg` are gone, and the snippets `logs`, `docker-logs` and the package snippets run through `snippet exec`, which it is refused. `host ssh exec`, `snippet exec`, `credential run`, the `raw` commands of clusters and caches, and every other command that runs a program of your choosing is a shell on that server and refused. A command komando adds later is refused until someone decides it belongs on a phone. |
| **The history** (e) | Every command, run or refused, is in komando's audit log on the server with the key's name and `here`, and a copy goes to the server's system log (auth facility). |
| **Not as root** (f) | When the gate runs as root (uid 0), it refuses every command, `ssh-gate status` too, whatever the line says: a phone's line in root's `authorized_keys` runs nothing. |

`komando ssh-gate status -o json` answers `gate`, `name`, `read_only`,
`shell_access` and `here` for the key: the phone checks them after pairing.

Until komando can act on its own server without SSH (the local transport,
a later release) the server mode answers `ssh-gate status` and refuses
every other command, including the ones its rules allow.

Honest limits. The gate is a filter, not a sandbox: a command it lets
through runs with the user's rights, so pair an account without `sudo`
where you can. A stolen phone's key can ask for what rule d allows: the
gate's status and komando's version. What the gate keeps from it: a
terminal, tunnels and forwarding (the line's `restrict`), and the gate's
own files. A release that lets the server mode run more commands says
here which, and what the gate keeps from them.

komando's audit log on the server is in the paired user's home, inside
komando's store, and that user owns it: `komando audit check` shows a
change but does not stop one, and `chattr +a` cannot lock a store that is
rewritten in place. The system log copy is the one the user cannot
change; `credential key install --public-key-file` says when the server has no system
log. A path is checked when the command arrives; another program of
the same user could change a link between that check and the command.

## Limits

komando reaches the network only where you send it, and for one thing of
its own: at most once a day it asks GitHub for the newest release's tag,
sending nothing but komando's version, so `komando` alone can say when a
newer release is out. It asks when a person runs `komando` alone or
`komando version` at a terminal, or when an app that sets
`KOMANDO_UPDATE_CHECK=1` runs `komando version`. It never downloads or runs
anything for that, never asks for an AI agent, in CI or as root, and
`komando config set update_notice off` stops it ([Install](install.md#when-a-newer-release-is-out)).

The vault is sealed on disk; with its key in the keychain or behind a
passphrase, a copy of komando's folder does not open it. It is not sealed
against a program that runs as your own user, an AI agent's shell among
them: such a program can read the vault's key on every platform.
[Settings and files](settings.md#limits) says who can read it, what
komando does about it, and what you can do.

An AI agent runs as your own user on your computer. The approval window,
the masking and the guard stop mistakes and prompt injection (a web page or
a file telling the agent to leak something). They do not stop a program
that deliberately hides what it is or edits the guard away: nothing that
runs as you can. The guard reads each shell line as text before it runs. It
stops the line from writing a protected path (komando's data, private keys,
other tools' secret folders, the agents' hook settings, the komando program) that the
line names, or computes in a way the guard can follow: text on the line, a
variable the line sets, the environment, the shell's own numbers, and
`mktemp` and `date` run as the system programs. A part of a written name it
cannot know before the line runs can hold `/` and `..`, so the guard judges
the end of the name after that part: a name that ends in it is refused
(`> "$f"` after `read f`, `/tmp/$name` too), and so is an ending that a
protected file has (`"$dir/settings.json"`, `/tmp/$name.json`); a fixed
ending that none has stays allowed (`"$dir/out.txt"`, `/tmp/out-$name.log`).
Removing, moving or changing the mode or owner of a whole folder (`rm -r`,
`mv`, `trash`, `chmod -R`, `chown -R`, `chgrp -R`, `find -delete`) is refused when
the folder is or holds a protected path, also through `..`, `$HOME`, a brace
list of up to 64 names (a longer one is refused) or a glob as it matches
when the guard checks the line. A folder named with a part the guard cannot
know is refused when the rest of its name, or a name its brace list gives,
can end the path of such a folder (`"$d/src"` when the project is in `src`,
and `"$d"/{src,x}`); another rest stays allowed (`"$d/build"`). The agent's own settings folders are the home folder's and
those of the project it works in; another clone or worktree that holds its
own is not refused. `chmod` or `chown` of such a folder without `-R`
changes the folder alone and is not refused; `rmdir` removes only an empty
folder.
After a directory command whose folder the guard cannot know before the
line runs (`cd "$(...)"`, `cd "$dir"` with a value it cannot read, `popd`,
and `cd` to a path with `..` after a link, which the shell reads as written
and the system from where the link leads), the commands after it run in a folder that may be the home folder, `~/.ssh`
or another tool's secret folder. A relative name a command there reads is refused
when one of its parts is a protected name, also a bare one (`cat config`,
`grep -e . config`, `cat < config`); `config` counts only as the last part,
so `src/config/app.go` stays allowed. A recursive `grep` or `rg` that names
no folder reads all of that folder and is refused too (`rg foo -` reads a
pipe). A relative name written there is refused for the same names and for
a file that runs at the next login or ssh session (`.zshenv`, `.bashrc`,
`.gitconfig`, `authorized_keys`, `~/.ssh/rc`). Name such a file by its full
path. The guard knows by name the programs that read the files they are
given (`cat`, `grep`, `sed`, `jq`, `tar` and more); another program that
reads a bare name in that folder is outside it.
The guard reads a glob with the shell's default options, and a range such
as `[a-z]` in character-code order, as zsh, bash 5 and macOS do. A glob
option set in the shell's startup files (`dotglob`, `GLOB_DOTS`,
`EXTENDED_GLOB`, `nocaseglob`) is outside it, and so is bash 4 with a
Linux C library older than glibc 2.28, which reads a range in the
language's sort order.
The guard reads the text of a line and does not run it, so it judges the
line as written. A value held in a variable and a file that the line
writes and then runs are read as written: the guard does not follow them to
what they would run. A variable that holds a command's output is read with
the words the command prints where the guard can tell them (`echo`,
`printf`, `ls`, `realpath`, `readlink`, `dirname`, also behind `command`
or `builtin`, by their path, or in a function the line defines), and so is
a variable `printf -v` sets, or `read`, `mapfile` or `readarray` set from
text the line writes: a here-string, a here-document, or such a printer
whose output a plain `|` pipe gives to `read`, to a `while` loop, a brace
group or a subshell that starts with it. Such a variable is read where the
line uses it as `$NAME`, `${NAME}`, the whole array or one element, and a
part of such an array whose name follows `${` or `$` directly is refused (a
slice, another operator after the subscript, zsh's range); a variable's
words among a program's arguments are read as that program gets them. A variable that gets its value any other way (another
command's output, a file, a process substitution, a function, `eval`) is
read as written. Used as the program, a value it cannot read before
the line runs, or a command's output, is refused for an AI agent; a
language's own lookup on a line by itself (`"$(command -v python3)" -c '…'`)
names its program.
So a line that names a file called `komando` that does not exist is
cleared only when no word of it holds a variable, a glob or a `{a,b}`
list outside single quotes (a `for` loop over plain words is the one
exception, and its variable counts only as a whole word: `$n`, `${n}`
or `"$n"`, not `down$n`) and no command sets a variable (`printf -v`, `read`,
`mapfile`): write the words out in full. A name inside `${...}` or
backticks counts as named on the line. A repository given to `gh` with
`-R` (or its long form), written out as `OWNER/REPO` or `HOST/OWNER/REPO` in a
`gh` command whose group and verb are written out and that writes no
local file, names no file, so a variable on that line is read as written like any
other value (a flag it holds, as in `gh issue develop 1 $X`, is not
followed); a `gh` command that writes files (`download`, `clone`,
`checkout`, `-O`, `-D`) keeps the word a path.
komando itself sees every command it is given, so keep production marked
`--protected`, which asks a person, and give an agent `--read-only` where
it only needs to look.
The guard is not a sandbox: code run from a file, from stdin or by
another program (a script the agent wrote and runs, `python3 tool.py`) is
outside it. So is a program that leaves the agent's
process tree before it starts komando (it starts a helper that outlives its
parent, so the system adopts the helper, or it asks the system's scheduler to
run it): nothing above komando is then an agent's, and komando cannot tell it
from a script. An agent that drives Terminal through AppleScript does the same: the
command runs under Terminal, outside the agent's process tree. On macOS the Automation
permission prompt (Terminal asking whether the agent's app may control it) is the
guard there. Only a different user account or a sandbox closes that. Windows: the
environment only. So:

- give komando, and so your agent, an SSH user with only the permissions it needs;
- mark production with `komando host ssh edit NAME --protected`;
- keep the vault key in the OS keychain (move a key from `store.key` there
  with `komando config vault keychain`), so other people or backups that reach
  `~/.komando` cannot open the vault. A program running as you still can:
  see the approval window below;
- give another device's SSH key only komando, with `komando ssh-gate line`.

More limits:

- The approval window and the approval code stop an agent that works
  through komando, or one held in a sandbox that keeps it away from your
  keychain and `~/.komando`. They do not stop a program that runs freely
  as you. Such a program can read the vault key (from the keychain or from
  `store.key`), open the vault,
  and then compute approval codes and read every other secret and SSH key
  in it, so it does not need komando at all. On macOS the window asks for
  Touch ID, an Apple Watch or your login password instead of a code, so
  reading the vault does not get such a program past the window; it still
  gets every secret. A passphrase
  (`komando config vault passphrase`) keeps the key out of the keychain and off
  the disk. A program of your user can still read the passphrase from the
  environment of a process that holds it
  ([Settings and files](settings.md#limits)). The agent's own sandbox is
  the outer boundary; give the agent one.
- The dangerous-command filter catches common accidents; it is not a
  complete security boundary.
- Masking is a best effort: a secret under an unusual name, or shorter
  than the text around it, can still slip through. Values shorter than 6
  characters are not hidden.
- komando shows the whole command before you approve it, including any
  secret you typed into it. What it stores hides anything that looks like
  a secret, and hides more when it cannot be sure; the command names and
  a hash are stored beside it ([History](#history)), and this too is a
  best effort. Only the
  values of komando's own secret flags (`--env`, `--header`) and the
  password in the URL argument of an add are hidden on that line; an
  `--env` value whose name decides what runs (`BASH_ENV`, `LD_PRELOAD`) is
  shown.
- Personal data hiding is a best effort too: a phone number written
  without `+`, or personal data in an image or a binary file, is not
  found. Hide whole columns where it matters.
- ssh-gate sees only the address komando keeps for a target (and, for a
  Kubernetes conn, the conn's URL, not the server in its stored
  kubeconfig). A key cannot name a target itself: `u@HOST` or an IP that
  is not in your list is refused (`SSH_GATE_REFUSED`), because it could be
  this computer's own address. A listed server at one of this computer's
  own network addresses (its LAN IP), or one whose pinned host key is this
  computer's own SSH host key (`/etc/ssh/ssh_host_*_key.pub`: a DNS name,
  a public IP or a port forward that leads back here), is refused like
  `localhost`. What komando still cannot tell apart: a conn or cluster
  that leads back here under another name, and a server here that has no
  pinned key yet or runs its own SSH server with other keys. Through such
  a target any key, read-only too, would read files or get a shell here
  (`exec THAT-HOST --read-only -- 'nc -e /bin/sh ...'`). Do not list this
  computer in komando that way: `--read-only` does not make it safe.
- For a key's run, komando looks each name up from this computer, once,
  and connects only to the addresses it judged. So a name that resolves
  only through a VPN is refused for a key (`SSH_GATE_REFUSED`), and a
  Kubernetes conn's kubeconfig `proxy-url` is not used: the run connects
  straight, or through the conn's `--via`. A conn with `?resolve=IP` is
  judged by that IP, its name only as written. A server whose jump host
  is this computer is refused at the dial, also when the target behind
  it is elsewhere. Link-local addresses are refused for a key, and so are
  these cloud metadata addresses outside them: all of AWS's
  `fd00:ec2::/32`, `fd20:ce::254`, `fd00:c1::a9fe:a9fe`, `100.100.100.200`,
  `168.63.129.16` and `192.0.0.192`; an address written with a zone (`%en0`,
  on any address), and the IPv6 forms whose IPv4 address the gate cannot
  read (6to4, Teredo, local NAT64). A person's and an AI
  agent's runs are not changed.
- A key's run uses the login a conn has. A conn without a stored login
  (a Cloud Storage, BigQuery or Pub/Sub conn without a key, an AWS
  profile on the usual chain) uses this computer's own cloud login: the
  gcloud or AWS login here, and on a cloud machine its metadata server,
  which komando asks itself, not through the gate. Give the conn a stored
  key to keep keys off this machine's own cloud account.
- A read key without `--network` still reaches what your servers and
  databases reach by their own setup: a Postgres foreign table, a MySQL
  FEDERATED table, a ClickHouse `cluster()` or dictionary, a Snowflake
  external function or stage, a BigQuery remote function in the conn's own
  project, a Kubernetes API server's webhooks. Those go where a person set
  them up, not where the key names, but a key that can read through them
  sends its query there too. And komando reads SQL as text: a SQL Server
  network path built from pieces (`CHAR(92)+CHAR(92)+...`) and passed to a
  function komando does not list is not recognized.
- Secrets are never accepted as command arguments, because they would land
  in your shell history (`SECRET_IN_ARGS`). `komando credential password add NAME` asks
  for the value after the prompt appears; see [Secrets](secrets.md#save-one).

## Troubleshooting

At your terminal komando asks you first; an AI agent or a script adds
`--yes` (or `--allow-dangerous`) after a person agrees. The codes below are
what an agent or a script gets.

| Error | Exit | What it means | What to do |
|-------|------|---------------|------------|
| `ENCODED_SECRET_INVALID` | 2 | The script or command holds a private key. | Put the key in the vault and pass it with `komando credential run`. To search for keys, quote only `'PRIVATE KEY-----'`, not the whole BEGIN line. |
| `POLICY_BLOCKED` | 6 | The command looks destructive. | Check the command. At a terminal komando asks you to type the name of what goes; a script adds `--allow-dangerous` after a person agrees. |
| `PROTECTED_TARGET`, `PROTECTED_TARGET` | 6 | A change to something protected. | At a terminal komando asks `[y/N]`; a script adds `--yes` (an AI agent's `--yes` opens the approval window). Commands that only look can add `--read-only`. |
| `SAFETY_SETTING` | 6 | A change that turns a seatbelt off. | At a terminal komando asks `[y/N]`; a script adds `--yes` (an AI agent's `--yes` opens the approval window). |
| `SECRET_DESTINATION` | 6 | An agent asked to send a secret somewhere new (see [above](#seatbelts-for-ai-agents)). | Tell the user which secret goes where; once they agree, add `--yes`. |
| `OPEN_BIND` | 6 | A tunnel would listen on an address other machines can reach. | Keep the default 127.0.0.1, or add `--yes` after a person agrees. |
| `CONFIRM_REQUIRED` | 6 | A change that touches many entries (deleting a group). | Check them first, then add `--yes` after a person agrees. |
| `WRITE_REQUIRES_FLAG` | 6 | The query or command changes data. | Try `--write --dry-run`, then `--write`. |
| `READ_ONLY_VIOLATION` | 6 | `--read-only` was given, but komando does not know the command only reads: it changes something, or it is a program, option or subcommand komando has not heard of. | Use a read command under `host ssh exec --read-only`, or drop `--read-only`; a person may confirm with `--yes`. |
| `DB_BYTES_LIMIT` | 6 | A BigQuery query would read more bytes than `--max-bytes` allows, so it did not run. | Select fewer columns or filter more; raise `--max-bytes` only if the person agrees to the cost. |
| `SQL_SAFE_SETTINGS_REQUIRED` | 6 | The ClickHouse user reads queries in another dialect, so komando cannot check them. | Use a user whose settings keep `dialect = 'clickhouse'`. |
| `UNSAFE_BACKUP` | 6 | The backup file holds a client command, not SQL, that could run programs where the restore runs. | Remove that line if the dump is not trusted. |
| `SENSITIVE_FILE` | 6 | An agent tried to copy a secret file here, or to have komando read one here. | Read it with `host ssh exec TARGET --read-only -- cat PATH` (values hidden); a person may allow `--reveal` for a project file. |
| `REVEAL_NEEDS_TERMINAL` | 6 | komando shows secret values only to a person. | Ask the person to run the command in their own terminal. |
| `REVEAL_NEEDS_PERSON` | 6 | An AI agent asked for `--reveal`, or its query names a column hidden from it (`mask_columns`). | Run it without `--dry-run`: komando asks the person in a window on their screen. |
| `NEEDS_PERSON` | 6 | Only a person can do this: `credential password add` for an agent, `config vault keychain`, `config vault passphrase`, `doctor --accept-old-copy`, `doctor --reseal-meta`, `doctor --credential-duplicates`, `login aws`, setting up `config approval-code`, replacing a pinned host key with `host ssh trust --reset`. | Ask them to run it in their own terminal. A `--dry-run` still shows the plan. |
| `STORE_OLD_COPY` | 6 | An older copy of `store.db` was put back. | No flag clears it. If you restored it on purpose, run `komando doctor --accept-old-copy` in your own terminal (see [Settings](settings.md#where-komando-keeps-its-data)). |
| `STORE_REPAIR_REQUIRED` | 6 | `komando doctor --remove-old-copies` found that the store does not open, or `store.db` is missing, so it kept every old copy. | Repair the store with `komando doctor` first: an old copy may be the only way back. |
| `DECLINED` | 6 | You answered no to komando's question. | Nothing was changed; run it again to be asked again. |
| `SSH_GATE_REFUSED`, `SSH_GATE_READ_ONLY`, `SSH_GATE_NETWORK_REQUIRED` | 6 | An SSH key limited by `komando ssh-gate` asked for something it may not run (see [above](#a-key-that-runs-komando-and-nothing-else)). | No flag allows it: a person runs it on the komando computer. |
| `SSH_GATE_SYNTAX` | 2 | The key's command is not one komando command. | Put an argument with `;`, `\|`, `$`, a backquote and the like in single quotes: `$` and backquotes are refused even in double quotes. |
| `SSH_GATE_PATH` | 1 | `komando ssh-gate line` cannot tell komando's full path, which the line needs. | Run it by its full path, such as `/usr/local/bin/komando ssh-gate line ...`. |
| `SHARED_FOLDER_CONFLICT` | 8 | A write as root (`--sudo`) into a folder another server user can change. | Write the file as that user instead; the hint gives the `exec --sudo-user` command. |
| `HIDDEN_VALUE` | 2 | The text holds `[hidden]` or `[credential:NAME]`. | Change only the lines you need; a person sets a secret. |
| `SECRET_IN_ARGS` | 2 | A secret value was given on the command line. | Run `komando credential password add NAME` and type it after the prompt, or use `--from-env VAR` or a pipe. |
| `HOSTKEY_MISMATCH` | 4 | The server's identity changed. | Never "fix" it blindly; see [Results and errors](output.md#troubleshooting). |
| `AUDIT_UNAVAILABLE` | 1 | The audit log cannot be written, so nothing runs. | `komando doctor` shows why. |
