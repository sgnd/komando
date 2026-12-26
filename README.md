# Komando

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)

**One safe command line for your servers, databases, caches, queues, storage, clusters and VPNs. For you and your AI agent.**

[Website](https://komando.efolusi.com) | [Docs](docs/features/README.md) | [Releases](https://github.com/sgnd/komando/releases) | macOS, Linux and Windows, on amd64 and arm64

You may use one tool for servers, another for databases, another for
storage and another for clusters. Each has its own logins, its own commands
and its own way to break things. Komando puts them behind one command that
you and an AI agent (Claude Code, Codex, Cursor, Gemini CLI, your own bot)
can both use safely:

- **One list** of everything you manage.
- **Passwords stay in an encrypted vault.** An AI agent gets no Komando command that shows them, and a value in a server's output is hidden as well as Komando can. The vault is not sealed against other programs that run as your user, an agent's shell included ([Limits](docs/features/settings.md#limits)).
- **It reads unless you say otherwise.** Dangerous commands stop, and
  production can be protected.
- **Readable text for you, JSON for an agent.**
- **A record of everything** that was done, and by whom.
- **One file to install**, with its own SSH, database and VPN clients
  built in.

## Install

On macOS or Linux, open a terminal and paste:

```bash
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/sgnd/komando/main/install.sh | sh
```

On Windows, download `komando_windows_amd64.zip` (`komando_windows_arm64.zip`
on an ARM computer) from [Releases](https://github.com/sgnd/komando/releases)
and put `komando.exe` in a folder on your `PATH`.

Check that it works:

```bash
komando version
```

Other ways to install, how to update, tab completion and how to remove
Komando: [Install, update, remove](docs/features/install.md).

## Your first five minutes

You need a server's **address** and the **user** you log in as. Komando
logs in like `ssh`: with your SSH key, a key file or a password.

### 1. See what Komando does

```bash
komando
```

At your terminal it opens a menu with six groups, each with one line of what
it is for:

<!-- A pre block, not a fenced one: TestTextNamesAreInSchema reads every fenced line as a command, and this picture is output ("what komando knows" is no command). -->
<pre>
██  ██  ██     ██   ██  ██████  ███    ███  █████  ███    ██ ██████   ██████
 ██  ██  ██    ██  ██  ██    ██ ████  ████ ██   ██ ████   ██ ██   ██ ██    ██
  ██  ██  ██   █████   ██    ██ ██ ████ ██ ███████ ██ ██  ██ ██   ██ ██    ██
 ██  ██  ██    ██  ██  ██    ██ ██  ██  ██ ██   ██ ██  ██ ██ ██   ██ ██    ██
██  ██  ██     ██   ██  ██████  ██      ██ ██   ██ ██   ████ ██████   ██████

➤ 1. Servers    Servers and clusters: add them, run commands, copy files
  2. Data       Databases, caches, queues and buckets
  3. Access     Passwords, keys, tokens, cloud logins and VPNs
  4. Check      Test connections, see what is running, read the audit log
  5. Inventory  List, group, import and export what komando knows
  6. Setup      Settings, safety rules, AI agents and updates

↑↓ | Enter open | / search | 1-6 jump | Q quit
</pre>

The arrow keys or a number move, Enter opens, `/` searches every command,
Esc goes back, and Q (or Esc on the first screen) leaves without running
anything. A command you pick asks for what it needs on one screen, shows the
line it will run, and runs it when you press Enter. Add `--help` to see the
same commands as a list. The menu is for a person at a terminal: AI agents,
scripts, pipes and CI never get it, and `komando` alone prints the list of
commands for them as before. Set `prompt_style` to `lines` to keep the
questions one line at a time (for a screen reader).

Already have servers in `~/.ssh/config`? `komando import ssh-config`
brings them in.

### 2. Add a server

```bash
komando host ssh add
```

Typed alone, it asks one question per line: a name, the address, the user,
how you log in, and whether the server is production. Enter takes the
default in brackets, `?` explains the question. Then it shows the full
command it made, and asks before it runs:

```text
$ komando host ssh add web1 ubuntu@203.0.113.10 --protected
Run it? [y/N, d = --dry-run first]: y
```

Next time you can type that line yourself. A production server is
**protected**: Komando asks you before every change there.

### 3. Test it and look around

```bash
komando test web1                 # can komando reach it and log in?
komando snippet exec facts web1   # what is this server?
komando snippet exec logs web1 --var unit=nginx   # read a service's logs
komando host ssh exec web1 -- uptime       # run any command (words for the server go after --)
```

Leave out an argument and Komando asks for it, with a numbered list of
your servers.

### 4. Give it to your AI agent

```bash
komando agent skill install
```

This teaches Claude Code, Codex, Cursor and Gemini CLI to use Komando, for
every project on this computer. Restart the agent, then ask in your own
words: *"Why is web1 slow?"* For any other agent, see [AGENTS.md](AGENTS.md).

When an agent wants to change something that needs your yes, Komando shows
you a window to allow it once. No command gives the agent your passwords, and hiding a value in what a server sends back is a best effort (see [Safety](docs/features/safety.md#limits)).

## What it can do

| Task | Commands |
|------|----------|
| See and check everything at once | `list`, `test`, `status` |
| Keep your list of servers and how to log in | `host`, `group`, `credential`, `test` |
| Bring in a Komando file or the files of other tools, or move to another computer | `import`, `export` |
| Run commands on one or many servers | `host ssh exec` (long tasks run in sessions), `host ssh shell` |
| Copy files | `copy` |
| Check health, services, users, schedules and the network | `snippet` (ready-made reads such as `facts` and `svc-status`, and your own) |
| Logs, Docker | `snippet` (the `logs`, `docker-logs` and package snippets), `host ssh exec` |
| Reach private servers | `host ssh tunnel`, `--via` |
| Reach things behind a VPN | `vpn` |
| Databases: query, back up, restore | `database` |
| Caches (Redis, Valkey, memcached) | `cache` |
| Message queues (Kafka, RabbitMQ, NATS, SQS, Pub/Sub) | `queue` |
| Files in buckets and on file servers | `storage` |
| Kubernetes and Docker Swarm | `cluster` |
| Container registries | `registry` |
| Web pages, each with the route that reaches it | `site` |
| Cloud logins (AWS SSO) | `login aws` |
| Let a phone or another computer use it over SSH | `ssh-gate` |
| History, your own rules, a check of your setup | `audit`, `policy`, `doctor` |

Every task, step by step: **[the feature guide](docs/features/README.md)**.
Help for one command: `komando <command> --help`.

## Safety in one minute

- Commands like `rm -rf /`, `reboot` or `DROP TABLE` stop until a person
  allows them.
- On a protected server or conn, Komando asks you before any change. An
  agent or a script needs `--yes`, which only you can approve.
- Database queries and cache commands only read unless you add `--write`.
- `--dry-run` shows what would happen and changes nothing.
- If a server's identity (host key) changes, Komando will not connect.
- Everything is recorded: `komando audit list`.

More: [Safety](docs/features/safety.md) and [Security](SECURITY.md).

## What Komando sends

Nothing about you. Komando has no usage statistics and no crash reports.
To tell you when a newer release is out, it asks GitHub at most once a day
for the newest release's tag: one request that names nothing but
Komando's version, in the background, when you run `komando` alone or
`komando version` at a terminal, or when an app that sets
`KOMANDO_UPDATE_CHECK=1` runs `komando version`; never for an AI agent, CI or
root
([When a newer release is out](docs/features/install.md#when-a-newer-release-is-out)).
`komando config set update_notice off` stops it, and so does
`KOMANDO_UPDATE_NOTICE=off` for one environment. Otherwise Komando
connects only where you send it: the servers, databases, caches, queues,
storage, clusters, registries and VPNs you added, the password manager or
cloud you named in a password reference, and AWS when you run
`komando login aws`. `komando update` asks GitHub for the newest release
when you run it.

## Something wrong?

Every error has a code and a hint with the next step. `komando doctor`
checks your setup. Common errors and fixes:
[Troubleshooting](docs/features/output.md#troubleshooting).

## Contributing

Bug reports, ideas and pull requests are welcome: see
[CONTRIBUTING.md](CONTRIBUTING.md). Security problems:
[SECURITY.md](SECURITY.md). The rules Komando follows:
[docs/design/principles.md](docs/design/principles.md).

## License

Komando is free and open source under the
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). You can use it
for any purpose, at home or at work. If you change Komando and give it to
others, or let them use it over a network, you must share the source code
of your version under the same license.

Want to build Komando into a closed-source product, or does your company
not allow AGPL software? A [commercial license](COMMERCIAL_LICENSE.md) is
available. Contributors sign a short
[Contributor License Agreement](CLA.md) once.

Versions up to v0.2.0 were released under the MIT License and stay under it.

© Sugeng Agung Suganda
