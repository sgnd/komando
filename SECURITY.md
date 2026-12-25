# Security

Komando logs in to real servers, databases and caches, holds their passwords, and is run by AI agents. A security bug in Komando can reach all of them.

## Report a problem

Please don't open a public issue for a security problem. Report it privately instead:

1. Open the [Security tab](https://github.com/sgnd/komando/security) of this repo.
2. Click **Report a vulnerability**.

If the Security tab is not available to you, write to security@efolusi.com instead. Put the details in the mail, never in a public issue.

Include what you found, how to reproduce it, and what an attacker could do with it. We read every report. Once it is fixed, a new release says what changed.

## What counts

- A way to read a secret from the vault without a human approving it, for example through JSON output (`-o json`), an error message, a log or the audit log, or by having Komando send it to a place the agent controls.
- A way to run something on a server that Komando should block or refuse: a dangerous command without `--allow-dangerous`, a change on a protected target without `--yes`, a write in `database KIND query` or `cache redis raw` without `--write`.
- A way to inject shell code, SQL or file paths through a name, a flag or a snippet variable.
- Connecting to a server whose identity (host key) changed, without an error.
- Anything that lets an AI agent do more than the person allowed.

A security problem in OpenSSH, a database, a cache, Kubernetes or another tool that Komando talks to belongs to that project. Report it there.

A known limit, not a new report: a program that runs as your own user, an AI agent's shell among them, can read the vault's key on every platform and open the vault outside Komando. [Settings and files](docs/features/settings.md#limits) says who can read it, what Komando does about it, and what you can do.

## How Komando keeps you safe

- Komando has no usage statistics and no crash reports. It connects to what
  you added or named (servers, conns, clusters, registries, VPNs, a password
  manager or cloud in a password reference), to AWS for `komando login aws`,
  and to GitHub when you run `komando update`. It also asks GitHub at most
  once a day for the newest release's tag: when a person runs `komando` alone
  or `komando version` at a terminal, or when an app that sets
  `KOMANDO_UPDATE_CHECK=1` runs `komando version`. It never asks for an AI
  agent, in CI or as root, and `komando config set update_notice off` stops it
  ([When a newer release is out](docs/features/install.md#when-a-newer-release-is-out)).

- Passwords and keys live in an encrypted vault in `~/.komando/`. A new vault keeps its key in the OS keychain (the macOS keychain, the Secret Service on Linux), so a backup or a copy of the folder does not open it. Where there is no keychain, the key is a file beside the vault and `komando doctor` warns. The keychain does not keep the key from a program that runs as your user, an AI agent's shell included ([Limits](docs/features/settings.md#limits)). An AI agent refers to a secret as `credential:NAME`. An agent Komando recognises (Claude Code, Codex, Cursor, Gemini CLI, or any agent with `KOMANDO_AGENT=1` set) gets no command that shows a value, and a value in what a server sends back is hidden on a best-effort basis (see `docs/features/safety.md`, Limits). When an agent sends a secret somewhere (into a file on a server, a command's environment, or as the password of a new or moved server, conn or VPN), a person allows it in a window that names the secret and the place.
- An AI agent's Komando uses your usual data folder: with another `KOMANDO_HOME` its commands stop, a dry run too.
- Dangerous commands (`rm -rf /`, `reboot`, `DROP TABLE`, `FLUSHALL`, ...) are blocked unless a human allows them.
- On a protected server or conn, Komando asks a person before any change; an agent or a script needs `--yes`, which a person approves. Database queries and cache commands only read unless you add `--write`. On a protected target `--read-only` skips `--yes` only for commands Komando knows read; anything it does not recognise still needs `--yes`.
- Every value sent to a remote shell is quoted. A vault value given to a
  command (`-e DB_PASS=credential:NAME`) reaches it on its input, never on its
  command line, where other users of the server could read it.
- Komando refuses to connect when a server's host key changes. The first
  time it trusts a key, it prints the fingerprint so you can compare it with
  the server's own, writes it to the audit log, and lists it in the JSON
  answer (`meta.host_keys_pinned`).
- Database, cache, queue and storage conns: a new one that crosses the
  network on its own checks the server's certificate unless its URL says
  otherwise (`sslmode=verify-full`, `tls=true`), and a plain one
  (`redis://`, `memcached://`, `amqp://`, `nats://`, an `http://`
  endpoint) needs `?insecure=1`. `komando doctor` lists every
  conn that crosses the network without TLS that checks the server's
  certificate, with the line that fixes it.
- VPNs: IKEv1 offers no 3DES and no DH group below 14, and the server can
  only pick what was offered; PPP (L2TP) does not send your password with
  PAP. Only a person can allow either for one VPN
  (`--legacy-crypto` or `--allow-pap` on `komando vpn KIND add` or `vpn KIND edit`). The OpenVPN
  client wants a certificate made for a server even when the profile does
  not ask for it.
- Another device's SSH key (the Komando app on a phone) can be limited to Komando with `komando ssh-gate line`. That key gets:
  - no shell, no file copy and no forwarding, and one Komando command at a time (a line made with `--shell-access` adds a login shell on one listed server that is not protected, not Windows and not the Komando computer, with a terminal, and none at all while a deny rule of your own is set; such a shell is full control of that server, outside Komando's per-command policy, masking and audit, so give that key only to a device you would give the server's login to; ssh-gate opens it in its own process after its checks; its start and end are in the audit log (if that process is killed there is no end record, and the start record still shows the session), and it ends after 30 minutes with no input and no output);
  - the rules of an AI agent: secrets hidden, `--reveal` and `--allow-dangerous` refused;
  - nothing written on the Komando computer itself: no downloads there, no change to Komando's servers, settings, rules, secrets or keys, and nothing at all, not even a read, on a sqlite file or a target at `localhost` or a loopback address;
  - optionally, only commands that read;
  - an audit log line for each command, with the key's name, even with the audit setting off.
  - ssh-gate runs only for a key that sshd starts it for: started by an AI agent on the Komando computer, it runs nothing.
- At a person's terminal Komando asks for what a command is missing. A
  question never adds `--yes`, `--allow-dangerous`, `--reveal` or
  `--write`: a change asks "Run it?", and a step that cannot be undone asks
  for the target's name. Agents and scripts are never asked.
- Everything is written to the audit log: `komando audit list`.

## Supported versions

Only the newest release gets fixes. `install.sh` downloads the newest release (or the one `KOMANDO_VERSION` names), never `main`, and installs it only when it is signed with the Komando project's key and matches its checksum.

## Check a download

Every release has `checksums.txt`, its signature `checksums.txt.sig`, and signed build provenance (SLSA level 2). `komando update` and `install.sh` install a release only when `checksums.txt.sig` is a signature by the Komando project's key, whose public half is built into Komando: someone who replaces a release's files cannot sign them. From 0.15.0 on, the first line of `checksums.txt` names the release, so the signature covers its version and an older release's signed files cannot pass as a newer one; a real, older release served as the newest is a known limit ([install](docs/features/install.md)). To check that a file was built by this repository's release workflow from its source:

```bash
gh attestation verify komando_darwin_arm64.tar.gz --repo sgnd/komando
```

## Standards

How Komando measures up to OWASP ASVS, the OWASP Top 10 for LLM applications, NIST, ISO 27001 and SLSA, and what it does not cover: [docs/features/security-standards.md](docs/features/security-standards.md).

## Good practice for users

- Give Komando (and your AI agent) a server user with only the permissions it needs.
- Mark production servers with `komando host ssh edit NAME --protected`.
- Keep `~/.komando/` private and backed up; it holds your vault and keys. A new vault keeps its key in the keychain, so a backup alone cannot open it. A vault from an older Komando moves its key there with `komando config vault keychain`. On a computer without a keychain, set `KOMANDO_VAULT_PASS` to 15+ characters before your first secret; to change that passphrase later, run `komando config vault passphrase` first (it re-encrypts the vault), then update the variable. Set it only in a terminal no AI agent uses, never in a shell profile, and start no AI agent from that terminal.
- To keep an AI agent away from your vault, run the agent as another OS user: a standard account, not an admin one, with its own Komando folder; the agent can read every secret in that account's vault, so put there only what it may hold. A container or a virtual machine without your home folder and keychain does the same ([Limits](docs/features/settings.md#limits)).
- Run `komando doctor` now and then: it checks permissions, the vault, the audit log chain and connections without verified encryption.
- Run `komando agent skill install`: its guard keeps Claude Code, and Cursor, Gemini CLI and Codex where you use them, from reading `~/.komando`, private keys or `.env` files with the ordinary commands an agent writes. It is a best effort: it stops mistakes, not an agent that works against you ([Safety](docs/features/safety.md#limits)).
- When your AI agent asks for `--yes`, `--allow-dangerous` or `--reveal`, read the command in Komando's window before you click "Allow once".
- Give a phone or another computer that reaches Komando over SSH its own key, added with the line `komando ssh-gate line --name NAME` prints, and `--read-only` when it only needs to look.
- Do not list the Komando computer itself as a server, conn or cluster under another name or address (its LAN IP, a DNS name, a tunnel back to it). ssh-gate refuses targets that are not in the inventory and every command on `localhost` and loopback addresses, but cannot tell that such a target is the same computer. Any key, a read-only one too, could then read files or run a shell on it (`--read-only` is a filter, not a sandbox).
- The dangerous-command filter catches accidents. It is not a sandbox.
