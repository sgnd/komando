# komando features

One page per feature, task by task. AI agents: run `komando guide`.

## Start here

New to komando? Do these in order:

1. [Install komando](install.md).
2. Add a server: type `komando` alone at your terminal and pick Servers, or
   type `komando host ssh add`, and answer the questions (one per line, or
   all on one screen). komando shows the full command before it runs, so
   next time you can type it yourself ([Servers](servers.md)). Already have a list of servers?
   [Import it](import.md).
3. Check it and look around: `komando test web1`, then `komando snippet exec facts web1`
   ([Health and network checks](health.md)).
4. Connect your AI agent: `komando agent skill install`
   ([Running commands](commands.md) shows what an agent can do).

Unsure about a word? See the [glossary](glossary.md).

## Every feature

| Feature | What you can do | Commands |
|---------|-----------------|----------|
| [Install, update, remove](install.md) | install komando on macOS, Linux or Windows, update it, tab completion, remove it | `update`, `completion` |
| [Servers](servers.md) | add servers, log in with keys, passwords or your password manager | `host`, `credential`, `test` |
| [Secrets](secrets.md) | save passwords and tokens once and use them as credential:NAME; for one command, `--env` also reads a value from Vault, cloud secret managers, 1Password, Bitwarden or KeePass | `credential` |
| [Windows servers](windows.md) | run PowerShell, files, copies and services on Windows servers | `host ssh add --os windows`, `host ssh exec`, `snippet` |
| [Moving in and moving computers](import.md) | bring in a komando file, or the files of other tools (ssh config, .pgpass, my.cnf, .env); export to another computer | `import`, `export` |
| [Targets](targets.md) | pick what a command works on: one name, a group, a tag, everything | `list`, `test`, `group` |
| [Running commands](commands.md) | run commands and scripts, long tasks, saved commands, what komando asks at your terminal | `host ssh exec`, `snippet`, `host ssh shell` |
| [Health and network checks](health.md) | what is this server, is it healthy, what can it reach | `snippet`, `host ssh exec` |
| [Files](files.md) | read and change files over `host ssh exec`; copy whole folders | `copy` |
| [Services, logs, Docker, packages, users](system.md) | day-to-day administration, security updates, restarts | `snippet`, `host ssh exec` |
| [Private servers and tunnels](tunnels.md) | reach servers and services that are not on the internet | `host ssh tunnel`, `--via` |
| [VPNs](vpn.md) | reach targets behind WireGuard, OpenVPN, Tailscale, AnyConnect, IPsec and other VPNs, several at once | `vpn`, `--via` |
| [Databases](databases.md) | query, back up and restore PostgreSQL and MySQL/MariaDB; query and back up SQLite; query SQL Server, Oracle, ClickHouse, Snowflake, BigQuery and MongoDB | `database` |
| [Caches](caches.md) | read and change Redis, Valkey and memcached | `cache` |
| [Queues](queues.md) | Kafka topics, RabbitMQ queues, NATS JetStream streams, Amazon SQS queues and Google Cloud Pub/Sub topics: list, read and send messages, see consumer lag | `queue` |
| [Storage](storage.md) | browse, copy, move, delete and share files in S3, Google Cloud and Azure buckets, on WebDAV/FTPS/SFTP/FTP servers and Windows (SMB) shares | `storage`, `copy` |
| [Clusters](cluster.md) | Kubernetes and Docker Swarm: run kubectl and docker commands, open a shell in a pod, reach the cluster through a tunnel | `cluster` |
| [Cloud logins](cloud.md) | log in to AWS SSO once; S3, SQS and ECR conns that use your AWS profile; a conn per S3 bucket | `login aws`, `import` |
| [Container registries](registry.md) | list repositories and tags, inspect and copy images, delete old ones | `registry` |
| [Web sites](sites.md) | keep web pages by name with the route that reaches each (a bastion, a VPN, or this computer) | `site` |
| [Rotate keys and passwords](rotate.md) | change a key or a password everywhere, in order; when someone leaves | `credential`, `database`, `audit` |
| [Safety](safety.md) | the seatbelts and what to do when one stops you | `policy`, `audit`, `ssh-gate` |
| [Security standards](security-standards.md) | how komando measures up to OWASP, NIST, ISO 27001 and SLSA | `doctor`, `audit check` |
| [Results and errors](output.md) | JSON and text output, exit codes, common errors, what is still running | `status`, `schema` |
| [JSON answers of backup, restore, user and queue commands](answers.md) | the fields of `data` for each, and what a dry run adds | `database`, `queue` |
| [Error codes](error-codes.md) | every error code, its exit code and the usual next step | `schema` |
| [Settings and files](settings.md) | settings, environment variables, where komando keeps its data | `config`, `doctor` |
| [Glossary](glossary.md) | the words, in plain language | none |

Help for any command: `komando <command> --help`. The full machine-readable
reference is `komando schema`.

## Writing these pages

- One feature per page. A new feature gets its own page and a row in the
  table above.
- Write for a beginner who knows the task but not komando: plain words,
  short sentences, one idea per paragraph. Explain a word the first time,
  or link the [glossary](glossary.md).
- Every page has the same shape: what it is for (one or two lines), the
  most common task as a command, more tasks, `## Limits`, then
  `## Troubleshooting` (error code, what it means, what to do).
- Every task shows the exact command, what komando asks if an argument is
  left out (where that helps), and a short sample of the output. Every
  example must work as written.
- One topic, one place: link to another page instead of repeating it.
  Approvals are explained once, in [Safety](safety.md).
- Use the command's own words and only the primary names; no old names, no
  history, no dates.
- Update the page in the same commit as the feature, together with
  `komando guide` (`internal/cli/guide.md`), the agent skill
  (`internal/cli/skill.md`, copied to `skills/komando/SKILL.md`) and
  `CHANGELOG.md`.
- The rules for commands and flags are in the
  [command standard](../design/command-standard.md); the words of messages
  in [message-style.md](../design/message-style.md).
