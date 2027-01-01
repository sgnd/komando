# Files

Read, change and copy files on your servers, safely. [All docs](README.md)

## Read, edit, move and remove files

komando has no command of its own for a single file on a server. Run the
program that does it with [`komando host ssh exec`](system.md), which checks the
command, hides secrets from AI agents and keeps an audit log. Put the words
of the command after `--`.

| To | Run |
|---|---|
| read a file | `komando host ssh exec web1 --read-only -- cat /etc/nginx/nginx.conf` |
| read the end of a log | `komando host ssh exec web1 --read-only -- tail -n 50 /var/log/syslog` |
| read a file only root can read | `komando host ssh exec web1 --sudo -- cat /var/log/auth.log` |
| list a folder | `komando host ssh exec web1 --read-only -- ls -la /var/www` |
| owner, mode, size, hash | `komando host ssh exec web1 --read-only -- stat /etc/hosts` (and `sha256sum /etc/hosts`) |
| write a whole file | `komando copy ./app.env web1:/etc/app/.env --sudo --mode 0640` |
| change a line | `komando host ssh exec web1 --sudo -c "sed -i.bak 's/worker_connections 768;/worker_connections 4096;/' /etc/nginx/nginx.conf"` |
| undo that change | `komando host ssh exec web1 --sudo -- mv /etc/nginx/nginx.conf.bak /etc/nginx/nginx.conf` |
| make, move, or change the mode of | `komando host ssh exec web1 --sudo -- mkdir -p /srv/app/releases` (`mv -n`, `chmod 0640`) |
| remove | `komando host ssh exec web1 -- rm /tmp/old.tar.gz` |

Quote `~` (`'~/app/.env'`) so your own shell does not expand it. On a
Windows server run the PowerShell form, for example `Get-Content`,
`Get-ChildItem` and `Copy-Item` ([Windows servers](windows.md)).

Things to know:

- A whole file goes with `komando copy`, below: it is written next to the old
  file and then moved into place, so a server never sees half a file.
  `--mode` sets the mode; a file there keeps its own. A copy to a folder that
  does not exist stops with `FOLDER_NOT_FOUND`: add `-p` (`--parents`).
  An upload that is refused or stopped with Ctrl-C removes the folders `-p`
  made for it.
- A change with `sed -i.bak` keeps the old file as `PATH.bak` (a second change
  overwrites it). GNU `sed -i` replaces a link with a plain file: add
  the symlink-following option of GNU `sed` where the path is a link, and as root (`--sudo`) it
  follows a link another user made, which `komando copy --sudo` refuses.
  Check a change before it goes live with `--dry-run` (it shows the command
  and runs nothing), and a config file with the program's own check
  (`nginx -t`, `sshd -t`, `visudo -cf`).
- `rm` deletes for good: an AI agent or a script adds `--allow-dangerous`
  after a person agrees (`POLICY_BLOCKED` otherwise; `--dry-run` shows the
  command). See [Safety](safety.md).
- For an AI agent a file read through `exec` shows each secret as `[hidden]`
  (a best effort: see [Safety](safety.md#limits)).
  `komando copy`, and `exec` with `--script` or `--stdin-file`, refuse text
  that holds `[hidden]` or `[credential:NAME]` (`HIDDEN_VALUE`), because it
  would destroy the real value. `exec` does not read the words you type after
  `--`: a command that writes such text itself, for example with `printf` or
  `sed`, is not stopped. Change only the lines you need, never type
  `[hidden]` into a command, and ask a person to set a secret.
- To put one file on many servers use `komando copy`.

## Copy files

`komando copy SOURCE DESTINATION` copies files between this computer,
servers and [storage](storage.md) conns, in either direction, and from one
server or conn to another. A remote path is written `TARGET:PATH`;
`TARGET:` alone, or `TARGET:~/x`, is the login user's home folder. A storage
conn works too (`backups:2026/db.sql.gz`). Which side is remote decides the
direction, as with `scp`.

```bash
komando copy ./release.tar.gz @web:/tmp/release.tar.gz      # to many servers at once
komando copy web1:/var/log/nginx/error.log ./logs/
```

Typed alone, `komando copy` asks where from, where to, and whether it is a
folder.

```bash
komando copy ./nginx.conf web1:/etc/nginx/nginx.conf --sudo  # a root-owned file
komando copy ./run.sh web1:/opt/app/bin/run.sh --mode 0755 -p
komando copy ./site web1:/var/www/site -r                    # a folder
komando copy web1:/var/log/secure ./logs/ --sudo      # a file only root can read
komando copy @web:/etc/nginx/nginx.conf ./configs/    # → ./configs/<server>/nginx.conf
```

A server destination with no path (`web1:`) is the login user's home
folder, and the file keeps its own name. A destination on this computer
that is a folder (`./logs/`) keeps the name too.

A copy to a server over a file that is there keeps that file's mode (a 0600 `.env`
stays 0600); a new file gets the local file's mode. `--mode` sets it.

More forms of the same command:

```bash
komando copy ./app.tar.gz @web:/tmp/app.tar.gz
komando copy -r ./site web1:/var/www/site
komando copy web1:/var/log/nginx/error.log ./logs/
```

TARGET can be any [target](targets.md) (`tag:edge:/srv/site`,
`label:env=prod:/tmp/x`), a server you have not added with its port
(`root@10.0.0.5:2222:/tmp/x`), or an IPv6 address in brackets
(`[2001:db8::1]:/tmp/x`).

A local file whose name has a colon (`a:b.txt`) is read as local when it
exists; otherwise write `./a:b.txt`. Single-file copies report a `sha256`
so you can check them.

### Stream a file through stdout or stdin

A destination of `-` streams one file to stdout, and `-` as the source reads
it from stdin. Nothing is saved on this computer on the way, so an app (or
a phone through [ssh-gate](safety.md)) can read and write files with them.
An ssh-gate key counts as an AI agent, so its streams keep the rules
below for agents: a file over 16 MiB is refused, and a text file arrives
with secret values as `[hidden]` (such a copy cannot be uploaded back).
`--progress` does not go with a destination of `-`.

```bash
komando copy web1:/etc/nginx/nginx.conf - > nginx.conf
komando copy backups:reports/q3.pdf - | open -f
komando copy web1:/var/log/app.log - | grep ERROR
komando copy - web1:/etc/app/motd < motd.txt
komando copy - backups:photos/2026/a.jpg --size 2483117 < a.jpg
pg_dump app | komando copy - backups:dumps/app.sql
```

- **stdout is the file's.** With a destination of `-` stdout carries the file's bytes
  as they are, binary too, and nothing else, whatever `-o` says. komando's
  own answer goes to stderr: with `-o json` one envelope at the end,
  either the result or the error, and the exit code says which. The
  result is `{"host": "web1", "path": "/etc/nginx/nginx.conf", "to":
  "stdout", "bytes": 1234, "sha256": "…"}` (`conn` and `key` for
  storage). In text mode nothing is said when it worked.
- If a stream breaks off, the bytes already on stdout stay there: the exit
  code is not 0 and the envelope on stderr says why. Compare `bytes` and
  `sha256` when you need to be sure.
- **Uploads from stdin** go to one server or conn, into DEST, which must
  name the file (stdin has no name). On a server the content goes to a
  temporary file that is moved into place only at the end; an object store
  finishes the upload only at the end of the stream. The result has
  `"file": "-"`, `bytes` and `sha256`.
- `--size N` says how many bytes stdin sends. A stream that ends early, or
  sends more, stops with `SIZE_CONFLICT` (exit 8) and replaces nothing.
  Without it, whatever arrives until stdin closes is the file: give
  `--size` whenever the sender could be cut off.
- Content holding a value komando hid (`[hidden]`, `[credential:NAME]`) is
  refused (`HIDDEN_VALUE`): a masked copy would destroy the real value.
- For an AI agent, komando reads the whole stream before it asks, up to
  16 MiB (more is refused with `FILE_TOO_LARGE`: write it to a file and
  upload that). The approval window shows the text it will write, as for
  `exec --stdin-file -`. Text too long for the window, not text, or holding
  what looks like a secret is refused where komando would ask; a server
  that needs no approval gets it as any upload. The bytes sent are the
  bytes shown.
- `--continue`, `-r` and several servers do not go with `-` (`USAGE`). A
  stream from a server reads as the SSH user; read a root-only file with
  `komando host ssh exec TARGET --sudo -- cat PATH`. An upload from stdin takes `--sudo`, `-p` and `--mode`
  as any upload.
- `--dry-run` says what would happen and reads nothing, from stdin or the
  server; it answers on stdout, as every dry run does.
- For an AI agent a stream keeps what a download to a file keeps, before a
  byte is written: text with secret values as `[hidden]` (the result says
  `masked`, without a `sha256`), a binary file holding a vault value, a
  secret or personal data komando hides refused (`SENSITIVE_FILE`), and
  anything over 16 MiB
  refused (`FILE_TOO_LARGE`), as bytes on stdout cannot be taken back.

### Copy between two servers or conns

With `TARGET:PATH` on both sides, `copy` copies from one server or
[storage](storage.md) conn to another: server to server, storage to
storage, or one of each.

```bash
komando copy web1:/var/backups/db.sql.gz web2:/var/backups/
komando copy -r web1:/var/www/site backups:sites/
komando copy backups:2026/db.sql.gz dr-backups:2026/
```

- The data streams through your computer, from the source straight into
  the destination, and is never saved on its disk. The servers do not
  need to reach each other.
- Each side is one server or one conn (no `@group`).
- The file at the destination is replaced, as an upload replaces it
  (`replaced: true`); a new file on a server gets the source's mode.
  `-p` and `--mode` work as for an upload to a server.
- A single file reports its `sha256`; the result names the `source` too.
  Folders (`-r`) follow the rule below.
- A protected destination asks once, as an upload to it does. The audit
  log has one record for the whole copy: source, destination, size and
  `sha256`.
- An AI agent copies a file that is a secret by name (`.env`, a private
  key) only after the user allows it (`--reveal`), as for a download.
  The copy is also read on its way: a file holding anything komando hides
  from an AI agent (a vault value, a secret by its shape, or personal data
  where the source hides it) stops with `SENSITIVE_FILE` before it is put
  in place, as the copy cannot show it as `[hidden]`. In a folder copy that
  file is listed in `errors` and the rest are copied.
- `--progress` writes the same lines as an upload.

### Go on with a copy that was cut off (--continue)

`--continue` on `copy` (also between two remote
places) goes on with one big file where an earlier copy stopped:

```bash
komando copy web1:/var/backups/db.sql.gz . --continue
komando copy ./db.sql.gz web1:/var/backups/db.sql.gz --continue
komando copy web1:/var/backups/db.sql.gz web2:/var/backups/ --continue
```

- When the destination has part of the file, komando checks that part
  against the same part of the source (sha256), sends only the rest and
  then checks the whole file against the source. The result says how much
  was there already (`continued_from_bytes`) and the file's `sha256`.
- With `--continue` the file is written in place, not under a temporary
  name, so a copy that stops again can be continued again. It never
  writes through a symbolic link (`USAGE`): name the file itself.
- A destination that is longer than the source, or differs from it,
  stops with `RESUME_CONFLICT` (exit 8) and is not touched. Copy it again
  without `--continue` (a download needs `--overwrite` to replace it).
- A whole file is only checked; nothing is sent.
- A server works out the sums itself (`sha256sum` or `shasum`), so the
  part already copied does not travel again. On an SFTP-only account, or
  from storage, komando reads that part once more to check it.
- S3, Google Cloud Storage, Azure Blob and WebDAV store a file whole and
  cannot add to one: `RESUME_UNSUPPORTED` (exit 2). SFTP, FTP, FTPS and
  SMB storage conns can.
- `--continue` takes one file, never `-r` (use `copy --sync`, which sends only
  what is missing), `--sudo` or `--overwrite`, and needs a Linux or other
  Unix server.
- An AI agent gets a text file of up to 16 MiB with secret values shown as
  `[hidden]`, which cannot be continued (`RESUME_UNSUPPORTED`). A larger
  file that holds a value from komando's vault stops with
  `SENSITIVE_FILE`, and the part that run added is removed again.

### Copy folders

Folders (`-r`) follow one rule, so running the same copy twice gives the same
result:

| Command | Result |
|---|---|
| `copy -r site web1:/var/www/site` | `/var/www/site` is the copy; run it again and it is updated in place (never `site/site`) |
| `copy -r site/ web1:/var/www/html` | the *contents* of `site` go into `html` |
| `copy -r site web1:/var/www/html` (html exists) | `/var/www/html/site` |

A copy to a [storage](storage.md) conn follows the same rule: without a
destination, `copy ./site backups: -r` puts the folder under `site/`, and a
destination ending in `/` counts as an existing folder.

A folder given as a symbolic link (`./current -> releases/42`) is copied as
the folder it names, as `scp -r` does. Symbolic links inside a folder are not
copied; they are listed as `skipped`. When some files in a folder cannot be
read, the rest are still copied; the result lists the failures under
`errors` and komando exits 5.

### What a copy replaces

- Downloads never replace a file that is already on your computer. One
  file stops with `FILE_EXISTS` (exit 8); a folder (`-r`), from a server or
  from storage, keeps those files, copies the rest and says how many it
  kept (`kept`). Add `--overwrite` when you mean to replace them.
- Uploads replace the file on the server and say so (`replaced: true`).
- Every file, both ways, is written under a temporary name first and moved
  into place when complete, so a broken connection never leaves half a
  file (except with `--continue`, above, which writes in place on
  purpose). (Moving a new file into place on a server makes the SSH user
  its owner; use `--sudo` for a single file whose owner must stay.)

### Big files and Ctrl-C

- At a terminal, a file of 8 MiB or more going to or from one server shows
  its progress on stderr (`app.tar.gz: 120.0 of 512.0 MB`). Nothing is
  shown when stderr is not a terminal, or for an AI agent; stdout never
  gets it.
- A program that draws its own progress bar (an app, a script, an AI
  agent) adds `--progress` to `copy` with `-o json`. The error output (stderr) then
  gets one JSON object per line, at most about four a second, and a last
  one when the command ends; the result on stdout stays as it is. A total
  is `null` while komando cannot know it (a folder from a server is read
  as it is copied). Lines on stderr that are not JSON (a warning) are not
  progress: skip them. Without `-o json`, `--progress` changes nothing.

  ```
  {"event":"progress","host":"web1","file":"site/index.html","bytes_done":1048576,"bytes_total":4194304,"files_done":3,"files_total":12}
  {"event":"host_done","host":"web1","ok":true}
  {"event":"host_done","host":"web2","ok":false,"error":{"code":"CONNECT_TIMEOUT","message":"..."}}
  {"event":"done","file":"site/app.js","bytes_done":4194304,"bytes_total":4194304,"files_done":12,"files_total":12,"ok":true}
  ```

  `file` is the file being copied (inside a folder, its path in the
  folder); the counts cover every server of the run. In a copy between
  this computer and servers, `host` is the server the file goes to or comes
  from, and each server gets one `host_done` line when it ends: `ok`, and
  `error` with the code and the message when it failed, so a program can
  show "2 of 3 servers" and try only the failed ones again. The lines hold names
  and counts only, never what is in a file.
- Ctrl-C stops a copy, or a sync, within a moment. The file being copied is
  not left behind, files already copied stay, and komando exits 1 with
  `CANCELLED`. Run the same command again to finish: `copy --sync` sends only
  what is still missing. Closing the terminal stops it the same way. A
  second Ctrl-C ends komando at once, and still removes the half-copied
  file (and any other temporary file or sign-in browser profile this run
  made).
- For a copy that may take longer than a few minutes, or over a shaky
  link, run it on the server with `komando host ssh exec`: it runs in a session that survives a drop.

## Keep a folder in step (copy --sync)

`copy --sync` copies a folder one way and sends only what is new or changed, so the
second run is quick. One side is a folder on this computer. The other side
is servers (many at once) or a [storage](storage.md) conn:

```bash
komando copy ./site @web:/var/www/site --sync --exclude .git --dry-run   # every file it would touch
komando copy ./site @web:/var/www/site --sync --exclude .git
komando copy ./site web1:/var/www/site --sync --delete --dry-run          # also remove what ./site no longer has
komando copy web1:/var/log/app ./logs/web1 --sync                         # from a server to here
komando copy ./backups backups:2026/ --sync --exclude '*.tmp'             # into a storage conn
komando copy backups:2026/ ./restore --sync                               # from storage to here
```

- A file counts as changed when its size or mode differs, or when it is
  newer in the source. Modes and modification times are copied too.
- Each file is written under a temporary name and moved into place.
- A destination folder that does not exist is created (`--dry-run` says
  so).
- `--exclude` skips names or paths (shell globs, repeatable).
- `--delete` removes files for good: at your terminal komando asks you to
  type the destination (`web1:/var/www/site`); an AI agent or a script adds `--allow-dangerous`
  after a person agrees.
- A source that does not exist is an error (`PATH_NOT_FOUND`, exit 3), and
  `--delete` never runs from an empty source, so a typo cannot wipe the
  destination.
- A source key that this computer cannot hold as the same path (an empty
  part such as `a//b/x`, `.` or `..`, a slash at either end) stops the
  whole sync before anything is copied or deleted (`UNSAFE_PATH`, exit
  5). Rename the object, or sync a prefix without it.
- On a storage conn that keeps files in folders (SFTP, FTP), a prefix
  written with `/./` or `//` stops the sync before anything is copied or
  deleted (`UNSAFE_PATH`). Write it as `a/b`. The folder in such a
  conn's URL is read as one spelling (`srv//site` is `srv/site`).
- A server folder may be written with `/./`, `//` or a trailing `/` or
  `/.`, and the SSH user's working folder as `.` or `./`: it is the same
  folder, and its files are named from it. A listing
  that still names a file outside the folder stops the sync before
  anything is copied or deleted (`UNSAFE_PATH`).
- `--delete` keeps a destination file whose name is a source file's in
  another case (`dir/x.txt` beside the source's `dir/X.txt`, `strasse`
  beside `Straße`, as macOS folds them), or with an
  accent written another way (`é` as one letter or as `e` and an accent),
  or with a dot or space at the end of a part of the name (`dir./x.txt`
  beside `dir/x.txt`, as Windows writes them): on macOS and Windows that is
  the file the copy writes.
- A source with two files whose names differ only by case (`a/X.txt` and
  `a/x.txt`) or by how an accent is written stops a sync into a folder on
  macOS or Windows, which do not tell them apart by default, before
  anything is copied or deleted; on Windows so do two names that differ
  only by a dot or space at the end of a part (`dir./x.txt`, `dir/x.txt`)
  (`CASE_NAME_CONFLICT`, exit 8). Rename one, or leave one out with
  `--exclude`.
- `--delete` also stops before it empties a folder that the source lists
  as empty while the destination still has files in it
  (`EMPTY_FOLDER_CONFIRM_REQUIRED`, exit 6): a listing cut short, for
  example by a dropped FTP connection, looks just like that. The error
  lists each folder and how many files would go (`error.details.folders`
  in JSON).
  - At your terminal, komando asks you to type the folder.
  - An AI agent adds `--allow-dangerous` after a person agrees; komando
    then names the folders in its window. `--emptied` does not replace
    the window for an agent.
  - A script names each folder it empties on purpose:
    `--emptied old-assets` (repeatable). `--allow-dangerous` alone does
    not do here: an unattended run is the one that would lose files with
    nobody watching. A folder name that matches nothing is an error.
  - The other way: remove the folder on the destination first
    (`komando host ssh exec web1 -- rm -r /var/www/site/old-assets`, or
    `komando storage s3 object delete CONN --prefix old-assets/`), then sync.
- Symbolic links inside the folder are not copied; they are listed as
  `skipped`. A folder given as a link, on this computer or on a server
  (`current -> releases/42`), is synced as the folder it names.
- Ctrl-C stops it within a moment; files already copied stay, and the
  next run sends the rest.
- `--sudo` writes on the servers as root, for a folder the SSH user cannot
  write (`komando copy ./conf.d web1:/etc/nginx/conf.d --sync --sudo`): each file
  goes in as `copy --sudo` puts one, staged in the SSH user's `/tmp`
  (only they can read it), checked by root and installed with the source
  file's mode, keeping the owner of a file that is there. A folder another
  user may change stops it (`SHARED_FOLDER_CONFLICT`). The folder must be
  readable by the SSH user, and `--sudo` is for a folder going to servers
  (to read a file only root can read, use `copy --sudo`).

For a single file, use `komando copy` without `--sync`.

## Limits

- `--sudo` in copies works for single files only (downloads up to 512 MiB).
  For a root-owned folder, upload it to a place you own and move it with
  `komando host ssh exec web1 --sudo -- cp -r /tmp/site/. /var/www/site/`.
- Symbolic links inside a folder are not copied by `copy -r` or `copy --sync`.
- `--sudo` writes are refused into a folder another server user can change
  (by owner, group, mode or access list: `SHARED_FOLDER_CONFLICT`); write
  such a file as that user.
- On Windows servers, `copy --sync` and folder copies do not work yet ([Windows servers](windows.md)).
- Masking of secrets for AI agents is a best effort.

## Troubleshooting

| Error code | What it means | What to do |
|------------|---------------|------------|
| `HIDDEN_VALUE` | the text or file holds a value komando hid from an AI agent (`[hidden]`, `[credential:NAME]`) | change only the lines you need on the server with `komando host ssh exec`; a person sets a secret |
| `FOLDER_NOT_FOUND` | the folder for the new file does not exist | add `-p` (`--parents`) |
| `FILE_EXISTS` | a download would replace a file | add `--overwrite` when you mean it |
| `PATH_NOT_FOUND` | the source of a copy or sync does not exist | check the path |
| `PERMISSION_DENIED` | the login user may not read or write the file | add `--sudo` |
| `SHARED_FOLDER_CONFLICT` | `--sudo` into a folder another server user can change | write the file as that user, without `--sudo` |
| `CHMOD_FAILED` | an SFTP server does not allow setting modes, and its new files are more open than asked | write without `--mode`, or on a server that allows it |
| `POLICY_BLOCKED` | `rm`, `rm -r` or `copy --sync --delete` from an AI agent or a script without `--allow-dangerous` | check with `--dry-run`, ask a person, then add `--allow-dangerous` |
| `EMPTY_FOLDER_CONFIRM_REQUIRED` | `copy --sync --delete` would empty a folder that the source lists as empty | check the source; a script adds `--emptied FOLDER`, an AI agent asks a person and adds `--allow-dangerous` |
| `CASE_NAME_CONFLICT` | `copy --sync` into a folder on macOS or Windows, from a source with two names that differ only by case, accent spelling or (on Windows) a dot or space at the end of a part | rename one on the source, or `--exclude` one |
| `CANCELLED` | Ctrl-C stopped a copy or sync | run the same command again to finish |
| `SIZE_CONFLICT` | an upload from stdin sent another number of bytes than `--size` | send the whole file again; nothing was replaced |
| `RESUME_CONFLICT` | `--continue` found a destination longer than the source, or one that differs from it, before the copy or by its sum after it | copy it again without `--continue` |
| `FILE_CHANGED` | the file changed while `--continue` copied it | run the same command again |
| `RESUME_UNSUPPORTED` | `--continue` to S3, Google Cloud Storage, Azure Blob or WebDAV, which cannot add to a file | copy it again without `--continue` |
