# Changelog

All notable changes are listed here, newest first. Each version starts with
its highlights; the sections below them give the details. Versions follow
[Semantic Versioning](https://semver.org), and the format follows
[Keep a Changelog](https://keepachangelog.com).

## [Unreleased]

## [0.35.1] - 2026-12-31

### Highlights

- **Security fixes.** This release fixes security issues in komando's guard. Update, then run `komando agent skill install` once to refresh the guard hook in your AI agents' settings; `komando doctor` says when a hook needs it.
- **Scripts and AI agents.** Some command lines that the guard allowed before are now refused, among them a read on the same line after a git command that changes the working tree (`checkout`, `pull`, `merge`, `rebase` and the like), and after `pax`, `jar` or a recursive `wget`; no error code is added, removed or renamed. Update with `komando update`; [the install page](docs/features/install.md#update-to-v0351) says what changed.

### Security

- More ways a command could read a file outside what the guard checked are now refused.

## [0.35.0] - 2026-12-30

### Highlights

- **Security fixes.** This release fixes security issues in komando's guard. Update, then run `komando agent skill install` once to refresh the guard hook in your AI agents' settings; `komando doctor` says when a hook needs it.
- **Scripts and AI agents.** Some command lines that the guard allowed before are now refused, among them some `trap` forms, some container mounts of the home folder, and a build in a folder the same line unpacks or clones unless it uses plain words; where a refusal is about a file, it says to name the file by its full path; no error code is added, removed or renamed. Update with `komando update`; [the install page](docs/features/install.md#update-to-v0350) says what changed.

### Security

- Several ways a command could read a file outside what the guard checked are now refused.

## [0.34.0] - 2026-12-28

### Highlights

- **Security fixes.** This release fixes security issues in komando's guard and checks. Update, then run `komando agent skill install` once to refresh the guard hook in your AI agents' settings; `komando doctor` says when a hook needs it.
- **Scripts and AI agents.** One error code is added (`COMPOSE_COPY_FAILED`), and the guard's refusals start with new words; none is removed or renamed. Update with `komando update`; [the install page](docs/features/install.md#update-to-v0340) says what changed.

### Security

- **Security fixes.** Run `komando agent skill install` once after the update to refresh the guard hook; `komando doctor` says when a hook needs it.

### Added

- `COMPOSE_COPY_FAILED` (exit 1): a compose file could not be staged for the run. See [error codes](docs/features/error-codes.md).

### Changed

- The guard's refusals now start with `komando's agent guard:` (was `komando guard:`).
- A command line may set `KOMANDO_AGENT` to a plain value; `wsl` and `wsl.exe` are read as wrappers, so the command after them is read as usual.
- `komando doctor` flags a guard hook that still uses the older line, on every system; `komando agent skill install` replaces it.
- The install docs have a section for WSL.
- README, SECURITY and CONTRIBUTING describe the project as it is today; the contact address is the company mailbox.
- On Windows the guard hook line runs through Windows PowerShell.
- `komando doctor` inside WSL warns when an AI agent on Windows that calls komando through `wsl.exe` runs without the agent guard, and says what to do.
- Swarm: a raw docker command on a Swarm manager (`cluster swarm raw`) hands docker the compose or stack files komando read; extra files are staged for the run and removed after it. A file that cannot be staged stops the run with the new error `COMPOSE_COPY_FAILED`.
- Windows: the sign-in browser for VPN logins is looked for in Program Files (Chrome, then Edge, then Brave); a browser installed only in the user's own folder is no longer used.
- openconnect: an existing session's SOCKS port is checked before each use on macOS and Linux.
- Windows approval window: on a screen too small for the whole script, **Allow once** turns on after the script's last line shows; with a code field, Enter after the code allows.

## [0.33.1] - 2026-12-22

### Highlights

- **A security fix of the agent guard.** The guard refuses more lines whose quotes, comments or here-documents the shells end in different places, allows a here-document word and a `#` only in the plain forms every shell reads alike, and reads each line a second time with its comments cut out and its here-document bodies as the command outputs in them, so in the shapes named below a command that a shell runs is no longer taken for text. Update now; see Security below.
- **Scripts and AI agents.** Nothing is added, removed or renamed, and the output contract stays 3. Update with `komando update`; [the install page](docs/features/install.md#update-to-v0331) says what changed.

### Security

- **The agent guard refuses a quote that the shells end in different places.** A `'`, `$'` or `"` inside a `${...}` that stands in double quotes, at any depth below it, is now refused, and so is a `$'...'` that holds a `\'`, which `dash` (the `sh` of many Linux systems) has no reading for. bash, zsh and dash read such a quote in ways of their own. A quote anywhere in arithmetic (`$((...))`, `((...))`) is refused too: bash reads it as a quote there. Set such a value on a line of its own first and use the plain variable (`d="it's"`, then `echo "${v:-$d}"`); a quoted pattern keeps its meaning without the outer quotes (`y=${x#"$prefix"}`, then `"$y"`), and so does `${args[@]+"${args[@]}"}`. Write a `'` in `$'...'` as `\x27`. A `$'...'` without a `\'` (`$'\n'`) and a quote after the `${...}` has ended (`"${name}'s"`) are read as before.
- **The agent guard reads comments and here-document bodies a second time, and refuses the forms the shells end in different places.** A quote in a comment, or in the body of a here-document whose word is not quoted, took the lines after it for text in the guard's reading, while the shells ran them; so did a here-document whose end line or word the guard read otherwise than the shells. The guard now also reads each line with its comments cut out, also after the `))` of an arithmetic command, and with each such body, its `\` and line breaks joined, as the command outputs in it, which run. A body ends only at a line that is its word, with tabs in front only for `<<-`; a `<<` body that holds its word with tabs in front of it is refused. Refused: a `#` anywhere but at the start of a line, after a blank, a tab, `;`, `&` or `|` (a comment) or inside a word right after a letter, a digit or one of `$_./:=@%+,~` (part of the word), since the shells do not agree on it elsewhere (put a blank before a comment, quote a `#` inside a word: `'a#b'`; a `#` in quotes, in `${...}` or in arithmetic is read as before); a `<` followed by one or more `\` and a line break, where macOS `sh`, bash and `dash` read a `<<` (`zsh` refuses the line), also inside a backquote output (write `<<` as two characters); a here-document word that is not plain, that is letters, digits, `_` and `-`, bare (not digits alone), in `'...'`, in `"..."` or after one `\`, with a blank, a line break or an operator but no `(` right after it, and an end line that is the word only once a `\` and line break join it to the line before (write the word plainly, `<<'EOF'`); and a here-document whose word is not quoted, with a `$` or a backquote in it, that a shell reads as code (`sh <<EOF`, `cat <<EOF | sh`), since the line's shell expands it first (quote the word).

### Known issues

- **Through `host ssh tunnel start NAME -D`, a server where komando cannot run a command refuses every name** (no `getent`, an account without a shell, a key limited to one command or to forwarding); addresses still work. [Tunnels](docs/features/tunnels.md#limits) says what to do.
- **On Windows on an Intel processor with AMX, an unexpected fault inside komando can end the program with a Go runtime message** (`fatal error: exception dispatched below goroutine stack bottom`). It is a fault in Go's Windows runtime ([Go issue 81238](https://github.com/golang/go/issues/81238)), not in komando; normal use does not take such a fault. It will be fixed when Go ships the fix.

## [0.33.0] - 2026-12-20

### Highlights

- **A tunnel no longer stops a VPN session that an older komando started.** `host ssh tunnel start NAME -D` through such a session is refused with the new error `VPN_RECONNECT_REQUIRED` (exit 6), and the session keeps running for every program that uses it; a person reconnects the VPN when nothing needs it, and `-D` works from then on. A forward (`-L`) through it works as before.
- **komando checks an AI agent's local files where the system opens them.** A path with `..` after a link counts from where the link leads, in every command that reads, imports or uses a file on this computer, and in the agent guard: komando's own data, the login folders and private keys stay refused that way too. The agent guard also reads a quoted `~` or `$HOME` as the text the shell hands on, the command of a command output in double quotes as a line of its own, and a `..` after a folder that a command on the same line can make or change as one it cannot know, and it refuses the agent's Grep tool a folder it keeps. Update now; see Security below.
- **The agent guard keeps an AI agent's SQLite file out of the account's own login folders too**, for `database sqlite add` and `database sqlite backup --to`.
- **`host ssh exec` keeps a short command's output**: the timer of `--timeout` now always ends with the command.
- **Scripts and AI agents.** One error code is added (`VPN_RECONNECT_REQUIRED`, with the details `vpn`, `kind` and `sign_in`); none is removed or renamed, and the output contract stays 3. Update with `komando update`; [the install page](docs/features/install.md#update-to-v0330) says what changed.

### Fixed

- **An AI agent whose `HOME` is another folder is refused a SQLite database in the account's own login folders too** (`~/.ssh`, `~/.aws`, `~/.docker`, `~/.kube` and the others), for `database sqlite add` and as the `--to` file of `database sqlite backup`, with `SENSITIVE_FILE`, as in its `HOME`'s. komando already keeps an agent's data in the account's home folder; this check now looks there as well.
- **A tunnel no longer stops a VPN session that an older komando started.** In v0.32.0, the first `host ssh tunnel start NAME -D` through a session that komando 0.31 or older started (and any tunnel through a Tailscale session of komando 0.29 or older) stopped that session and started a new one. Every program that used the VPN lost its connections, and a VPN that needs a person's sign-in stayed down until that person signed in again. Now the session keeps running and the tunnel is refused with the new error `VPN_RECONNECT_REQUIRED` (exit 6). Its hint names the commands that reconnect the VPN, no flag lifts it, and its `details` name the VPN (`vpn`, `kind`) and say who signs in when it starts again (`sign_in`: `person` or `saved`). A forward (`-L`) through such a session works as before, and after you reconnect the VPN, `-D` works too. No proxy without the check is served.
- **An AI agent is no longer told to add a flag for a tunnel's stop that no flag lifts.** `host ssh tunnel start` now passes on, from its tunnel process, whether a flag can lift the stop; before, the hint of such a stop told an agent to add one.
- **`host ssh exec` no longer loses a short command's output now and then.** The timer of `--timeout` (5 minutes by default) could outlive a command that ended at once, and it held the command's output open: `exec` then gave no output, about 3 or 23 seconds later, with the warning that the output was still being written (before 0.30.0 with no warning), and a `sleep` stayed on the server until the timeout. The timer now always ends with the command, also under `--sudo`.
- **The agent guard checks a long line that names many folders in time.** For each word it read again whether a folder holds an AI agent's settings folder; a folder under `/home`, an automount point on macOS, takes long to read, so such a line could take seconds and be refused when the guard's 3 seconds ran out. It now reads each folder, and each link of a path with `..`, once per check, and finds what can keep a command of the line from running once per line, not once per command.

### Security

- **An AI agent's file paths are checked where the system opens them.** A `..` that comes after a link goes up from where the link leads, not from the folder the path's text names. komando 0.32.0 and older checked such a path as its text reads, so an AI agent's path could reach komando's own data (its store, with the audit log), a login folder (`~/.ssh`, `~/.aws`, `~/.docker`, `~/.config/gcloud` and the others) or a private key while its text named another folder: as a SQLite conn, SQL read from a file, a backup to load, an upload, an import, a file a kubeconfig names or a `file:` reference. Each is now refused with `SENSITIVE_FILE`, as by the file's own path, in both the account's home folder and the agent's `HOME`. A path that starts with `~/` is checked in the home folder and in a folder named `~` in the working folder, where a command that does not expand `~` opens it. Update with `komando update`. If an AI agent may have used komando on such a path, read `komando audit list` for the commands it ran.
- **A link with a secret's name that leads to komando's own data counts as komando's data.** A link named like a project secret (`notes.env`) to a file in `~/.komando` was taken for a project secret, which an import and a `file:` reference may use; it is now refused like komando's folder.
- **The agent guard reads a path both where the system opens it and where a tool that tidies the path first opens it** (an agent's Write and Edit tools do), and refuses a read, a write, a search or a change of an agent's guard files when either place is one it keeps. After `cd` to a path with `..` after a link, the guard treats the folder as one it cannot know, as after `cd "$(...)"`: a shell reads such a `..` as written (`cd -L`), not where the link leads.
- **The agent's Grep tool is refused a folder the guard keeps** (`~/.ssh`, `~/.docker`), also through a link's `..`, as `rg` on it in a shell line is: Grep reads every file in the folder. komando 0.32.0 and older refused only a folder that holds one, such as the home folder. Glob lists names only and stays open there, as `ls` does. A recursive read of the ssh folder or docker's folder is now refused both ways where it names the folder, and the Grep tool's check also follows a link to it. In a shell line, a link to such a folder that is already there and is written without a slash is not followed yet; the safety page lists it with a recursive read of the GitHub CLI's folder.
- **The agent guard reads the command of a command output as a line of its own, also inside double quotes.** In `"$(...)"` and `` "`...`" `` the command has quotes of its own, and the line's quote comes back after it. komando 0.32.0 and older read such a command inside the line's double quote: a `;`, a quote, a parenthesis or a line join there ended no command, so a command after another in the output went unchecked. Each command of such an output is now checked as any other. The shells do not all agree where a command output ends: macOS `sh` and `bash` (version 3.2) end it at a `)` that has no `(` of its own, such as a case pattern's, and read a comment or a here-document inside it as part of its command. A `$(...)`, a process substitution or a backquote output in double quotes that holds such a `)`, or a comment or here-document whose quotes or parentheses are not in pairs, is now refused: give each case pattern its own `(` (`case x in (a) ...;; (b) ...;; esac`) or write the choice with `if`. A comment or here-document in a command output whose `'` is left open is refused too: write such a commit message to a file and use `git commit -F FILE`. The shells also read some parts of a line in ways of their own, so a line that holds one is refused: a `(`, `)`, `{`, line break or a `#` that starts a word, unquoted inside `${...}`; any `$[...]`, which `dash` reads as plain words; arithmetic whose parentheses are not in pairs or stand beside a `${`, a quote or a backquote; and a backquote inside a backquote output that has no `\` before it. Set such a value on a line of its own first and use the plain variable, and write `$((...))` for `$[...]`. komando 0.32.0 and older read such an output as macOS `sh` does, so the commands of a `case` after `if`, `while` or `time` in it, which zsh runs, went unchecked.
- **Where the file system ignores case (macOS, Windows), `~/.DOCKER` is `~/.docker`** for the check of an AI agent's SQLite file in the login folders, as for komando's other checks.
- **The agent guard reads a `~` and a `$` as the shell hands them to the program.** A `~` or a `$` in quotes or after a backslash (`'~/x'`, `"\$HOME/x"`) is text: the program opens a folder named `~` or `$HOME` in the working folder. komando 0.32.0 and older read such a word as the home folder or the variable's value, so a line could reach komando's data, a login folder or an agent's guard files through a folder of that name. The guard now reads such a word both ways, and so a value of a variable or a command's output that starts with `~`, and an option's `=~/x`, which shells and programs read in different ways. What a command whose output the guard reads (`echo`, `printf`, `ls`, `realpath`, `readlink`, `dirname`, `mktemp`, `date`) prints for such a word names that folder too: `$(printf '~')/x` is `x` in the folder named `~`. `~+` and `~0` are the working folder; `~-`, `~N` and a folder zsh names (`~NAME`) are read as folders the guard cannot know. A `~` next to a quote or a backslash, which bash and zsh read in different ways (`~"/x"`, `''~/x`), is refused, in the command of a command output too. An assignment reads a `~` at the start of its value as the home folder, as the shell does, wherever the value is used later.
- **A `..` after a folder that a command on the same line can make or change goes up from a folder the agent guard cannot know.** The guard checks a whole line before any of it runs. A link made earlier on the line, a folder moved, removed, copied or linked over (`mv`, `rm`, `cp`, `ln -sf`), an archive unpacked, a git command that writes the work tree, a shell's script, and a command that runs alongside on a pipe, in the background, in a command's output or in a process substitution (`<(...)`) can each change where a later `..` goes, and so can a part a glob names or one that is not there when the guard checks the line. komando 0.32.0 and older read such a `..` from where the folder led when the guard checked the line. Now a name after it is refused when it may be komando's data, a key, a login folder or a guard file, a recursive read, a removal or a move of the folder itself is refused, and `cd`, `find` and a link to such a folder are read as unknown.
- **The agent guard refuses a line that holds one of the characters U+E000 to U+E002** (Unicode's private use area), which it uses to mark text while it reads a line.

### Known issues

- **Through `host ssh tunnel start NAME -D`, a server where komando cannot run a command refuses every name** (no `getent`, an account without a shell, a key limited to one command or to forwarding); addresses still work. [Tunnels](docs/features/tunnels.md#limits) says what to do.
- **On Windows on an Intel processor with AMX, an unexpected fault inside komando can end the program with a Go runtime message** (`fatal error: exception dispatched below goroutine stack bottom`). It is a fault in Go's Windows runtime ([Go issue 81238](https://github.com/golang/go/issues/81238)), not in komando; normal use does not take such a fault. It will be fixed when Go ships the fix.

## [0.32.0] - 2026-12-14

### Highlights

- **The desktop app on macOS answers a VPN server's questions at a sign-in through it** (`vpn KIND start --sign-in-to-app`, for the SSL kinds, OpenVPN, IPsec, L2TP and IKEv2): a password with none saved, a one-time code, a challenge, a choice or a notice goes to the app, and komando's own secrets never go on the channel.
- **A login that carries a person's answer is sent once** and may wait up to 120 seconds for a push approval on their phone; a login's body is never sent on to another host by a redirect.
- **A route's proxy connects a client to the route's network, not to the far end itself.** The proxy of `host ssh tunnel start NAME -D` and of a VPN's own session refuses the far end's loopback, link-local and metadata addresses and, on an SSH server, the server's own addresses, also when a name resolves there. A forward you save (`-L`) and a site saved through the server still reach what they name.
- **Scripts and AI agents.** One error code is added (`FAR_OWN_ADDRESS_DENIED`), the audit event `proxy.refused`, the feature word `sign_in_to_app_questions`, and the `reason` words `declined`, `bad_server_choice`, `password_change` and `vault_locked`; none is removed or renamed, and the output contract stays 3. Update with `komando update`; [the install page](docs/features/install.md#update-to-v0320) says what changed.

### Added

- **The desktop app answers a VPN server's questions: `vpn KIND start --sign-in-to-app` for `anyconnect`, `fortinet`, `f5`, `globalprotect`, `pulse`, `openvpn`, `ipsec`, `l2tp` and `ikev2` (macOS).** A password with none saved, a one-time code, a challenge, a choice or a notice goes to the app on the same channel as the sign-in page, as one `question` line (its kind, whether it is hidden, komando's label and the host it goes to are komando's; the server's words are cleaned and cut), and the app's line is the answer. A `waiting` line says the server holds the last answer (a push approval). Limits: 8 questions per server step, two steps, 5 minutes per answer, 4 KiB per answer, one answer per question; a failure ends the start with `VPN_LOGIN_FAILED` and a new `reason` where needed: `declined` (a declined notice) or `bad_server_choice` (options that look the same once cleaned, a kind komando does not show). komando's own secrets never go on the channel. `features` of `komando version -o json` lists `sign_in_to_app_questions`; the audit's record lists the kinds asked (`questions`), never a text or an answer.
- **A request that carries a person's answer may wait 120 seconds for a push approval, and is never sent again** (the SSL kinds): not after its time-out, not after a broken connection, as a second send is a second push on the phone. A redirect that would send a login's body to another host is refused, and a GlobalProtect gateway that was reached is never left for the next one, so a password does not go to a second gateway. A time-out ends the start with `VPN_LOGIN_FAILED`, `reason` `timeout`. After 3 seconds the person at the terminal is told the server waits, as the app is.
- **`AUDIT_UNAVAILABLE` for a locked vault says so in its details** (`reason`: `vault_locked`), with the hint of a locked vault instead of one about file permissions.

### Changed

- **A question of a sign-in through the app no longer stops the start**: the app is asked it (above). Before, `vpn globalprotect start --sign-in-to-app` stopped at a question with `VPN_LOGIN_REQUIRED`, `reason` `prompt`. A server that asks for a new password or a token's new PIN still stops it, with `reason` `password_change`: Pulse when its server says the password expired, AnyConnect when its form asks for a new password or PIN.
- **komando's own OpenVPN client waits up to 120 seconds for the server's options after its login when a person answers that login** (through the app or at the terminal), while the server holds them for a push approval; the login is sent once. Before, the whole first connection ended at 60 seconds, so an approval given later failed. With nobody to approve a push (a script, an agent), the limits stay as they were.
- **A GlobalProtect gateway's question and sign-in page name the gateway**, not the portal, as the host the answer goes to.
- **A route's proxy (`tunnel start -D`, a VPN's own session) no longer connects a client to the far end's own addresses** (`FAR_OWN_ADDRESS_DENIED`, new); a forward you save (`-L`) still reaches them.

### Fixed

- **`cluster kubernetes raw NAME -- cp POD:PATH DST` keeps to its size limit.** The copy from a pod is held in memory up to 512 MiB; the limit was not applied to the pod's stream, so a larger file was read in whole. Now it stops with `FILE_TOO_LARGE`.

### Known issues

- **Through `host ssh tunnel start NAME -D`, a server where komando cannot run a command refuses every name** (no `getent`, an account without a shell, a key limited to one command or to forwarding); addresses still work. [Tunnels](docs/features/tunnels.md#limits) says what to do.
- **On Windows on an Intel processor with AMX, an unexpected fault inside komando can end the program with a Go runtime message** (`fatal error: exception dispatched below goroutine stack bottom`). It is a fault in Go's Windows runtime ([Go issue 81238](https://github.com/golang/go/issues/81238)), not in komando; normal use does not take such a fault. It will be fixed when Go ships the fix.

## [0.31.0] - 2026-12-14

### Highlights

- **A VPN server's questions reach you at `vpn KIND start`, for komando's own OpenVPN, IPsec and SSL VPN clients.** OpenVPN's challenges, an IPsec server's question after the password and the SSL VPNs' second steps are asked at the terminal, each under a line that names the server and marked as its words, so a server cannot word a question as komando's own.
- **AnyConnect asks which group when the server offers more than one**, and `--auth-group` saves the group so a script connects without a question. Before, komando took the first group without a word.
- **The desktop app on macOS can show a GlobalProtect browser sign-in itself** (`vpn globalprotect start --sign-in-to-app`).
- **Scripts and AI agents.** One error code is added (`VPN_LOGIN_FAILED`), `VPN_LOGIN_REQUIRED` says why in `details.reason` and `details.asks`, `komando version -o json` lists `features`, and `vpn anyconnect show` gives `auth_group`; none is removed or renamed, and the output contract stays 3. Update with `komando update`; [the install page](docs/features/install.md#update-to-v0310) says what changed.

### Added

- **`vpn globalprotect start --sign-in-to-app`, for the desktop app on macOS: the app shows the browser sign-in itself.** The app passes a socketpair as descriptor 3; komando sends each sign-in page on it and takes back the address the sign-in ended on. A question of the sign-in (a password, a code) stops the start, so the app never asks for a secret; the channel's end, a wrong or late answer cancel it (`VPN_LOGIN_FAILED`, new; its details give a `reason`: `closed`, `timeout`, `not_taken`, `bad_answer`, `stopped` or `wrong_user`). It is refused for an AI agent, at a terminal, off macOS and for a VPN that signs in through openconnect. Nothing changes without the flag.
- **`VPN_LOGIN_REQUIRED` says why in its details** (`reason`: `no_terminal`, `agent`, `prompt`).
- **`komando version -o json` lists `features`** (`sign_in_to_app`, on macOS).
- **The audit's record of a VPN start says how its sign-in was shown** (`sign_in`: `app`, `window`, `paste` or `none`).
- **komando's own OpenVPN and IPsec clients ask a person the server's questions at `vpn KIND start`.** OpenVPN's `static-challenge` and its dynamic challenge (`CRV1`), and an IPsec server's XAUTH question after the password (a one-time code, an answer, the next code of a token), are shown at the terminal and the answer goes to the server; nothing of it is logged, audited or kept, and the saved password is not sent again for a challenge. A script or an agent that meets such a question stops with `VPN_LOGIN_REQUIRED`, `details.reason` `prompt` and `details.asks` the kind of question (`password`, `code`, `text`, `choice`, `notice`). On Windows such a question is not asked yet, and the stop says to type the code joined to the password where the server takes it.
- **AnyConnect asks which group to sign in to when the server offers more than one, and `--auth-group` saves it.** A person chooses at `vpn anyconnect start`; `vpn anyconnect add` and `edit` take `--auth-group` (the group's value, or its name as the list shows it), `show` says it as `auth_group`, `export` and `import` carry it, and `--unset auth-group` clears it. With nobody to choose and no saved group the start stops with `VPN_LOGIN_REQUIRED` (`details.asks` `choice`). A saved group the server does not offer ends the login, also when the server offers one group only.
- **An SSL VPN whose server asks something nobody is there to answer says what it asked**: a script's start stops with `VPN_LOGIN_REQUIRED`, `details.reason` `prompt` and `details.asks` the kind, and a GlobalProtect browser sign-in with nobody there says `details.asks` `browser`. Before, the stop gave no reason.

### Changed

- **A GlobalProtect VPN saved with a user takes only a sign-in for that user.** In komando's own window, by a pasted address and through the app alike, the user the sign-in names must be the saved one (`CORP\ana`, `ana@corp.example` and `ANA` are `ana`); another user stops the start with `VPN_LOGIN_FAILED`. Before, a sign-in as anyone was taken. A VPN saved without a user is not affected.
- **A VPN server's question at the terminal names the server and shows its words as the server's.** The question's text is under a line such as `vpn.corp.example asks, in its own words:`, each of its lines marked `  | `, and the last line is komando's own label (`One-time code or answer:`, `Password for ana at vpn.corp.example:`); a choice says which server offers it, and a sign-in notice which server shows it. Before, the server's text was the prompt itself, so a server could word a question as komando's own (`Vault passphrase:`). An answer to a password question is always typed hidden.
- **An AnyConnect field asked after the password has the kind of its field**: a password field is a `password` question and a text field a `text` question (before, both were a `code`).
- **A server's words at the terminal cannot pass as komando's.** Runs of spaces are one space, zero-width and other invisible characters are dropped, and komando wraps a long line itself by screen columns (wide characters count two), so every row keeps the server's mark; text past the limit ends in `...`. A choice whose options look the same on screen is refused.
- **The time a person takes to answer an OpenVPN challenge is not counted against the connection.** Each connection of komando's own OpenVPN client has its own limit (at least 60 seconds, or the `connect_timeout` setting when longer), and `vpn KIND start` waits 15 seconds more than that limit for the VPN's background session, starting again after each answer. Before, the time to answer a challenge ran on the login's one limit, and a slow answer ended the login.

### Fixed

- **AnyConnect no longer takes the first group of the sign-in form without a word.** It asks, or uses the saved `--auth-group`.
- **An OpenVPN profile saved with a user and no saved password says it needs a person** (`mfa` and `needs_login` are true), as the other kinds do. Before, `show` and `status` said false while the start asked for the password anyway.

### Known issues

- **On Windows on an Intel processor with AMX, an unexpected fault inside komando can end the program with a Go runtime message** (`fatal error: exception dispatched below goroutine stack bottom`). It is a fault in Go's Windows runtime ([Go issue 81238](https://github.com/golang/go/issues/81238)), not in komando; normal use does not take such a fault. It will be fixed when Go ships the fix.

## [0.30.2] - 2026-12-13

### Highlights

- **A GlobalProtect browser sign-in always gives you a page to start from.** A portal that starts the sign-in with a form, on a computer with no Chrome, Edge, Brave or Chromium, left you with nothing; komando now shows the form once on an address on `127.0.0.1`, opens it and prints it.
- **Over SSH, or on Linux with no display, a sign-in opens no window you cannot see.** komando prints the address to open in your own browser and waits for the pasted result.
- **`vpn KIND status` says which VPNs need a person to log in** (`needs_login`).
- **Scripts and AI agents.** One JSON field is added (`needs_login`); none is removed or renamed, and the output contract stays 3. Update with `komando update`; [the install page](docs/features/install.md#update-to-v0302) says what changed.

### Added

- **`vpn KIND status` says `needs_login` for each VPN**: whether connecting it needs a person to log in (MFA or a browser sign-in, or a user with no saved password), as the start decides. A VPN that is down and needs one says how to connect it in `detail`. Before, only `mfa` said it, and a VPN with a user and no saved password looked as if it connected by itself.

### Fixed

- **A GlobalProtect sign-in that the portal starts with a form no longer leaves you without a page.** With no Chrome, Edge, Brave or Chromium on the computer, komando wrote the form to a file, said the sign-in opened in your browser, opened nothing and printed no address. It now shows the form once on an address on `127.0.0.1`, as a page with an origin of its own that reaches no other service's cookies there, opens it and prints it (`komando: sign in at ...`).
- **Over SSH, or on Linux with no display, a browser sign-in opens no window and starts no browser on a screen you do not see.** komando prints the address to open in your own browser and waits for the pasted result, as it does without a Chrome-family browser, and names the port forward for an address on `127.0.0.1`.

### Known issues

- **On Windows on an Intel processor with AMX, an unexpected fault inside komando can end the program with a Go runtime message** (`fatal error: exception dispatched below goroutine stack bottom`). It is a fault in Go's Windows runtime ([Go issue 81238](https://github.com/golang/go/issues/81238)), not in komando; normal use does not take such a fault. It will be fixed when Go ships the fix.

## [0.30.1] - 2026-12-13

### Highlights

- **An address or a value typed in the wrong place is no longer repeated in an error, a hint, a warning, a stop or the audit record.** A URL is shown by its scheme and hosts, and a flag that does not take a value is named by what it takes, not by what was typed.
- **`list`, `show`, `status`, `export` and `test` stay fast with thousands of entries.** They read the store fewer times, and the output is no longer copied once for every hidden value. With 10000 entries `show` and `status` take about 70% less time, `list` about a third less.
- **Scripts and AI agents.** No command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. The text of an error that repeated a typed URL, a login name or a flag's value is different (it names the scheme and hosts, or the flag and what it takes); a script that matches an error by its code is not affected. Update with `komando update`; [the install page](docs/features/install.md#update-to-v0301) says what changed.

### Fixed

- **`list`, `show`, `status`, `export` and `test` read the store fewer times, and a hidden value costs the output one copy, not one per value.** A `list` made 7 scans of the safety rows and now makes 3, a `test` of 20 servers 110 and now 44; a server's groups are found in one pass instead of one pass per server; the check that a cached store handle's key is current no longer scans the safety rows; the look for idle VPN sessions reads `runtime.json` first and the inventory only when a session is running; and the output is copied for a hidden value only when the value is in it. With 10000 entries: `show` 987 to 301 ms, `status` 670 to 198, `list` 1864 to 1237, a per-kind list 1035 to 506, `test` of 20 servers 3.4 to 1.3 s. The update notice's copy is repaired by the next command that reads the store. The results of every command are the same.

### Security

- **An address or a value typed in the wrong place is no longer repeated.** The errors below used to repeat the text as typed: a URL's login name, its path, its query (a `?token=`, a `?sig=`) and a password `url.Parse` reads as a port and a path (`app:123/secret@db`). The printed answer already hid a typed `user:password`; the message itself now holds none of it.
  - A conn URL of another provider in an `add` or an `edit --url`, for every type and the site type, is refused with `WRONG_KIND` naming the URL by its scheme and hosts (`postgres://db2 is a postgres URL`).
  - A URL given anywhere on the command line before `--`, as a name, a target, an argument or a flag's value, or filled in by the menu or a form, is shown by its scheme and hosts in every error, hint, warning and stop of that command and in its audit record, whichever code wrote the text (a name or a target that is not found, a group, a setting, a rule, a topic, the "nothing to change" example, the "did you mean" line). In an `add` or a `rename`, a URL where the name goes is not repeated at all. The audit's record of what ran on a server or in a database (`remote`, `sql`) keeps the text as it ran, matching its hash.
  - The stop on where a conn's login goes (an AI agent's add or edit of a conn that asks for a typed password, or of one that sends a stored password) names the hosts and the values of the settings that say where and how (`host=`, `sslmode=`, `ca=`, `sasl=` and the like); other settings by their names only. The stop for a change of the user in a conn's URL names the user, now and before: it is the account the person types the password of, and the stop is about it.
  - The audit record of a stopped command keeps a URL's scheme and hosts in its command line.
  - The flag parser repeats no value: a short flag the command does not have is named by its letter (`-pSECRET`, the mysql habit), and a flag given a value it does not take (`--ask-password=SECRET`) is named with what it takes. A value of digits only, a count, may still be named.
  - The errors about a conn URL's options name the option and what it takes, not the value typed: NATS `creds=` and `tls=`, `ca=`, `tls=` and `sasl=` of the other kinds, Redis `cluster=` and `sentinel_auth=`, SQL Server, Oracle, SQS and BigQuery options, the paths of Snowflake, BigQuery, ClickHouse and SQL Server URLs, the region, project and paths of SQS and Pub/Sub URLs, the user of a NATS URL with `creds=` and the domains of an SMB URL.
  - Audit records written before stay as they are.

### Known issues

- **On Windows on an Intel processor with AMX, an unexpected fault inside komando can end the program with a Go runtime message** (`fatal error: exception dispatched below goroutine stack bottom`). It is a fault in Go's Windows runtime ([Go issue 81238](https://github.com/golang/go/issues/81238)), not in komando; normal use does not take such a fault. It will be fixed when Go ships the fix.

## [0.30.0] - 2026-12-12

### Highlights

- **Save a web page by name, with the route that reaches it.** `komando site web add`, `edit`, `list`, `show`, `remove`, `rename` and `test` keep a page's address and `--via` route like any other entry. The address holds no user name or password, and `list` and `show` print its `origin`.
- **The edit of a database, cache, queue, storage, cluster, registry or site entry takes several names or a selector, as `host ssh edit` does.** Protection can be turned off on entries that share one server.
- **The proxy komando serves for a route checks where a connection goes before it makes it.** A destination that is this computer is refused with the new error `OWN_ADDRESS_DENIED`.
- **Built with Go 1.27.5**, with `golang.org/x/net` and `github.com/pkg/sftp` updated for the security issues they fix.
- **Scripts and AI agents.** No command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. Two error codes (`SITE_URL_INVALID`, `OWN_ADDRESS_DENIED`) and one JSON field (`origin`) are new. `edit --url` of a saved entry now stops with `WRONG_KIND` where it used to change the entry's provider. A route's proxy refuses a destination that is this computer (SOCKS reply "not allowed"). Update with `komando update`; [the install page](docs/features/install.md#update-to-v0300) says what changed.

### Added

- **`komando site web` saves a web page by name, with the route that reaches it.** `site web add`, `edit`, `list`, `show`, `remove`, `rename` and `test` keep a page's address and `--via` route, groups, tags and notes like any other entry, so `komando list` shows it, a server or VPN that a site goes through cannot be removed while the site names it, and `site web test` checks that the route is up and the host answers on its port without sending a request to the page. The address holds no user name or password (`SITE_URL_INVALID`), and the JSON of `list`, `show` and `add` gains `origin`: the scheme, host and port, in one spelling. [Web sites](docs/features/sites.md).
- **The edit of a database, cache, queue, storage, cluster, registry or site entry takes several names or a selector, as `host ssh edit` does.** `komando database postgres edit pg1 pg2 --protected=false` changes both in one change, behind one yes. Several at once take the marks only (`--protected`, `--notes`, `--label`, `--add-group`, `--rm-group`, `--add-tag`, `--rm-tag`, `--unset notes` or `protected`); where and how komando reaches an entry is still edited one entry at a time, and stops with `USAGE` otherwise.

### Changed

- **`edit --url` of a saved database, cache, queue, storage, cluster, registry or site keeps its provider.** A URL of another provider or type stops with `WRONG_KIND` and a hint, as the help of `--url` already said, instead of turning the entry into another kind.

### Fixed

- **The proxy komando serves for a route checks where a connection goes before it makes it.** For a `system` VPN, a Tailscale VPN and a SOCKS or HTTP proxy VPN on this computer, a tunnel started with `-D` and the proxy of a VPN session refuse a destination that is an address of this computer (as written, or as a name resolves, by the ssh-gate's own check) with the new error `OWN_ADDRESS_DENIED`; a forward (`-L`) over them is checked too. A Tailscale session that an older komando started is stopped and started again when a tunnel asks for it. The page [VPNs](docs/features/vpn.md) lists which routes are checked.
- **Protection can be turned off on entries that share one server.** `edit NAME --protected=false` and `--unset protected` answered "nothing to change" when another entry of the same server or resource was protected: the edit copied that entry's mark back, every entry did the same, and none could be unprotected. The edit now takes the entry's own mark off, with the same yes as before. The entry stays protected while another entry there keeps its mark (a second name for the same address, or a server and an `sftp://` entry to it), and the edit names exactly the entries the guard counts and the edits that clear them all. An edit that leaves protection alone no longer copies a twin's mark onto the entry either; an edit that moves an entry to a protected server or resource still does, as `add` does. Servers (`host ssh edit`) follow the same rule.

### Security

- **Built with Go 1.27.5.** It fixes the standard library's security issues in `encoding/json`, `encoding/json/v2`, `mime`, `mime/multipart` and `net/http` (among them GO-2026-7037 and GO-2026-7038). Building from source now needs Go 1.27.5 or newer.
- **`golang.org/x/net` v0.64.0 and `github.com/pkg/sftp` v1.13.13.** They fix GO-2026-7051 (long work on a crafted host name in the proxy settings), GO-2026-7052 and GO-2026-7077. `golang.org/x/crypto` moves to v0.60.0 with them.

### Known issues

- **On Windows on an Intel processor with AMX, an unexpected fault inside komando can end the program with a Go runtime message** (`fatal error: exception dispatched below goroutine stack bottom`). It is a fault in Go's Windows runtime ([Go issue 81238](https://github.com/golang/go/issues/81238)), not in komando; normal use does not take such a fault. It will be fixed when Go ships the fix.

## [0.29.0] - 2026-12-09

### Highlights

- **An error, a hint and the audit log no longer repeat a password typed where it does not belong.** A conn URL that does not parse, a login name written `user:password`, an address written `user:password@host` and a password in a conn URL's query are refused or shown without the text.
- **The ssh-gate's check for a target on this computer covers every command that connects to a saved conn.**
- **`--env` refuses a value written as a reference to another secret store.** Only `credential:NAME` is read there; the docs now say so.
- **A page lists the JSON answers of backup, restore, `user add`, `user edit` and the queue commands.**
- **Scripts and AI agents.** No command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. A script that passes a reference to another store in `--env` now stops with `USAGE`, and a gate key is refused more commands on its own computer. Update with `komando update` ([Update to v0.29.0](docs/features/install.md#update-to-v0290)).

### Added

- **A page lists the JSON answers of backup, restore, `user add`, `user edit` and the queue commands.** `docs/features/answers.md` has the fields of `data` for `queue ... info`, `topic list`, `show`, `create` and `delete`, `message list`, `create` and `delete`, `consumer list` and `show`, and for `database ... backup` and `restore`, with each field's type, the engine that has it and the comment of the field in the code, and what a dry run adds to `meta`. The tables are made from the Go types by a test, so a field that is added, renamed or removed changes the page, and the answers of backup, restore and a user change are recorded in the shape file the output contract is held against. No behaviour changes.

### Fixed

- **An error no longer repeats a password typed where it does not belong.** A conn URL that does not parse (a space in the password, a bad port, a bad escape), a login name written `user:password`, and an address written `user:password@host` were refused with a message that repeated the text, and so did the "did you mean" hint, an ad-hoc target and a name that was not found, in any command that takes them. The messages say what is wrong without the value, and what an error or the audit log is about to show is checked for a password once more before it is written. A password in a conn URL's query written after a `;` is refused like one after `&`.
- **The ssh-gate's check that a command does not act on this computer covers every command that connects to a saved conn, and a command it cannot place is refused.** A key (read-only or full) is refused a command on a conn that is this computer, through a VPN too. A command that names no target and is not on komando's own records is refused instead of run, so a command added later is checked without a line of its own.
- **`--env` refuses a value written as a reference to another secret store.** Only `credential:NAME` is read in `--env` (`credential run`, `host ssh exec`, the `--env` of a server). A value written `env:VAR`, `file:PATH`, `vault:`, `aws-sm:`, `gcp-sm:`, `azure-kv:`, `op://`, `bw://` or `kdbx:` was accepted without an error and handed to the program or the server as that text. It now stops with `USAGE`, which names the key, the prefix and `credential:NAME` and does not repeat the value; a `file://` URL and a value that only holds a prefix stay plain. The docs said these references were read: the servers, secrets, cloud and databases pages now say what is read, and the table of stores and their logins moved to `docs/design/outside-secret-stores.md` for the providers that are meant to come under `credential`.

## [0.28.0] - 2026-12-08

### Highlights

- **`komando list` says more about each row.** Every row carries the entry's labels (with its tags), a server's row says how komando reaches it (`ssh` or `winrm`), and every row says when the entry was added, so an app or a script filters and sorts the list without a `show` per entry.
- **For an AI agent, more cache commands ask a person before they answer.** A cache command whose answer tells whether a guessed value, member, field or channel exists asks, as a value read does; so does the one `stats` group of memcached that lists client addresses. The approval window of a destructive cache command now says when its reply can hold stored data. The cache page of the docs lists what asks and what stays free, and no longer lists `DEL` and memcached `delete` among the free writes: both delete keys and ask.
- **Scripts and AI agents.** Three new JSON fields on `list` rows (`labels`, `transport`, `created_at`) and a `LABELS` column in the text table. For an AI agent, more `raw` cache commands stop with `POLICY_BLOCKED` until a person allows them. No command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. Update with `komando update` ([Update to v0.28.0](docs/features/install.md#update-to-v0280)).

### Added

- **`komando list` rows carry labels, and a server's row says how komando reaches it.** Every row has the entry's `labels` (with its `tags`, as `host show` and `conn show` have them), a server's row `transport` (`ssh` or `winrm`), and every row `created_at` (RFC 3339, UTC; left out when the store has no time for an entry), so an app filters and sorts the list without a `show` per entry. The text table gains a `LABELS` column.

### Changed

- **For an AI agent, a cache command whose answer confirms a guess asks a person.** It covers the writes that answer with a count or a yes or no about a member, field, value or ID named in the command, `SET` with a condition on the stored value, a publish to a named channel, a length read that answers 0 for a field that is not there, and the memcached `stats` group that lists client addresses. They take the gate of a value read: `--allow-dangerous` and a person's yes in the approval window (`--yes` too on a protected conn). Plain `stats`, its counters and the writes that answer only OK, a length or an ID stay free, and a `stats` group added later asks by default; the cache page of the docs lists them.
- **The approval window of a destructive cache command says when its reply can hold stored data.** `GETDEL` and `EVAL` show "its reply can hold stored data, which the agent then reads" with their reason.
- **The unit tests of the CLI run in three parts in CI, and two long tests are faster.** For contributors: the dry-run walk and the stored-copies property test have a part of their own, and `TestRemovedGone` tries a pattern only on a line that holds its words (92 s to 29 s on a Mac). The walk also names the hidden commands it leaves out, so a new hidden command is looked at or named.

### Fixed

- **The cache page of the docs said `DEL` and memcached `delete` stay free with `--write`.** Both delete keys and ask a person for an AI agent; the page now says so.

## [0.27.0] - 2026-12-08

### Highlights

- **Browse a Redis cache without a hundred raw calls.** `komando cache redis key list` lists keys a page at a time with SCAN, with each key's type, time to live and size on request, and `key read` prints one value by its type within a byte budget ([List keys and read a value](docs/features/caches.md#list-keys-and-read-a-value-redis)).
- **For AI agents, reading values asks a person.** `key list`, `key read`, a `raw` command whose reply can hold key names or values, and `queue ... message list` need `--allow-dangerous` and a person's yes in the approval window; reads of sizes and state stay free. An agent's dry run shows the plan and reaches no server where the real run would ask a person first.
- **Scripts and AI agents.** Two new commands (`cache redis key list`, `key read`), one new flag (`doctor --remove-old-copies`, for a person) and one new error code (`STORE_REPAIR_REQUIRED`). For an AI agent, `raw` commands whose reply can hold stored data and `message list` now stop with `POLICY_BLOCKED` until a person allows them, and an agent's dry run of a command a person must allow prints `{conn, risk, dry_run, note}` instead of the server's preview. No command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. Update with `komando update` ([Update to v0.27.0](docs/features/install.md#update-to-v0270)).

### Added

- **`komando cache redis key list` and `key read`: browse a Redis cache.** `key list` lists keys a page at a time with SCAN (never KEYS): `--pattern`, `--limit` (100, at most 1000), `--cursor` to go on, and `--details` for each key's type, time to live, memory and length in two round trips per page (at most 100 keys; on Redis 7.2 and later without touching the keys' LRU or LFU data); a key that never expires says `expires: never`. A page is time-boxed (`--timeout`, else 10 s) and a Cluster is scanned master by master. `key read` prints one value by its type, at most `--count` items, within one byte budget for the whole value (`--max-bytes`, 64 KiB), checked before each read where the server can tell a size and best effort for collections (a read takes at most 16 items); a cut value says `truncated`. For an AI agent both are as strict as a destructive query (`--allow-dangerous` and a person's yes, also `--yes` on a protected conn); for a person and the Mac app they are reads. They hide what `raw` hides ([List keys and read a value](docs/features/caches.md#list-keys-and-read-a-value-redis)). A table of 100 keys was about 300 `raw` calls.
- **`komando doctor --remove-old-copies` removes the old copies of the store komando left beside it.** The backups of the move to format 3 (`store-v0-17-backup-*.db`) and the copies a repair makes first (`store.db.before-*`) hold every secret as it was then, and komando never removes them on its own. The flag shows each with its kind, size and age and removes them after a person's yes at a terminal; `--dry-run` shows them only, and an AI agent or a script is refused. While the store does not open, or `store.db` is missing, nothing is removed (`STORE_REPAIR_REQUIRED`): an old copy may then be the only way back. `komando doctor` names each old copy with its age, this command and the line that removes that one file, its full path quoted; an AI agent is told to ask the person.

### Changed

- **For an AI agent, reading values from a cache or a queue asks a person, as key read does.** `cache redis raw` and `cache memcached raw` commands whose reply can hold key names, values or other clients' data (a read, or a write that returns the value such as `GETEX` or a pop), and `queue ... message list`, need `--allow-dangerous` and your yes in the approval window (`--yes` too on a protected conn). Reads of sizes and state (`PING`, `INFO`, `TYPE`, `TTL`, `STRLEN`, `MEMORY USAGE`, memcached `stats`) and writes that answer only OK, a count or an ID (`SET`, `DEL`, `EXPIRE`, memcached `set`) stay free; the docs list them. For you, every read is a read.
- **A store made on a computer without a keychain says where its key is, and a person may choose a passphrase first.** When komando cannot use a keychain (there is none, or it could not be read) and `KOMANDO_VAULT_PASS` is not set, a person at a terminal is asked, as the first change makes the store, whether to protect it with a passphrase instead of `store.key`; the question says that every script, cron job and CI run on that computer then needs `KOMANDO_VAULT_PASS` set, and no (the default) keeps the key file. An AI agent, a script, CI and `--yes` are never asked. A store that gets its key in `store.key` is named in a warning of the command that made it, in the words `komando doctor` uses; an AI agent's words tell it to ask the person to run `komando config vault passphrase`. Nothing changes on a computer whose keychain answers.

### Fixed

- **An AI agent's dry run sends nothing where the real run needs a person's yes.** A dry run opens no window, so it shows the plan and now also reaches no cache, queue, bucket or registry, opens no write transaction on a database, and runs no kubeconfig login program when the real run would ask a person or stop first. A person's dry run still shows the server's preview. For an AI agent, the dry-run JSON of such a command on a cache, queue, bucket or registry is the plan alone: `{conn, risk, dry_run, note}`.
- **The words about a key file komando no longer needs say who deletes it.** `komando vpn wireguard add` and `komando vpn openvpn add` tell a person to delete the config file that still holds the keys themselves, and tell an AI agent to ask the person to delete it by hand. The guard's refusal of an agent's `rm`, `unlink`, `shred` or `trash` of a file of keys, and of `rm -r` of a folder komando keeps from agents, says the same instead of asking the agent to ask for something from the file.

## [0.26.2] - 2026-12-07

### Highlights

- **The repair of a name two credentials share renames the key.** When a key shares its name with a password or a token, `komando doctor --credential-duplicates` now always offers the key for a new name, so what uses the name keeps the password or the token. Before, the record changed last was offered, which could be the password.
- **Scripts and AI agents.** No command, flag, error code, exit code or JSON field changes, and the output contract stays 3. Update with `komando update` ([Update to v0.26.2](docs/features/install.md#update-to-v0262)).

### Fixed

- **`komando doctor --credential-duplicates` takes the key as the newer record of a key and a password or a token.** It took the record changed last, so a password saved again after its name was shared, or a change of the vault's key, made the password the record to rename, and every entry that uses the name by name would have moved to the key. Only a key could take another credential's name, so the key is now the newer one whatever its change time; between records of one kind the change time still decides.

## [0.26.1] - 2026-12-07

### Highlights

- **A store where two credentials share a name opens again.** From v0.18.0, a new key could take the name of a password or a token. The store then held two credentials with one name, and every command stopped with `STATE_CORRUPT`, as if the store had been changed outside komando. komando now refuses such a name, says which records share one, and repairs it with `komando doctor --credential-duplicates`; nothing is lost.
- **Scripts and AI agents.** One new error code (`CREDENTIAL_EXISTS`, exit 8) and two new `doctor` flags (`--credential-duplicates`, `--rename`) that only a person at a terminal may run; no command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. Update with `komando update` ([Update to v0.26.1](docs/features/install.md#update-to-v0261)).

### Fixed

- **A name two credentials share no longer locks the saved data.** Keys, passwords and tokens share one list of names, but a new or renamed key was checked against the other keys only, so from v0.18.0 a key could take a password's or a token's name. The store then held two credentials with one name, and every command stopped with `STATE_CORRUPT` ("store was changed outside komando"), although nothing outside komando had changed it. That `STATE_CORRUPT` now names the two records by ID, never the name, and names the repair.
- **The store refuses a name another credential has.** A key over a password's or a token's name is refused with `CREDENTIAL_EXISTS` (exit 8), in a dry run too, and no write keeps two credentials with one name.
- **`komando doctor --credential-duplicates` lists and repairs such a pair**, for a person in their own terminal. To repair a store that stopped:
  1. Update komando (`komando update`).
  2. List: `komando doctor --credential-duplicates` shows each name two records share, which record is newer, and what uses each record.
  3. Dry run: `komando doctor --credential-duplicates --rename RECORD-ID=NEW-NAME --dry-run`, with the ID of the newer record and a name of your choice, shows what would change and writes nothing.
  4. Real run: the same line without `--dry-run`. komando shows the plan, asks, copies `store.db` first and reads the copy back, then gives the newer record its new name. The older record keeps the name, so what uses the name reaches it as before; a value is sealed again under its new name; nothing is deleted.
  5. Check: `komando host ssh list` answers again and `komando doctor --credential-duplicates` finds nothing to repair. The copy, `store.db.before-credential-rename-...` beside `store.db`, holds every secret of the store: delete it yourself once komando works.
- **`komando` alone says when its saved data does not open.** At a terminal it fell back to the plain help with no word why, which read like an old or empty komando. It now says, in one line above the help, that the saved data does not open, that nothing is lost by waiting, and which `komando doctor` command tells why. Scripts, AI agents and piped output get no such line.

## [0.26.0] - 2026-12-07

### Highlights

- **`komando` alone tells you when a newer release is out.** At a terminal, under its first line, one line names the newer release and the command to update; nothing when komando is up to date. To know, komando asks GitHub at most once a day for the newest release's tag, in the background, sending nothing but komando's version; never for a script, an AI agent, CI or root. Turn it off with `komando config set update_notice off`, or `KOMANDO_UPDATE_NOTICE=off` for one environment ([When a newer release is out](docs/features/install.md#when-a-newer-release-is-out)).
- **Scripts and AI agents.** One new field (`data.newest` of `komando version -o json`), one new setting (`update_notice`) and two environment variables (`KOMANDO_UPDATE_NOTICE`, `KOMANDO_UPDATE_CHECK`); no command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. `komando version` no longer opens the store. Update with `komando update` ([Update to v0.26.0](docs/features/install.md#update-to-v0260)).

### Added

- **`komando` alone says when a newer release is out.** Under its first line, at a terminal, one line names the newer release and the command to update; nothing when komando is up to date. To know, komando asks GitHub at most once a day for the newest release's tag (the request `komando update` makes, sending nothing but komando's version), in the background, when you run `komando` alone or `komando version` at a terminal, never for a script, an AI agent, CI or root; it goes through your `HTTPS_PROXY`, and no command waits for it. Only a text that is a release tag is shown, and komando never downloads or runs anything for it ([When a newer release is out](docs/features/install.md#when-a-newer-release-is-out)).
- **`komando version -o json` gives the newest release komando heard of** (`newest`: `tag`, `newer`, `checked_at`), without a network call, for an app's Check for Updates; an app that shows it sets `KOMANDO_UPDATE_CHECK=1` so that `version` may start the daily request. `komando version` no longer opens the store.
- **`update_notice`** (`on`, `off`) turns the line and the daily request off; `KOMANDO_UPDATE_NOTICE=off` (also `0` or `false`) does for one environment. The setting is kept in the store, with a copy in `newest.notice` that the notice reads without opening the store.

## [0.25.1] - 2026-12-07

### Highlights

- **`komando doctor` answers in a fraction of a second again with many credentials.** Its check for secrets that are common words read the whole vault once more for every saved credential, so with about a hundred credentials it took seconds on a busy Mac, and the Mac app runs `doctor` when it opens. It now reads the vault once and names the same secrets.
- **Scripts and AI agents.** No command, flag, error code, exit code or JSON field changes, and the output contract stays 3. Update with `komando update` ([Update to v0.25.1](docs/features/install.md#update-to-v0251)).

### Fixed

- **`komando doctor` answers in a fraction of a second again with many credentials.** Its check for secrets that are common words read the whole vault once more for every saved credential; with about a hundred credentials that took seconds on a busy Mac (6 to 9.5 s seen), and the Mac app runs `doctor` when it opens. It now reads the vault once and names the same secrets. No command, flag, error code, exit code or JSON field changes.

## [0.25.0] - 2026-12-06

### Highlights

- **An app or a script can read again only after a change.** `komando status --changed` prints a stamp that moves when komando's records or what runs may have changed. It is worked out from the files alone and never opens the store, so it costs about one start of komando. The Mac app can then show a change made in a terminal within seconds, without reading every list again ([Read again only after a change](docs/features/commands.md#read-again-only-after-a-change)).
- **Scripts and AI agents.** One new flag (`status --changed`) and one new field (`data.stamp`); no command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. Update with `komando update` ([Update to v0.25.0](docs/features/install.md#update-to-v0250)).

### Added

- **`komando status --changed`: read again only after a change.** It prints a stamp (`data.stamp` in JSON, the stamp alone in text) that moves when komando's records or what runs may have changed: a write, a VPN, tunnel or login that starts or ends through komando, a restore, a store move, an update of komando. It is worked out from the files alone and never opens the store, so it asks for no key or passphrase and costs about one start of komando. An app or a script keeps the last stamp and reads the rest again only when it is new. It is a hint for redrawing, not a check: read again on a slow timer too, and use `komando status` to see whether a VPN or tunnel still runs ([Read again only after a change](docs/features/commands.md#read-again-only-after-a-change)). A new flag and a new field; the output contract stays 3.

## [0.24.1] - 2026-12-06

### Highlights

- **Commands answer faster when many credentials are saved.** Before printing a result, komando hides every value in its vault from the output, and it read the whole vault again for each value: with about a hundred credentials that added up to a second to every command, and more on a busy Mac. It now reads the vault once; the same values are hidden. The Mac app, which runs several commands to draw a screen, opens faster.
- **Scripts and AI agents.** No command, flag, error code, exit code or JSON field changes, and the output contract stays 3. Update with `komando update` ([Update to v0.24.1](docs/features/install.md#update-to-v0241)).

### Fixed

- **A command that prints its result no longer reads the vault once for every saved credential.** Before printing, komando takes every value in the vault to hide it from the output; it read the whole vault again for each value, so a store with about a hundred credentials took about 0.3 seconds on an idle Mac, and seconds on a busy one, after the command's own work, on every command. It now reads the vault once. The same values are hidden in the same forms; nothing else changes (performance only, no change for scripts or agents).

## [0.24.0] - 2026-12-05

### Highlights

- **The agent guard refuses a shell line it cannot read with certainty, and asks for the plain form.** For an AI agent, a program word that is a value it cannot read, a glob or a `{a,b}` list as the program, a variable read by a name the line builds, a list of variable names and the other shapes under "Changed for scripts and agents" are refused, with what the guard could not read and what to write instead. The guard reads a line's text: it cannot promise that no line gets past it.
- **The agent guard reads more of what a line does.** A variable that holds a printer's output or text the line writes, the program after an assigned command output or a redirection to a descriptor a variable names, and backquotes nested in backquotes are read; a hook input the guard cannot read is refused (see Security).
- **Scripts and AI agents.** No command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. An AI agent writes the program's name or path plainly and reads one variable by its name; nothing changes for a person. Update with `komando update`, then run `komando agent skill install` and `komando doctor` ([Update to v0.24.0](docs/features/install.md#update-to-v0240)).

### Changed for scripts and agents

- **The agent guard refuses more lines it cannot read with certainty, and asks for the plain form.** For an AI agent's shell line, the guard now refuses these shapes: a program word that is a value it cannot read before the line runs (`$EDITOR notes.txt`, `${GO:-go} test ./...`, `"$(go env GOPATH)/bin/golangci-lint" run`); a glob, a `{a,b}` list or zsh's `=NAME` as the program; a variable read by a name the line builds (`${!NAME}` and its operator forms, `${!1}`, `${!#}`, `${!@}` and `${!*}`, a nameref that `declare`, `typeset` or `local` makes to a name the line builds, zsh's `(P)` flag); an assignment to an element of a shell's command table (`functions[...]=`, `aliases[...]=`, `BASH_ALIASES[...]=`, `BASH_CMDS[...]=`); `find` with `-exec`, `-execdir` or `-ok` and `{}` as the program; code given to an interpreter, awk or jq that reads the whole environment by a spelling the guard knows (`os.environ`, `process.env`, `%ENV`, `ENV.to_h`, a loop over awk's `ENVIRON`, jq's `env`); a list of variable names (bash's `compgen -e`, `-v`, `-A variable`, `-A export` or `-A arrayvar`, zsh's `set +`); a line with arithmetic in a form the guard knows (`(( ))`, `$(( ))`, `let`, an integer variable, a `[[ ]]` number test) and an array index with a command in it; `read`, `mapfile` or `readarray` that take text the line writes in a way the guard cannot follow (`-d`, `-n`, `-N`, a backslash without `-r`, a separator the line sets for several names, a printer's pipe into an array), and a part of an array they fill whose name follows `${` or `$` directly (a slice such as `${A[@]:1}`, another operator after the subscript, zsh's range `${A[2,3]}` or `$A[2,3]`); and a line with a quote or a `$( )` left open. A line that such code hands a shell written out as a string (`os.system("...")`, awk's `system("...")`) is read like a line. The refusal says what it could not read and what to write.
  - **What the guard can promise:** it reads a line's text and cannot promise that no line gets past it. These refusals close the shapes named here, not every way to write them; the rest of the guard is unchanged.
  - **What you must change:** an agent writes the program's name or its full path (`go test ./...`, `~/go/bin/golangci-lint run`), the variable's name, and reads one environment variable by its name (`os.environ["HOME"]`, `process.env.HOME`). A value the line or the environment sets stays allowed (`X=ls; $X -la`, `"$HOME/bin/tool"`), and so does a language's own lookup on a line by itself (`"$(command -v python3)" -c 'print(1)'`).
  - **Nothing changes for a person:** the guard runs only for AI agents.

### Security

- **The agent guard reads a variable that holds a command's output or text the line writes.** These variables are read: one assigned the output of `echo`, `printf`, `ls`, `realpath`, `readlink` or `dirname` (also behind `command` or `builtin`, named by their path, or run by a function the line defines); one that `printf -v` sets; and one that `read`, `mapfile` or `readarray` set from a here-string or a here-document on the line, or from such a printer whose output a plain `|` pipe gives to `read`, to a `while` loop, a brace group or a subshell that starts with it. Where the line uses such a variable as `$NAME`, `${NAME}`, zsh's `${=NAME}`, the whole array or one element, a protected file named there is refused and its words reach the program they are given to, so a shell's `-c` line held in it is read. A part of such an array whose name follows `${` or `$` directly is refused: a slice (`${A[@]:1}`), another operator after the subscript, or zsh's range (`${A[2,3]}`, `$A[2,3]`). A variable that gets its value any other way (another command's output, a file, a process substitution, a function, `eval`) is read as written: the guard does not know its value.
- **The agent guard reads the program after an assigned command output.** Text glued to the output in the same word, or a shell operator the output printed, moved the word the guard took as the program.
- **The agent guard reads the program after a redirection to a descriptor a variable names.** With `{fd}>file` in front of the program, the guard took `{fd}` for the program.
- **The agent guard reads a command in backquotes nested in backquotes.** A backquote escaped inside backquotes opens a command the shell runs; the guard read it as text.
- **A hook input the agent guard cannot read is refused.** A read error, text that is not JSON, JSON whose shape cannot hold Claude Code's tool call (an array, a string, a number, a top-level field of another type), or a Claude Code Bash call whose command is not text let the call through before.

## [0.23.1] - 2026-12-04

### Highlights

- **`host ssh exec` no longer takes a session's output as whole while it is still being written.** Since v0.18.0, `host ssh exec` on one Linux or Unix server (without `--pty`, also with `--script` or `--read-only`) and `--attach` could return an empty or short output, with the run's exit code and no warning, when the server was slow to write the output or a process the run started in the background still held it. Now komando waits up to 20 seconds more for a slow server, and when the output may still grow it says so: a warning on stderr and in `meta.warnings` that gives the `--attach ID --offset N` line to read the rest, `next_from` in the result, and `partial` in the audit record.
- **Output that v0.18.0 to v0.23.0 returned cannot be checked afterwards.** Those versions kept no mark of an output cut short, and a session was removed with its output once the one who started it had read it to its end. Where such an output mattered (a check, a listing, anything a script or an AI agent acted on), run the command again.
- **Scripts and AI agents.** No command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. New: the field `partial` in the audit log, on a run whose output may still grow. `next_from` now also comes with exit 0, beside the warning: read the exit code first. A run that leaves a process holding the output in another process group (`setsid server &`) returns after about 23 seconds instead of 3. Update with `komando update`, then run `komando agent skill install` and `komando doctor` ([Update to v0.23.1](docs/features/install.md#update-to-v0231)).

### Fixed

- **`host ssh exec` on one Unix server no longer returns an empty output when the server is slow to write it.** A run in a session waited at most 3 seconds after it ended for its output to be written; on a busy server the output could still be on its way, and `exec` returned what was written by then, possibly nothing, with the run's exit code and no warning. Now, when the run left no process in its own process group, komando waits for the output up to 20 seconds more. When the output may still go on after the run ended (a process the run left holds it, in its group or in another one, or the server stays slow), `exec` and `--attach` say so in a warning (`meta.warnings` in JSON) and give `next_from`, and the audit record says `partial`. The session then stays until a read finds its output whole, so `--attach ID --offset N` reads the rest once the writer is done. On a server without `setsid` komando cannot tell, so it warns after 3 seconds and does not wait. `next_from` then also comes with exit 0. The cost: a run that leaves a process holding the output in another process group (`setsid server &`) returns after about 23 seconds instead of 3, with the warning; with a `--wait` shorter than that, `exec` exits 7 (`SESSION_WAIT_TIMEOUT`) and `--attach ID` gives the exit code.

## [0.23.0] - 2026-12-04

### Highlights

- **The policy reads a command that starts with an expansion.** A destructive call whose program comes whole from a variable or a command output (`$RM -rf /srv/data`) stops on the new rule `unknown-program`, and a destructive line behind `busybox`, `toybox`, `rtk`, `taskset`, `chrt` or `caffeinate` stops as it does without them. Every line the policy stopped before it still stops, except apt's simulation in the shapes `pkg-implicit-remove` knows whole, which now runs without a flag. [What the rules are for](docs/features/safety.md#what-the-rules-are-for) says what the rules stop and what they do not.
- **Who can read the vault's key.** The vault is sealed on disk, and a program that runs as your own user, an AI agent's shell among them, can read its key on every platform. The docs say so, with what you can do ([Settings and files, Limits](docs/features/settings.md#limits)). `komando doctor` warns when `KOMANDO_VAULT_PASS` is in an AI agent's environment, and `VAULT_LOCKED`'s hint no longer tells anyone to export the passphrase in the shell that runs komando.
- **Scripts and AI agents.** No command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. A script that runs a destructive line through a program variable or behind one of those wrappers adds `--allow-dangerous` after a person agrees. `komando doctor` has two new checks, `security:vault_pass_agent` and `security:code_signature`. Update with `komando update`, then run `komando agent skill install` and `komando doctor` ([Update to v0.23.0](docs/features/install.md#update-to-v0230)).

### Changed

- **The policy reads a command that starts with an expansion.** A command whose first word is an expansion is also read as the command after it, as the shell runs it when the expansion is empty; a program word with an expansion glued to it is read with and without the expansion; and a variable named for a program that takes a subcommand (`$GIT`, `$DOCKER`) is read as that program, so `$GIT rm --cached notes.txt` is git's `rm`. A program that comes whole from a variable or a command output, followed by the arguments of a destructive call (rm's recursive and forced options, `--no-preserve-root`, a disk), is stopped by the new rule `unknown-program`. The policy also reads the command after the wrappers the agent guard knows. Every reading the policy adds is judged beside the reading it had before, so a line it stopped before it still stops (apt's simulation, below, is the one exception). The approval window shows such a line as it was typed. [What the rules are for](docs/features/safety.md#what-the-rules-are-for) says what they stop and what they do not, and that a protected server asks before every command komando does not know only reads.
- **The rule `pkg-implicit-remove` lets apt's simulation through.** `apt-get -s` and its other spellings (`--simulate`, `--dry-run`, `--just-print`, `--recon`, `--no-act`; for `apt` and `aptitude` too) only print what apt would do, so the rule lets such a line through when it is in a shape the rule knows whole: the simulate option, quiet and yes options, `-o Debug::NoLocking=1`, and verbs or package names, and the line names no apt config (`APT_CONFIG`, an `apt.conf` file). Any other word and the rule reads the line as it did before. komando's own facts read their pending updates this way.

### Security

- **The docs say who can read the vault's key.** The vault is sealed on disk, and a program that runs as your own user, an AI agent's shell among them, can read the key on every platform: from the macOS keychain, the Linux Secret Service or the Windows Credential Manager, from `store.key`, or from the environment that holds `KOMANDO_VAULT_PASS`. The README, SECURITY.md and the Safety, Secrets, Settings and Security standards pages say so, with what komando does about it and what you can do: run the agent as another OS user, or keep the passphrase in a terminal no AI agent uses ([Settings and files, Limits](docs/features/settings.md#limits)). Security standards marks 6.4.2 (key material) as partly met.
- **`VAULT_LOCKED`'s hint no longer tells anyone to export `KOMANDO_VAULT_PASS` in the shell that runs komando**, which may be an AI agent's. It says: run the command in a terminal no AI agent uses, with the variable set only there and not in a shell profile; an AI agent asks the user. The code and exit code stay.
- **`komando doctor`** warns (`security:vault_pass_agent`) when `KOMANDO_VAULT_PASS` is in an AI agent's environment, names on its vault line what the seal does not keep out, and on a Mac says whether this komando program is signed with a Developer ID (`security:code_signature`). These are new check names: the output contract stays 3.
- The help of `credential password show`, `credential token show`, `credential key show` and `database KIND backup`, and `REVEAL_NEEDS_TERMINAL`'s hint for a key, say what komando shows or gives an AI agent ("komando never shows an AI agent the value"), not what an agent can get, and `VAULT_LOCKED`'s hint says an AI agent never asks for the passphrase. The password window of a `--login ask` server says komando never shows the password to the agent.
- **The macOS programs of komando's releases are not signed with a Developer ID**, so macOS has no lasting way to tell them apart from other programs of your user. The release job's signing step passed without saying so in its summary; it now says what it signed, or that it signed nothing.

## [0.22.0] - 2026-12-04

### Highlights

- **`host ssh exec` and `host winrm exec` run the words after `--` as you typed them.** Two or more words reach the server's program as your shell gave them: on a Linux or Unix server a word with a blank stays one argument, an empty word stays an empty argument, and a quoted `;` or `>` reaches the program (a Windows server's native programs get the words by PowerShell's rules, below). komando no longer joins the words into one line for the server's shell to split again. A script or an AI agent that quoted a character for the server's shell (`*`, `?`, `[`, `{a,b}`, a leading `~`, `$`, a backquote, `|`, `;`, `&`, `<`, `>`) among two or more words gives that command as one word after `--` or with `-c` now: `-- 'ls /var/log/*.gz'`. Before the run komando names each such word on stderr and in `meta.warnings`, by its number and the characters it holds, never by its value. A word that starts with `~/` among two or more words is refused with `USAGE` before the run, and a first word `NAME=value` gets a note to use `--env`. One word after `--`, `-c "COMMAND"` and plain words (`-- systemctl restart nginx`) work as before.
- **What the audit log and JSON hold for a command.** The audit log (and its syslog copy) stores a command in three fields: `remote`, its text with anything that looks like a secret hidden; `remote_commands`, the names of the programs that ran, as the safety checks read the command (best effort); and `remote_sha256`, the SHA-256 of the command as it ran. `host ssh exec`'s JSON has the same as `command`, `commands` and `command_sha256`. The hash is left out when the text hid anything, because beside the hidden text it would let a reader try guesses for the hidden value. Hiding is a best effort: where komando cannot tell where a value ends it hides more, up to the whole command (`[hidden: a script of N bytes]`). A script that read `data.command` of exec's JSON as the command it typed gets this stored text now. The person who approves a command still sees it whole. [History](docs/features/safety.md#history) has the table.
- **The agent guard reads a command that starts with a value it cannot know.** For such a command it also checks what the shell runs when that value is empty, and it reads the program after macOS's `arch`, `sandbox-exec` and `xcrun`. Ordinary lines that start with a value (`$EDITOR notes.txt`, `${GO:-go} test ./...`) run as before. The guard reads a command line as well as it can, which is best effort ([What the guard is for](docs/features/safety.md#what-the-guard-is-for)).
- **Scripts and AI agents.** No command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. New fields: `remote_commands` and `remote_sha256` in the audit log; `commands` and `command_sha256` in the JSON of `host ssh exec` and of the commands that run komando's own scripts on servers. Update with `komando update`, then run `komando agent skill install` and `komando doctor` ([Update to v0.22.0](docs/features/install.md#update-to-v0220)).

### Changed

- **`host ssh exec` and `host winrm exec` send two or more words after `--` as the words your shell gave them.** Before, komando joined the words with spaces and the server's shell split that line again. Now each word is quoted for the server's shell (sh, or PowerShell on a Windows server), so the server's program gets exactly those words.
  - **What you must change:** a script or an agent that put a character for the server's shell (`*`, `?`, `[`, a brace list such as `{a,b}`, a leading `~`, `$`, a backquote, `|`, `;`, `&`, `<` or `>`) inside quotes among two or more words after `--`, so the server's shell would read it. Give that command as one word after `--`, or with `-c`:

    | Before (the server's shell read the `*`) | Now |
    |---|---|
    | `komando host ssh exec web1 -- ls '/var/log/*.gz'` | `komando host ssh exec web1 -- 'ls /var/log/*.gz'` |

    Before the run, komando names each such word on stderr and in `meta.warnings`, by its number after `--`, a long option's name (`--password=…`) and the characters it holds, never by its value: a command can succeed on the literal text and say nothing else (`-- rm -f '/tmp/*.log'` deletes nothing and exits 0, `-- echo '$HOME'` prints `$HOME`). When the run fails (`ls` finds no file named `*.gz`), the error's hint names the two forms; it never builds a command from your words.
  - **Refused before the run:** a word that starts with `~/` among two or more words, with `USAGE`, exit 2. No program reads it as the home folder, and `-- mkdir -p '~/backup'` would make a folder named `~`. Give the command as one word after `--` or with `-c`, or write the path in full. A lone `~` (`-- tr '~' _`) and `~user` get the note only.
  - **A first word `NAME=value`** (`-- VAR=1 make`) is now the program's name on the server and fails with exit 127. komando says so before the run: give the variable with `--env NAME=VALUE`.
  - **Nothing to change** for one word after `--` (`-- 'df -h / | tail -1'` is a line for the server's shell, as before), for `-c "COMMAND"`, and for plain words (`-- systemctl restart nginx`).
  - **Now right where it was wrong:** a word with a blank (`-- grep -c -F 'a b' FILE` looks for `a b`, not for `a` in the files `b` and `FILE`), an empty word (`--expiredate ''` stays an empty argument), and a quoted `;` or `>` meant for the program (`-- sed -i 's/a;/b;/' FILE`).
  - **On a Windows server** komando runs Windows PowerShell (5.1). Its own commands get the words exactly and read `*` and `~` in a path themselves, so komando gives no note for those there. A native program (an `.exe`) gets the words by PowerShell's rules: an empty word is dropped, and a word with a `"` in it can arrive split in two. The joined line of earlier versions did not pass them either.
  - The menu's review shows the line exec sends on every target: PowerShell's for `host winrm exec` and for a group of Windows servers. A group that mixes Windows and other servers is refused in the review, as exec refuses it.
  - `komando policy check -- WORDS` reads the words as exec sends them to a Unix server. No command, flag or error code is added or renamed, and the output contract stays 3.
- **The agent guard reads a command that starts with a value it cannot know.** For a command whose first word is a value the guard cannot know, the guard also checks what the shell runs when that value is empty. Lines that start with a value and do nothing the guard refuses (`$EDITOR notes.txt`, `${GO:-go} test ./...`) run as before. The guard and the policy also run the program after macOS's `arch`, `sandbox-exec` and `xcrun`. safety.md says the guard reads a command line as well as it can, and that code given to an interpreter is not read for what it reads either. The guard's hook settings do not change.

### Fixed

- The hints of `REVOKE_FAILED`, `SESSION_FOLDER_DENIED` and `DEPLOY_FAILED` give their command as one word, so `~` is the server's home folder, not the one of the computer you type on.

### Security

- **The stored command hides anything that looks like a secret, and hides more when it cannot be sure; the command names and a hash are stored beside it.** One record of a command is what the audit log, its syslog copy, a session's record, `host ssh exec`'s JSON result, a dry run's JSON plan, the hints that repeat a command and the stored question keep. Its text hides a value to the end of its word, whatever character the value starts with, a value in a word that holds `$( )`, an interpreter's program that names a secret (`python3 -c`, `mysql -e`), and the whole command where komando cannot tell where a value ends (another shell's language, a here-document, an unclosed quote, a split `${ }`): `[hidden]` for a value, `[hidden: a script of N bytes]` for a script. Beside the text, the record names the programs that ran, as the safety checks read the command (best effort), and holds the SHA-256 of the command as it ran, left out when the text hid anything.
  - **New fields:** the audit log's record has `remote_commands` and `remote_sha256` beside `remote`; `host ssh exec`'s JSON has `commands` and `command_sha256` beside `command`, and so do the results of the commands that run komando's own scripts on servers. These are additions: the output contract stays 3.
  - **What you must change:** a script that read `data.command` of `host ssh exec`'s JSON as the command it typed. `data.command` is now the record's text for every JSON reader, as it was for an AI agent; a person's text output and the approval window still show the command whole.
  - Known programs' password words are read too (a list of programs, best effort): `mysql -pVALUE`, `sshpass -p`, `redis-cli -a` and `CONFIG SET requirepass`, `curl -u USER:PASSWORD`, `ldapsearch -w`, `docker login -p`, `aws configure set aws_secret_access_key`, `rabbitmqctl add_user` and `change_password`, `mysqladmin password`, `net user NAME PASSWORD`, `htpasswd -b` and `-nb`, a password given to `sudo -S` by `echo` or `<<<`, a token after `Authorization: Bearer` however short, and a comment that holds a secret's name with its separator (`# password: VALUE`). A search for a secret's name with its separator (`grep 'password:' FILE`) is stored whole.

## [0.21.0] - 2026-12-03

### Highlights

- **An SSH key you have only as text needs no file.** `komando credential key add NAME` without a file asks for the key at a hidden question: paste it, and komando keeps it in its sealed store on this computer and shows only its type, fingerprint and public part. A pipe works too (`komando credential key add deploy < deploy.key`), and `credential key add NAME FILE` works as before. The menu's add-server form offers **A key I paste**. An AI agent never gives a key's text: it asks you to run the command.
- **`komando test` says whether a connection is post-quantum.** For a server, and for a database, cache, queue or registry, it names the key exchange the connection used, whether it is post-quantum, and, for TLS, whether komando checked the server's certificate. A connection that sent the login without TLS says no TLS. When the server is the limit, the hint says what to change on it. [Security standards](docs/features/security-standards.md#post-quantum) says what is post-quantum today and what is not.
- **What you may meet after the update.**
  - komando's HTTP clients no longer follow a redirect from https to plain http (Security, below, names the two exceptions). A registry over https that serves its layers from storage over plain http (registry:2 with an http MinIO) stops `registry oci image copy` with `REGISTRY_STORAGE_DENIED`, and `registry oci image show` warns that the build date, labels and platforms are missing. Serve that storage over https, or let the registry serve its layers itself (registry:2: `storage.redirect.disable: true`).
  - `komando config approval-code` makes a 280-bit secret now, 56 characters. An approval code you set up before keeps working; set it up again only if you want the longer secret. If your authenticator app refuses the new one, komando changes nothing.
  - The question about a protected server and the menu's review show the command as you typed it; only komando's own secret flags and the password in an add's URL are hidden there.
- **Scripts and AI agents.** No command, flag, error code, exit code or JSON field is removed or renamed, and the output contract stays 3. New: the error code `REGISTRY_STORAGE_DENIED`, the field `key_exchange` in `komando test` and the facts, and `warnings` in `registry oci image show`. A removed command name still answers `USAGE`, and now names its replacement. Update with `komando update`, then run `komando agent skill install` and `komando doctor` ([Update to v0.21.0](docs/features/install.md#update-to-v0210)).

### Added

- **An SSH key given as its text, kept by komando.** `komando credential key add NAME` without FILE takes the key itself: pasted at a hidden question, or piped in (`komando credential key add deploy < deploy.key`). komando keeps it in its sealed store, as a key it made: no file is left anywhere, the key stays on this computer, and output, JSON, errors and the audit log show its type, fingerprint and public part, never the private text. The question ends by itself after the key's END line. What was pasted after it is thrown away, up to the end of the paste (at most 5 seconds and 1 MiB; a paste that goes on longer runs in your shell, and a warning says so and what to do), and one line says how many bytes of text that was; a terminal that does not mark pastes gets a quiet time of 0.3 seconds instead, so over a slow link paste the key alone there. Ctrl-C while the rest is thrown away stores nothing. Esc, Ctrl-C and Ctrl-D before anything store nothing. Piped text holds one key: a second key or a certificate is refused (a certificate goes with `--cert`), and text after its END line is left out. A key's text given where a file's path goes (`--cert`, `--identity`, `--stdin-file`, a file in the menu) is refused with `SECRET_IN_ARGS` and not repeated. A key with a passphrase is kept encrypted, as given: `--passphrase-credential NAME` opens it, or, pasted at the question without one, komando asks the passphrase and saves it as `NAME-passphrase` together with the key or not at all. A public key, a certificate, a PuTTY key or a security key is refused with `KEY_INVALID` without repeating the text. An AI agent gets `NEEDS_PERSON`, also with a pipe, and its input is not read. The menu's add-server and Docker Swarm forms offer **A key I paste** next to **A key file**, and the `credential key add` form asks which way first. `credential key add NAME FILE` works as before. No error code, exit code or JSON field changes; the output contract stays 3.

- **`komando test` says which key exchange a target used, and whether it is post-quantum.** A server's result and its facts (`snippet exec facts`) name the SSH key exchange; a database, cache, queue or registry names the TLS group its login check got, as Go's TLS stack finished the handshake. Postgres says what the connection it kept used, and every attempt counts: when an attempt goes without TLS (`sslmode=prefer` after a refusal, the default; `allow`; several hosts), even one refused after the password, it says no TLS. MySQL counts the driver's connections against the TLS handshakes: a connection without one makes the answer no TLS (with `tls=preferred` the driver can go on without TLS). A conn whose settings send the login or the data without TLS says no TLS (`protocol` `none`), whatever a token service used, and so does SQL Server when it encrypts only the login. In JSON it is `key_exchange` (`protocol`, `name`, `post_quantum`, `hint`; for TLS also `certificate_checked`, false when the server's certificate was not checked, as with `?tls=skip-verify` or `sslmode=require`, and `server`, where the connection went (for TLS the server's name, so it is missing for a TLS server reached by its IP address): when a check makes several connections, the weakest is shown) in `detail` of `test` and in the facts' `data`. A post-quantum exchange with an unchecked certificate keeps a recording from being read later, but not a person in the middle: the text and the hint say so. When the server chose a classical exchange although komando offered the hybrid first, the text says so under the table, with a hint that the server is the limit and what to change on it (OpenSSH 9.9 or later; TLS 1.3 with OpenSSL 3.5 or later). The field is new, nothing is removed or renamed, and the output contract stays 3. `docs/features/security-standards.md` has a new section that says what is post-quantum today, what is not and why.

### Changed

- **A registry whose layers are served from storage over plain http no longer works for `registry oci image copy`, and `image show` misses the build date, labels and platforms.** komando does not leave https once a request is on it, and a registry over https that sends its layers on to storage over http (registry:2 with an http MinIO) is refused. `copy` stops with `REGISTRY_STORAGE_DENIED` and the hint to serve that storage over https or let the registry serve its layers itself (registry:2: `storage.redirect.disable: true`); `image show` says why in `warnings`. Any other answer of a registry that leaves https (its token service, a proxy in front) stops the command with `REGISTRY_ERROR` and a neutral hint. No login went to that storage before, but the layers and a signed storage URL crossed the network in clear.
- **The question about a protected server, the menu's review and a form's `$ komando` line show the command as you typed it.** Before, they hid what looked like a secret. Now only the values of komando's own secret flags (`--env NAME=value`, `--header`) and the password in the URL argument of an add (`postgres://app:[hidden]@db/app`) are hidden there; an `--env` value or a login program's variable whose name decides what runs (`BASH_ENV`, `LD_PRELOAD`) is shown, and the review says so. The command after `--` is shown whole: the review of `host ssh exec` shows the text the server gets, one numbered line per line, and a word with a tab or a line break elsewhere is written as `$'...'`. The list of names whose value is shown because it decides what runs is longer (`PATH`, `HOME`, `VIMINIT`, `OPENSSL_CONF`, `CLASSPATH` and more); these are only shown, and nothing that ran before stops on them. `PS4` joins the names that stop a login program and an AI agent's `credential run` with secrets.
- **The audit log masks a stop's message and every question you answered.** The audit log (and its syslog copy) masked the command before; now it also masks every question you answered, the message of a stop, and the reason ssh-gate refused a key's command. A secret given as the word after its option (`--client-secret VALUE`, also a value that starts with `-`) is hidden there, in a kubeconfig's login program, in the program `credential run` starts and in the command an ssh-gate key sent; after an option that takes no value, the stored copy hides the next option's name too. An AI agent reads a login program's line masked the same way; the person who decides still sees it whole.
- **A removed or renamed command name answers with the command that does the job.** `komando upload`, `download`, `cp`, `sync`, `fs`, `job`, `shell`, `cron`, `user`, `net`, `reboot`, `svc`, `pkg`, `logs`, `facts`, `recipe`, `rename`, `secret`, `key`, `conn`, `db`, `postgres`, `k8s`, `swarm`, `s3`, `sftp`, `kafka` and `rabbitmq` are still no commands: the error is `USAGE`, exit 2, as before, and now its hint names the replacement in one line (`komando copy FILE SERVER:PATH`, `komando host ssh exec SERVER -- COMMAND`, `komando database postgres query NAME`, and so on) and `error.suggestion` holds it. `komando redis raw c1 -- PING`, which reached `cache` with a word only `cache redis` has, now says `komando cache redis raw`. Nothing runs and no spelling is kept.
- **`komando` alone points an agent at the guide, not at the 600 KB schema.** The `USAGE` hint says `read komando guide first (the playbook for agents); komando --help lists the command groups`. The hint of `COMMAND_NOT_FOUND` (an unknown `komando schema NAME`) now names `komando --help` and `komando schema --compact cluster` for one group (a few KB) instead of `schema --compact` for every command (about 130 KB). The end of `komando --help` says that `komando schema` with no command prints all commands, about 600 KB. The error codes, exit codes and JSON keys are the same, and the output contract stays 3.
- **The skill, the guide and AGENTS.md say what komando does.** The guide and the skill said one JSON object for every command; `host ssh exec` on one Linux or Unix server prints a line with the session before the envelope, and the run's stderr is merged into its stdout. The words after `--` of `host ssh exec` are joined with single spaces and the quotes are gone: the texts say so and give `-c "COMMAND"` for a command with quotes (`docs/features/commands.md` too). A dry run names most stops, not all (`--ask-password` and `--allow-dangerous`). The `HOSTKEY_UNKNOWN` row says that under the default `accept-new` nobody is asked. A server added or moved with a key is not stopped. The patch step reads `pkg-security` first and says when to refresh the index. The duplicate `PROTECTED_TARGET` is one. `komando schema --compact` says how big it is.
- **A new approval code secret has 280 bits.** `komando config approval-code` made a 160-bit secret; it makes a 280-bit one now (at least 256, like every symmetric key komando makes), shown as 56 base32 characters, a multiple of 8 without padding. It has not been tried in any authenticator app yet: if yours refuses it, komando says `CODE_WRONG` and changes nothing. A code set up earlier keeps working.
- **The VPN guide says how a WireGuard preshared key makes the tunnel post-quantum.** komando already kept a `[Peer] PresharedKey` in the vault as `NAME-psk`; `docs/features/vpn.md` now says what it is for and to make it with `wg genpsk`, and a test proves the key reaches the tunnel.
- **Hiding a value in output is called a best effort everywhere.** The README, SECURITY.md, `docs/features/secrets.md`, `safety.md`, the guide, the skill and AGENTS.md said an agent never sees a value; the code hides a stored value as it is written (also base64 or URL encoded), and `safety.md` already named the limits. The texts now say best effort, not a wall, and name what keeps a value from an agent: keep it off the servers it works on, name the columns in `mask_columns`, and limit the database user's rights.

### Fixed

- A Postgres conn with `?ca=` and a client certificate (`sslcert`, `sslkey`) logged in without the certificate, so a server that requires one refused it. komando replaced the TLS settings pgx had read with a copy, and pgx finds the certificate by those settings; it now changes them in place.
- The hint of an unknown conn name pointed at `komando conn list`, which is no command. It says `komando list`, as for a server and a VPN.
- The hint of `SHARED_FOLDER_CONFLICT` showed a line that wrote the content to a file called `sh` and printed success. It shows `-c` with the command as one string. The same for the recipes in `files.md`, `health.md`, `system.md` and the guide that had a quoted word with a space after `--`.
- `komando schema` lists `KOMANDO_AGENT` and `KOMANDO_NO_DIALOG` with the other environment variables.
- A private key typed on the command line (`komando credential key add NAME "$(cat key)"`, or any command where it lands among the flags) was repeated in the error, `bad flag syntax: -----BEGIN ...`. It is refused with `SECRET_IN_ARGS`, and the error does not repeat it.
- With several MySQL conns in one `komando test`, each conn connects through its own path (`--via`, a VPN, `?resolve=`).

### Security

- Every HTTP client komando builds or hands to a library (registries, storage, SQS, the RabbitMQ management API, WinRM, HashiCorp Vault, the AWS, Google, Azure and Kubernetes clients, the AWS container credentials, the MongoDB driver, `komando update`) refuses a redirect from https to plain http, and wherever komando prints or records such an error it names the redirect's URLs by scheme and host only. The AWS instance metadata service is plain http by AWS's design and is asked by the SDK's own metadata client, so there is nothing to refuse. Two exceptions remain. Tailscale's control client takes no HTTP client from komando. With an AWS CA bundle (`AWS_CA_BUNDLE`, a profile's `ca_bundle`), the SDK's own sign-in steps (SSO, the SSO-OIDC token refresh, assume-role, web identity, instance metadata) keep the SDK's client, which follows a 307 or 308 whatever the scheme, for as long as the configuration is used: the SDK takes a CA bundle only with a client of its own type. A test fails for an HTTP client built in komando's code without the rule (a client held as a struct field's value is not seen), and for a library constructor it knows of that is not listed.

## [0.20.1] - 2026-12-02

### Highlights

- **The menu saves passwords.** Adding a server, a database or another service with a password from the menu now asks for the password, hidden, at your terminal, and keeps it, instead of stopping with `NEEDS_PERSON`. A password you saved before can be picked from the list, and every add says in one line what it saved, whether it reached the server, and what to do next.
- **An edit changes only what you choose.** Every question of an edit starts on "Leave it as it is", with what the entry has now beside it, so pressing Enter through the form changes nothing, and the menu then runs nothing.
- **The cursor is where you type**, and the screens read better: each command is printed once, the review says one true thing about the line, the protected question shows exactly what will run, and you go back to a clean menu or, after a stop, to the form with your answers kept.
- **Nothing changes for scripts and AI agents.** No command, flag, error code, JSON field or exit code changes, and the output contract stays 3. Update with `komando update`, then run `komando agent skill install` and `komando doctor` ([Update to v0.20.1](docs/features/install.md#update-to-v0201)).

### Fixed

- An add form from the menu (or `komando host ssh add` typed alone) can save a password again: the add asks for it itself, hidden, at your terminal, instead of stopping with `NEEDS_PERSON`. This holds for every add that asks a password or a VPN's pre-shared key, and for the test after it. The password is never on a command line, on the screen or in the audit log, and AI agents and scripts still get `NEEDS_PERSON`.
- The ssh, WinRM, database and S3 bucket add forms offer a password you saved before as `Saved password NAME`, and every form lists only the saved passwords that fit the entry's user, so a cache no longer offers a database's password that would stop with `CREDENTIAL_IN_USE`. A saved token nobody logs in with (an API token, a CA certificate) is not offered as a password. The WinRM add form always asks where the password comes from, as the ssh form asks how it logs in.
- Enter alone on a form no longer picks anything for you: a list you may leave empty starts on "Leave it as it is" (in an edit, with what the entry has now), "None" or "Leave it empty", and every yes or no of an edit starts on "Leave it as it is" too. Before, an edit walked with Enter set the first key, the first server to reach through and the first group.
- Esc at a hidden question (a password, a pre-shared key) stops it and stores nothing; before, the value was stored with the Esc in it.
- An add form prints each command once, when it runs (`komando test web1` no longer shows before the add has run), with paths in your home folder as `~/...`, masked as the review shows it, and then says in one line whether it saved the entry and reached it, with what to do next. When a step before the add ran and the add then stopped (the Tailscale auth key, an import), it says what that step kept and how to use it again or take it out, instead of "Nothing was saved".
- After a command from the menu, `Enter back to the menu` draws the menu on a clean window (the lines stay in the terminal's history), and after one that stopped, `Enter back to the form` brings the form back with every answer kept; a typed password is never kept, and an add that saved its entry goes back to the menu.
- The terminal cursor sits where you type: after the text of the field, on the highlighted row of a list, after what you search, after "Run this?". It sat at the end of the key line, which a screen reader and a braille display followed.
- The review says one true thing about the line: a query without `--write` only reads, an add that asks a password says it asks next, hidden, at this terminal, an edit with every answer left as it is says nothing changes, a command you typed after `--` says what runs where and that komando cannot tell whether it changes something, and a change on a protected server names it and says komando asks you to confirm.
- An edit from the menu with every answer left as it is runs nothing: it says `Nothing was changed: every answer was left as it is.` instead of showing the edit's error.
- The question for a protected target shows exactly what will run (``web1 (protected): about to run `komando host ssh exec web1 -- uptime`, which can change it. Continue? [y/N]``), and after you answer no you are no longer told to run it again in a terminal.
- The menu opens in a window 40 columns wide (it needed 60), and a smaller window says so before the plain help.
- In a form the help paragraph goes when you start typing, and a refusal goes at the next key.
- The first screen says `? help` and `Esc or Q quit`, and leaving with Esc or Q says `Left the menu. Nothing was run.`
- A refusal under a form field no longer repeats an example (`like t2, like web1`), and spaces around a note are dropped.
- After a command from the menu, `Next time:` no longer repeats the line that was just reviewed and run.
- Ctrl-C at a question a command asks as it runs stops only that command and says the answer was not saved; the code, the exit and the hint do not change.

## [0.20.0] - 2026-12-02

### Highlights

- **`komando` alone opens a menu for a person at a terminal.** Typed with nothing after it, komando shows six groups (Servers, Data, Access, Check, Inventory, Setup). The arrow keys or a number move, Enter opens a group and then a command, `/` searches every command, Esc goes back, and `q`, `Q` or Esc on the first screen leaves without running anything. A command you pick asks for what it needs on one screen, shows the line it will run and what that does in words, and runs it when you press Enter, through the same checks and approval as a typed line. Set `prompt_style` to `lines` to keep one question per line (for a screen reader).
- **AI agents, scripts, pipes and CI get no menu.** Where komando's input or output is not a terminal, an AI agent or CI runs it, `TERM` is `dumb`, or the output is JSON or YAML, `komando` alone answers as before: piped, with the `USAGE` error that points at `komando guide` and `komando schema`. A command typed in full runs as it did. A command typed at a terminal with something missing opens its form on one screen (one line per question where the screen cannot open); agents, scripts, pipes and CI are asked nothing and get the usage error, as before. A script that runs `komando` alone while its input and output are your terminal looks like a person and gets the menu: have it run `komando --help` instead.
- **Security.** The agent guard reads the files a line hands to a program more closely, and reads a file's identity from the file itself on every system. Security and Fixed below have the lines.
- **One word per thing in the help and the docs.** A saved command is a **snippet** everywhere (it was "recipe" in places), the docs write `database` and `kind:database` (`kind:db` still works), and the help lists commands in the six groups of the menu. No command, flag, error code, JSON field or exit code is removed or renamed, and the output contract stays 3, so a script needs no change. A script that matches the text of `komando --help` or of an error message reads the new words.
- **Update** with `komando update`, run `komando agent skill install` so your AI agents get the skill of this version, and run `komando doctor`. The store does not change, so `komando update v0.19.0` goes back ([Update to v0.20.0](docs/features/install.md#update-to-v0200)).

### Added

- `komando` alone at a terminal now opens a menu, the interactive mode: six groups (Servers, Data, Access, Check, Inventory, Setup), each with one line of what it is for, under komando's name in large letters. The arrow keys or a number move, Enter opens a group and then a command, `/` searches every command, Esc goes back, and Q or Esc on the first screen leaves without running anything. A command you pick asks for what it needs on one screen, shows the line it will run and what that does in words, and runs it when you press Enter; the line is printed as if you had typed it. The menu opens only for a person at a terminal, on both sides: AI agents, scripts, pipes, CI and a terminal that cannot draw it never get the screen: `komando` alone answers them as before (piped, the `USAGE` error that points at `komando guide`). A command typed in full runs and prints as it did. A command typed with something missing opens its form for a person at a terminal, and asks its questions one line at a time where the screen cannot open; AI agents, scripts, pipes and CI are asked nothing and get the usage error, as before (some of the words of the questions and of `--help` changed: see Changed). Set `prompt_style` to `lines` to keep the questions one line at a time (for a screen reader).
- The menu of the interactive mode opens with komando's mark and name as a block of five rows: three chevrons in colour, then the name in bold block letters (full block characters, strokes two cells wide), 77 cells wide, then a blank line and the rows. There is no line beside or under it about what komando does (`komando --help` has it). A window narrower than 77 columns or shorter than 16 rows, and a terminal that cannot show the full block character, get one line instead: the three chevrons (`>>>`) and the bold name. Under it are six groups, numbered `1.` to `6.` (Servers, Data, Access, Check, Inventory, Setup), each with one sentence of what it is for. The chevrons, and the arrow and the number of the row you are on, are in colour (cyan, bold) where the terminal shows colour, the name of that row is bold, the key line is plain (dim text reads too faintly on light terminals), and the screen reads the same with no colour (`NO_COLOR`, output that is not a terminal, a terminal with no colour; `>` for the arrow on a terminal that cannot show it). There is no "Which command?" line. The menu is as wide as the window, up to 100 columns.
- Every command that works is a row of the menu: it is built from the command tree itself, so `login aws`, `logout aws` and the rest never go missing because a table does not carry them; `login gcp` and `login azure` are rows that say they come in a later release. The row of a command no longer ends in `(person only)`: everyone on the screen is a person, and the review says it where it matters (`login` shows what it will do before it runs: it opens your browser to confirm a code, `logout` ends the login and says `login` is needed again). On the review of a command that asked nothing (`doctor`) Esc goes back to the menu, and the key line says so.
- A group opens the commands in it, and a command opens the words after it, under a heading that shows the way (`komando › Servers › host`), with no drawing. Typing on the first screen searches every command of every group, with its group's name beside it; in a search a command named like the typed text comes first, then the names that start with it, then the rest (`lis` shows `list` before `host` and `doctor`). `completion`, `guide`, `schema`, `ssh-gate` and `version` are in no group: search finds them, and `?` names them (`ssh-gate`, which is sshd's own entry, shows its help when picked there).
- The key line is short and has bars between the keys: `↑↓ | Enter open | / search | 1-6 jump | Q quit` (`Esc back` as well below the first screen). `q` and `Q` leave from any screen of the menu, as Esc does at the top, so does Ctrl-D when nothing is typed, and `/` starts the search. Typing a letter still narrows the list; only `q` or `Q` on an empty search leaves, so a word that starts with `q` is searched for after `/` (`/queue`). After `/`, every key is search text, and Esc leaves the search.
- Every row of the menu says in one sentence what it does, taken from the command's own short help (the line `komando --help` shows for it), so `doctor`, `export`, `import`, `list`, `status`, `test` and `update` no longer have an empty row. A group's sentence is the one place that has a text of its own. No row of the first screen is cut with `...` at 80 columns.
- In the interactive mode, a command taken from the menu opens its form: one screen with the command's own questions (its arguments first, then its options, the rarer ones under More options), a list to pick from where it takes one of a few values or a saved name, and the help of each question on `?`. A password or other secret is never asked there: the command asks it hidden once the screen is gone. The answers make an ordinary command line, shown on a review as `$ komando ...` with what running it does in words. Enter runs it, Esc goes back to the form with every answer kept, Ctrl-C stops and nothing runs. Enter on the review is the yes that `Run it?` asks after the line questions, and it is the yes only for the line the review showed: a typed command's form asks every question its answers make needed (`komando import`, then `csv`, asks for the file) before the one review, and if a question is still asked after the review, `Run it?` is asked as well and the audit says so; a step where you type a name to continue still asks it. A long review scrolls in a short window, with `Run this?`, the command's first words and the keys kept on screen. The adds whose command names the kind (`host ssh add`, `database postgres add` and the others) are forms too. The audit names the line that ran, with `asked: screen` and `confirmed: Run this?`; so do the rows of an add form's commands (the add, then its test). A command typed with something missing opens its form at once, the typed words kept; Esc there stops and nothing runs. Where a command can be dangerous only for some inputs (a query that deletes data, a remote command that matches a destructive rule), the review says so with the condition instead of "This cannot be undone.". A value typed or picked on a form is always written inside its flag (`--notes=...`), so it can never be read as a flag of its own. No key leaves a field without its check and clean-up (Enter, Tab, Shift-Tab, Up and Down all run them), a typed value that starts with `-` is refused, and a word before `--` that holds a password (`user:password@host`, or a URL with one) never reaches the review or the line that runs. It is the check the line questions already make on an address, and it reads only the address and login fields. Every field of a form is one line, as the add questions read: a short name, an example, the default and a colon (`Name, like web1:`, `System [Linux]:`); the question and its help show on `?`; a refused answer is one line under it with the example; pick lists keep their numbered rows; every answered field stays above the one being asked, as the line questions left them, Esc going up one field with its answer kept, and the oldest lines scroll off the top of a short window; a queue topic or message command asks which queue and which topic in words again; `storage PROVIDER object move` asks where to, unless `--mode` changes the permissions instead.
- Typing on the first screen of the interactive mode searches every level of the command tree, not only the first words: `post` finds `database › postgres` and its commands. A row shows its path (`database › postgres › add`) with the command's own sentence; the exact name comes first, then the names that start with the text, then the rest; Enter on a command takes it, Enter on a word opens that place, and Esc goes up the way it came. The groups' names are found too.
- With nothing saved yet, the first screen of the interactive mode shows one more line under the six groups: `Nothing saved yet: open Servers to add your first server, or press / to search.` It goes away once anything is saved.
- A pick of what is saved (`host ssh exec`, `list`, `database postgres query` and the like) with nothing saved says so in one line and offers the way out, instead of a list with the single row `all`: `No servers yet. Enter adds one (komando host ssh add).` Enter opens that add form, Esc goes back; Tab skips where the command can run without it. The same for databases, caches, queues, buckets, clusters, registries, VPNs and credentials.
- On the review of the interactive mode, `O` asks the more options (the key line names it where there are some); the question `More options?` at the end of every form is gone. A command with nothing to ask goes straight to its review, and a command that only reads, has nothing to ask and no option of its own (`config show`, `audit check`) runs on Enter from the menu with no review. A reading command with options of its own (`doctor`) keeps its review, with `O` for the options, so every option stays reachable from the menu. Which commands only read comes from the capability table.
- After a command started from the menu of the interactive mode ends, one line under its output says `Enter back to the menu | Q quit`; Enter shows the menu again at the place the person left it, and leaving with Q or Esc afterwards ends komando with the exit code of that command. A command that was typed ends as it always did.
- The review says what a line changes in words where the capability table knows it: `Saves web1 in komando's list. Nothing changes on the server.` for a server, service or VPN saved, changed, renamed or taken off; any other change still says `This changes something.`

### Security

- The agent guard checks a file the shell reads into komando's input like for any program: a file it keeps from an agent's reads is refused there too. komando still checks the files named in its own words itself.
- The agent guard checks the files a wrapper in front of a program reads or writes itself, whatever program it runs, komando or none: the file `xargs` reads its words from, and the file `time` writes its report to.
- The agent guard reads the options that take a value from one list for each program, so a value is never taken for the command, the archive or the folder: git's own options (a list a test checks against git's documented ones), `git clone`'s options also after the folder, `tar`'s letters, and the options of `env`, `doas`, `ionice` and `xargs`. The text `env -S` runs is checked after any of env's options. komando's command checks read the command behind those wrappers the same way, and a test fails when the two lists differ.
- The agent guard counts the folder `git init` is given as written, and the folder `git clone` names after the address when no folder is given, and refuses a program that reads all of a folder (`grep -r`, `rg`, `tar`, and `git init` or `git clone` with `--template`, which copies the whole folder) given a folder it keeps itself, as it refuses one that holds such a folder, also through a glob that can name such a folder.
- The agent guard counts the folder `--separate-git-dir` names for `git init` and `git clone` as written, reads the git folder, work folder, object folder and index that `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY` and `GIT_INDEX_FILE` name like the options that move them, and reads the template folder git copies into a new repository (`-c init.templateDir`, `--config-env`, `GIT_TEMPLATE_DIR`, `GIT_CONFIG_KEY_n`) as a read of the whole folder.
- The agent guard follows one model of a line's variables. A `NAME=value` word is a variable only where the shell takes it as one: in front of the program, also after the keyword `time`, and among `env`'s and `sudo`'s own words; a wrapper option's value shaped that way is read as the file it names, and a word a wrapper runs as its program sets nothing. A script a command runs (`bash -c`, `eval`, `watch`, `find -exec`, `flock -c`, `su -c`, `script -c`, also a shell named by a variable or a command output) has the variables in front of the command and the line's exported ones; `$NAME` and every `${NAME...}` form in double quotes are read with the value this shell gives them, in single quotes with the script's. A variable the line did not export is empty in a shell it starts, also one the environment holds after `export -n`, `+x`, `unset` or a `local` value. Text the line feeds through `|`, a here-document or a here-string to a shell the guard can name, behind `busybox` or `toybox`, by a variable's value (also one with a default, `${SHELL:-bash}`), or, where it stands as a command of the line, by a command output that looks it up (`command -v bash`, `which bash`), is read as it is for a shell named outright, also when the here-document or here-string stands before the program; text fed to a program the guard cannot name is read as before. The code text given to a `python3`, `node`, `ruby`, `perl` or `php` that `$(command -v NAME)` or `$(which NAME)`, quoted or not, looks up (`python3 -c`, `node`, `ruby` or `perl -e`, `php -r`) is read as that program's, not a shell's, only when that lookup with its one option and one text is the single command of the line, with nothing before or after it; in every other case it is read as a shell's. Behind `sudo`, `doas`, `env -i` or `su` a value set in front is unknown to the guard, and git named by a variable or a command output gets the same checks as git written out.
- The agent guard finds what it checks in a line where the shell reads it, not by searching for its text: the program of a command and each of its words, the file of a redirect beside a program word of the same text, the commands that write a here-document a later command runs (also with a quoted line break or a second here-document on their line), and a function defined with blanks before its `( )` or after `function`, or with a quoted or escaped name.
- A word in the place of a variable name that is no name the shell takes (after `for`, `select`, `read` and the like) no longer changes what the agent guard knows of a line, and an element of a variable set by `read`, `mapfile` or `printf -v` makes the guard read the variable as unknown.

### Changed

- The interactive mode changes the line questions, the help and the texts for everybody, people and AI agents, wherever the screen is not drawn: `komando --help` and `komando` alone list the six groups of the first screen (below); the line questions ask in new words and from lists that hold only the provider the path names; the `Next:` lines and examples name commands that exist; `komando vpn PROVIDER list` and `status` name that provider's own add command when none is saved; `komando host winrm shell` says at once that WinRM has no interactive shell; a reason for a refused answer is wrapped at spaces. Two more changes that were not listed: the name question of `credential password add`, `credential token add` and `group create` no longer offers the names in use as a list: a new name is typed, a name in use is refused, and to give an existing credential a new value you type the whole command (`group create NAME MEMBER...` still adds members to an existing group); and the six `object move` commands of the S3, GCS, Azure Blob, FTP, SMB and WebDAV storage providers no longer show the example `--mode 0640` in `--help` and `komando schema`, because only SFTP takes `--mode`. The words of the questions say credential, not secret.
- The questions of the interactive mode follow the command tree: under a path that already names the provider, no question asks it again and none names a sibling provider. `komando host ssh add` asks what the server runs (Linux, or Windows over OpenSSH, whose commands run in PowerShell) and never offers WinRM or asks how komando reaches it. `komando host winrm add` goes straight to the WinRM questions (address, user, how it encrypts, port). A list under `komando database mysql query` offers MySQL databases only, under `komando host winrm exec` WinRM servers only; the same holds for every other provider. The help of each provider names only that provider's own words (the SQL placeholder, the dump tool, topic or queue or stream, the cache commands). A person who has no database of that provider yet is told `komando database mysql add`, not the first one of the type.
- The questions of the interactive mode, more: `storage PROVIDER object move` asks where the object goes (it asked only for the source and built a line the command refused); no list of ways to reach a service offers a WinRM server, which carries commands only; when nothing of a provider is saved, the interactive mode and `komando vpn PROVIDER list` and `status` name that provider's own add command, and the interactive mode never takes another provider's only entry for the person; `komando host winrm shell` says at once that WinRM has no interactive shell and what to run instead; an option that belongs to another provider (Kafka's partition under NATS, S3's versions under SFTP, `--arg` under MongoDB) is not asked; the words are credential and snippet (not secret and recipe) and service (not conn); `login` and `logout` are rows of the Access group on the first screen, in the order of `komando --help` (credential, login, logout, vpn); `login gcp` and `login azure` are listed too and say on their own line that they come in a later release.
- `komando --help` and `komando` alone list the commands in the same six groups, in the same order, as the first screen of the interactive mode (Servers, Data, Access, Check, Inventory, Setup), from one list in the code. Inside a group `--help` and `komando` alone list the commands in the order of the menu, the order of daily use (`host`, `cluster`, `registry`, `copy`, `snippet`), not A to Z. Commands moved: `host`, `cluster` and `registry` are under Servers (Platform is gone: a cluster is a place you run commands on), `list` is under Inventory, and Overview is now Check. The examples of `komando` alone no longer name `logs` and `fs`, which leave in v0.19.0, and its list no longer names `rename`, which is not a command.
- In the interactive mode, the detail of a choice in a pick list wraps onto the lines under it instead of ending in an ellipsis, and a reason for a refused answer wraps to the next line; so does a long answer, on the line of an answered field above the form and on the line being typed, whole, with the next lines two columns in. The key line of a field says `Tab keep default` only where the field has a default, and Tab takes it as Enter does.
- `komando host ssh shell` says `(person only)` once: its help line no longer also says `(a person at a terminal)`.
- One word for a saved command: **snippet**. The help, the questions, the error texts (`SNIPPET_BUILTIN`, `SNIPPET_CHANGED`, `SNIPPET_EXISTS`, `SNIPPET_NAME_CONFLICT`, `SNIPPET_NOT_FOUND`, `UNKNOWN_VAR`), the glossary and the docs said "recipe" in places. Error codes, JSON fields (`recipes` in `snippet list` and in an export file, `recipe` in an audit record) and exit codes are unchanged.
- `komando import` says in one wording what it does: it brings in a komando file, or the files of other tools. The help line, the verb table (`internal/capability/verbs.go`), the command standard and `import.md` use it.
- The help lines of `database mysql backup`, `database postgres backup` and `database sqlite backup` end with `(not for agents)` where they said `(person only)`: a person or a script runs a backup, and an AI agent stops with `NEEDS_PERSON`. A command that only a person at a terminal can run keeps `(person only)`.
- The help and the docs write `kind:database` and `database ...` (not `kind:db` and `db`). `kind:db` still picks databases, as in 0.18.0.
- The table "Every feature" in `docs/features/README.md` lists commands that exist in the tree (`credential` for `key` and `secret`, `host ssh tunnel` for `tunnel`), and its text no longer names the removed verbs `peek`, `lag`, `status`, `logs`, `apply`, `restart` and `scale`. A test keeps it so.
- The command standard (`docs/design/command-standard.md`), sections 2 and 3, lists the nouns of the tree and the verbs of `verbs.go`; a test keeps the verb table equal to `verbs.go`.
- The docs call the folders of other tools that hold secrets (`~/.kube`, `~/.aws`, the keychain) "other tools' secret folders", not "credential stores": `credential store` is the name of a planned command.
- The guard list in `safety.md` said "As of v0.18.2"; it says v0.19.0, which is the release whose Known issues it repeats.
- Every removed command in `internal/capability/fate.go` has a Lost text, or `none`; a test keeps it so and checks that this changelog names each one.

### Fixed

- A git option that takes a value (`-C`, `-c`, `--git-dir` and the others), written as the last word of a line, no longer crashes the agent guard's check, which refused the line.
- The keyboard screen of the interactive mode puts the terminal back when another program sends komando SIGINT or SIGQUIT (`kill -INT`); before, only SIGTERM and SIGHUP did, and the terminal stayed in raw mode.
- A reason komando gives for an answer it did not take at a question (`  ! use letters, digits, dot, dash and underscore, starting with a letter or digit (at most 63)`) is wrapped at spaces to the window, with the next lines under the text. A narrow window used to cut it in the middle of a word.
- The agent guard reads a file's identity from a handle to the file, on every system. A file with several names whose identity it cannot read, or cannot compare with every file it protects, is refused for an AI agent, except in caches that hold no secret and folders this user cannot reach.

### Corrected in the notes of 0.18.0

- The notes of 0.18.0 gave `@revoked` lines in a `known_hosts` file, read by `credential certificate add --from FILE`, as the stand-in for `host ca revoke`. The way works, but the owner recorded the removal as a loss (2026-11-24, "Catat hilang"): `host ca revoke` is gone and no command of its own replaces it.
- The notes of 0.18.0 gave `credential password rename` as the stand-in for `secret cp`. It moves a saved value to a new name; no command copies one to a second name, and that is a loss.

### Known issues

- A recursive read aimed directly at a credential folder (the ssh folder, docker's folder, the GitHub CLI's folder) is not stopped.
- After a directory command whose folder the guard cannot know, a recursive `grep` or `rg` whose folder is a variable or a command's output, a redirect on a compound command or inside a loop, `find ... -exec` and a file of a folder that runs at login written from inside that folder's parent are not read as the plain forms are.
- Other ways to reach git's settings than `--global`, `--system` and `--file` written out in full (an abbreviated option, `GIT_CONFIG`, `GIT_CONFIG_GLOBAL` or `GIT_DIR` on the line) are not read as a write to git's settings. `gh alias set NAME -` (the expansion comes from the input) and a LaunchAgents file written by `defaults write` are not read as writes either.
- A relative name in text that a line pipes or hands to a shell (`| sh`, a here-string) is not read from the folder the line moved to; text given with `bash -c` is. A file whose name the guard does not know can be read that way.
- A shell started with an option that names a start file to run (`bash --rcfile`, `bash --init-file`, fish's `-C`) runs it unseen. The guard refuses `ZDOTDIR`, `BASH_ENV`, `ENV` for an interactive shell and a moved `HOME`, not these. `HOME` or `ENV` set in front of `bash -c` for a shell that its text starts, the value of `-o`, `+o` or `-O` before `-i` or `-l`, and `csh` and `tcsh` (not read as shells) are not read either. A quoted here-document that a line writes to a file and then runs by another spelling of that file's name is not read either.
- In zsh with extended globbing on in the user's start file, a `#`, `~` or `^` in a word is not read as a glob.
- A word that ends in `/komando` (a `gh api` path, a URL, a folder that does not exist) on a line that also holds a variable or a command output is refused, and so is `gh ... -R OWNER/komando` behind a `$(...)`. Write the words out in full.
- `copy -r` from a server or conn without `--overwrite`, and `copy --sync` without `--delete`, can replace a local file on macOS or Windows whose name differs from the source's only by case or accent spelling. `--delete`, and a source with two such names, are handled (see Fixed).
- The run folder is in the account's home folder from the system's user database. An account whose home there is missing or not writable (a system account, a container user) cannot restore a database or show the Linux kdialog window: they stop with `FILE_ERROR`, where a writable `HOME` was enough before.
- Program text an agent gives to an interpreter on the command line (`python3 -c`, `perl -e`, `node -e`), and a script an agent writes and then runs, are not read as a write; only code that names komando, an agent's hook settings or the variable that moves an agent's settings folder is refused.
- The commands that print a stored token (`gh auth token`, `git credential fill`, `kubectl config view --raw` and the like) are not stopped.
- Command lines that go through a shell start file, through a `sudo` form the guard does not read (a program given by a command's output, a shell fed by its input), through `su` or `pkexec`, or through a word that is only put together while the line runs are not all stopped.
- On Linux, a folder on a file system that ignores case (ext4 with casefold) is read in the case it is written: `~/.SSH` is not read as `~/.ssh`. On macOS and Windows every case is read.
- Three tests depend on the speed of the computer (the work bound of the guard's text reader and of the policy reader, and the terminal's restore on a signal) and can fail on a busy one; run them again.

## [0.19.0] - 2026-12-01

### Highlights

- **Breaking: four commands are gone.** `komando fs`, `komando pkg`, `komando docker` (with its aliases `container` and `ctr`) and `komando logs` (with `docker logs`) answer as unknown commands (`USAGE`). Files are read with `komando host ssh exec --read-only` and written with `komando copy`; packages are installed and removed through `komando host ssh exec --sudo` and read with the snippets `pkg-upgradable`, `pkg-security` and `pkg-security-refresh`; containers are read with the snippets `docker-ps`, `docker-stats`, `docker-images`, `docker-logs` and `docker-prune-preview` and changed through `komando host ssh exec -- docker ...`; a service's journal is read with the snippet `logs`. Breaking below gives the stand-in for each verb and says what has none.
- **Output contract 3.** `meta.contract` and the `contract` of `komando schema` are 3. A script, an app or an AI agent written for contract 2 must stop calling the four commands, stop expecting their error codes (`PACKAGE_NOT_FOUND`, `UNEXPECTED_CHANGE`, `AMBIGUOUS_MATCH`, `NO_MATCH`, `BINARY_FILE`, `VALIDATION_FAILED`, `BACKUP_FAILED`, `BACKUP_NOT_FOUND`), and read a snippet's answer from `data.result`. Nothing else in the contract is removed or renamed ([Will my scripts keep working?](docs/features/output.md#will-my-scripts-keep-working)).
- **The Komando apps need contract 3.** The Mac and iPhone apps built so far accept contract 2 only: with this komando they say "This komando speaks contract 3" and run nothing. On a computer that a Komando app uses, stay on v0.18.2 until an app that accepts contract 3 is out.
- **Update** with `komando update`, run `komando agent skill install` so your AI agents get the skill without the removed commands, and run `komando doctor`. The store does not change, so `komando update v0.18.2` goes back ([Update to v0.19.0](docs/features/install.md#update-to-v0190)).

### Breaking

- The `logs` command and `docker logs` are gone, with their flags (`--unit`, `--file`, `--container`, `--since`, `--until`, `--grep`, `--priority`, `--follow`, `--timestamps`). A service's journal and a container's log are read with the snippets `logs` and `docker-logs` (`komando snippet exec logs TARGET --var unit=NAME`, `komando snippet exec docker-logs TARGET --var container=NAME`, `--var limit=N` for the line count); every other log is read with `komando host ssh exec`, with the options of `journalctl`, `tail` or `docker logs` themselves. To watch a log as it grows, run `journalctl -f` or `tail -F` in `komando host ssh shell`. Two things have no replacement: a `--read-only` ssh-gate key without `--network` and a phone key can no longer read logs at all (the command was their only way; `snippet exec` and `host ssh exec` are refused to them; add `--network` to the line for a read key that must read logs), and `logs --file F --sudo` refused a file another server user had replaced with a link, which `host ssh exec --sudo -- tail` does not check. The hint of `READ_ONLY_VIOLATION` no longer names `fs cat` or `logs`.
- `komando pkg` is removed, with `pkg install`, `pkg installed`, `pkg rm`, `pkg update`, `pkg upgrade` (and its `--security`, `--dry-run` and `--keep-going`), `pkg upgradable` and `pkg security`, and the words `package` and `packages`. Run the package manager through `komando host ssh exec SERVER --sudo -- ...`; the rules that stop removing a package the server needs and an upgrade that removes packages it does not name stay. Read what is pending with the snippets `pkg-upgradable`, `pkg-security` and `pkg-security-refresh`. The error codes `PACKAGE_NOT_FOUND` and `UNEXPECTED_CHANGE` are gone. The warnings of the snippets now name `pkg-security-refresh` where they named `--refresh`. When the security updates would remove a package the server needs, the `pkg-security` warning says that komando does not stop an install that removes it, because exec checks only the names on the line. Four things go with the command, each with its stand-in:
  - the list of what an install or removal changed: read the package manager's own output through `host ssh exec`
  - the check of what else a removal takes with it (libssl3 takes openssh-server): `pkg-security` lists `would_remove` for the security updates on apt, and nothing checks a removal
  - the list of what `--dry-run` would upgrade: `pkg-upgradable`
  - the one-server-at-a-time `--security` rollout with its check before and after and its stop on a change: install through `host ssh exec` one server at a time and read `pkg-security` between steps
- `komando fs` is removed, with `fs cat`, `fs list`, `fs stat`, `fs write`, `fs replace`, `fs restore`, `fs rm`, `fs mkdir`, `fs mv` and `fs chmod`, their flags, and the word `files`. The Komando apps built so far work only with a komando older than this one (see Highlights). Use these instead:
  - read a file, a log or a range: `komando host ssh exec SERVER --read-only -- cat PATH` (`tail -n 50 PATH`, `sed -n 1,40p PATH`); add `--sudo` for a file only root can read
  - list a folder, or read owner, mode, size and hash: `komando host ssh exec SERVER --read-only -- ls -la PATH` (`stat PATH`, `sha256sum PATH`)
  - write a whole file: `komando copy ./FILE SERVER:PATH` (`--sudo`, `--mode`, `-p`), or `komando copy - SERVER:PATH < FILE` from standard input
  - change a line: `komando host ssh exec SERVER --sudo -- sed -i.bak 's/OLD/NEW/' PATH`; add `--dry-run` to see the command first, and `sed --follow-symlinks` where the path is a link
  - make a folder, move, change the mode: `komando host ssh exec SERVER --sudo -- mkdir -p PATH` (`mv -n`, `chmod 0640`)
  - remove: `komando host ssh exec SERVER -- rm PATH`; the rule `rm-files` still needs `--allow-dangerous` after a person agrees, and a protected server also needs `--yes`
  - The error codes `AMBIGUOUS_MATCH`, `NO_MATCH`, `BINARY_FILE`, `VALIDATION_FAILED`, `BACKUP_FAILED` and `BACKUP_NOT_FOUND` are gone, and `IS_A_SYMLINK` no longer names `--no-follow`. The phone key (`ssh-gate` server mode) runs `ssh-gate status` only, as in v0.18.2: its rules no longer list the file reads, the logs and the packages, which it never ran.
  - a `--read-only` key without `--network` could list, stat and read a file with the fs commands; it now reads one file with `komando copy SERVER:PATH -` and has no list or stat, because the stand-ins above use `exec`, which that key is refused: add `--network` to its line, or work as a person
  - Lost with the command, with no stand-in: a change to a line whose value is hidden (`fs replace --old 'X=[hidden]'`) and `{{credential:NAME}}` put into a file on a server; a backup that never overwrites an earlier one and `fs restore`; `--validate`, `--if-changed`, `--owner` and `--no-follow`; the diff preview of a write under `--dry-run`; one command on a group with a result per server; the structured output of list, stat and cat; list, stat and cat on a Windows server in komando's own shape; `fs cat` masking the whole file before `--head` or `--tail` cut it (a read of a range through exec masks only what it prints).
  - Narrower than before: `komando copy`, and `exec` with `--script` or `--stdin-file`, refuse text that holds `[hidden]` or `[credential:NAME]` (`HIDDEN_VALUE`). `exec` does not read the words typed after `--`, so a command that writes such text itself (`printf`, `sed`) is not stopped; the docs and the agent texts say so.
- `komando docker` is removed, with its aliases `container` and `ctr` and every verb: `ps`, `stats`, `images`, `logs`, `inspect`, `pull`, `start`, `stop`, `restart`, `rm`, `exec`, `compose`, `raw` and `prune`. It answers as an unknown command and names `komando host ssh exec SERVER -- docker ...`. The reads are the snippets `docker-ps`, `docker-stats`, `docker-images`, `docker-logs` (`--var container=NAME`) and `docker-prune-preview` (`komando snippet exec NAME TARGET`); everything else runs through `komando host ssh exec TARGET -- docker ...`, under the same destructive-command rules as before (deletes, a prune and a container that gets the server need `--allow-dangerous`, a compose file on the server is read first). What is lost, and what to use: there is no `--sudo` on a snippet (`komando host ssh exec TARGET --sudo -- docker ps` runs it as root); `docker-ps` lists running containers only (`komando host ssh exec TARGET -- docker ps -a` lists all); the preview of a prune has no `--older-than`, `--all` or `--volumes`; `docker exec --read-only` is gone, so a read inside a container is a change and a protected server asks; a key of `ssh-gate --read-only` without `--network` has no docker read any more (`snippet exec` and `host ssh exec` are refused to it: add `--network` to the key's line, as for the log snippets). A Swarm manager still takes `komando cluster swarm raw NAME -- ...`. No alias is kept.

### Changed

- **Output contract 3.** `meta.contract` and the `contract` of `komando schema` are 3: this release removes commands, and a removed or renamed command ID, field, error code or exit code now raises the number by one, in a minor release. The docs say what is in the contract and list each number ([Will my scripts keep working?](docs/features/output.md#will-my-scripts-keep-working)); a test compares `komando schema`, the fields of `meta` and `error` and the `data` fields of the recorded answers with the newest release, and fails when something is gone and the number did not move, or when a release did not record its own list.

### Fixed

- `komando host ssh exec --sudo` names the next step when sudo refuses, on every path: a run in a session (the default on one Unix server), `--attach`, `--pty` and several servers. It names the sudo credential when sudo asks for a password komando does not have, also when sudo prints another line first (`unable to resolve host`), and another login user (`--user OTHER`) when the login user may not use sudo. The hint comes only when the command failed. `copy --sync --sudo`, `credential key uninstall` and the snippets name the same steps in the same words.
- `komando copy - DEST` run by an AI agent stopped with `PATH_NOT_FOUND` (`- does not exist on this computer`) before it connected: the approval window looked for a local file named `-` (so in v0.18.1 too). Now komando reads an agent's stdin whole before it asks (up to 16 MiB; more gets `FILE_TOO_LARGE`), refuses a `[hidden]` value there, and the window shows the text it will write, as for `exec --stdin-file -`. The bytes sent are the bytes shown. A local folder named `-` (`copy --sync - DEST`) is still shown as its list of files.

### Known issues

- A recursive read aimed directly at a credential folder (the ssh folder, docker's folder, the GitHub CLI's folder) is not stopped.
- After a directory command whose folder the guard cannot know, a recursive `grep` or `rg` whose folder is a variable or a command's output, a redirect on a compound command or inside a loop, `find ... -exec` and a file of a folder that runs at login written from inside that folder's parent are not read as the plain forms are.
- Other ways to reach git's settings than `--global`, `--system` and `--file` written out in full (an abbreviated option, `GIT_CONFIG`, `GIT_CONFIG_GLOBAL` or `GIT_DIR` on the line) are not read as a write to git's settings. `gh alias set NAME -` (the expansion comes from the input) and a LaunchAgents file written by `defaults write` are not read as writes either.
- A relative name in text that a line pipes or hands to a shell (`| sh`, a here-string) is not read from the folder the line moved to; text given with `bash -c` is. A file whose name the guard does not know can be read that way.
- A shell started with an option that names a start file to run (`bash --rcfile`, `bash --init-file`, fish's `-C`) runs it unseen. The guard refuses `ZDOTDIR`, `BASH_ENV`, `ENV` for an interactive shell and a moved `HOME`, not these. `HOME` or `ENV` set in front of `bash -c` for a shell that its text starts, the value of `-o`, `+o` or `-O` before `-i` or `-l`, and `csh` and `tcsh` (not read as shells) are not read either. A quoted here-document that a line writes to a file and then runs by another spelling of that file's name is not read either.
- In zsh with extended globbing on in the user's start file, a `#`, `~` or `^` in a word is not read as a glob.
- A word that ends in `/komando` (a `gh api` path, a URL, a folder that does not exist) on a line that also holds a variable or a command output is refused, and so is `gh ... -R OWNER/komando` behind a `$(...)`. Write the words out in full.
- `copy -r` from a server or conn without `--overwrite`, and `copy --sync` without `--delete`, can replace a local file on macOS or Windows whose name differs from the source's only by case or accent spelling. `--delete`, and a source with two such names, are handled (see Fixed).
- The run folder is in the account's home folder from the system's user database. An account whose home there is missing or not writable (a system account, a container user) cannot restore a database or show the Linux kdialog window: they stop with `FILE_ERROR`, where a writable `HOME` was enough before.
- Program text an agent gives to an interpreter on the command line (`python3 -c`, `perl -e`, `node -e`), and a script an agent writes and then runs, are not read as a write; only code that names komando, an agent's hook settings or the variable that moves an agent's settings folder is refused.
- The commands that print a stored token (`gh auth token`, `git credential fill`, `kubectl config view --raw` and the like) are not stopped.
- A hard link to a protected file is not always read as that file.
- Command lines that go through a shell start file, through a `sudo` form the guard does not read (a program given by a command's output, a shell fed by its input), through `su` or `pkexec`, or through a word that is only put together while the line runs are not all stopped.
- On Linux, a folder on a file system that ignores case (ext4 with casefold) is read in the case it is written: `~/.SSH` is not read as `~/.ssh`. On macOS and Windows every case is read.
- Three tests depend on the speed of the computer (the work bound of the guard's text reader and of the policy reader, and the terminal's restore on a signal) and can fail on a busy one; run them again.

## [0.18.2] - 2026-12-01

### Highlights

- **Update every computer where an AI agent works with komando.** This release closes two of the known issues that v0.18.0 and v0.18.1 named for the agent guard: the guard knows an agent's settings folder when a variable moves it, and it checks a path that holds a space. It also keeps an agent from writing what runs later as you, without the agent (shell start files, git's and the GitHub CLI's settings, LaunchAgents, systemd user units, autostart entries), and keeps komando's run folder from an agent. The guard is still a seatbelt against the mistakes of an AI agent, not a wall against an agent that works against you ([Safety](docs/features/safety.md#what-the-guard-is-for)). What it does not stop yet is listed under Known issues below.
- **A patch release.** No command is renamed and the store stays in format 3. Update with `komando update`, then run `komando doctor` ([Update to v0.18.2](docs/features/install.md#update-to-v0182)).
- The two `copy --sync` cases with `--delete` that v0.18.0 and v0.18.1 told you to avoid are closed: see Fixed. A restore reads only bytes that were checked, and the approval window's text cannot change under a person who reads it (Linux and BSD with kdialog).

### Added

- The menu of the interactive mode, which is not on yet, shows komando's name and what it does above numbered rows, moves by the arrow keys or by a digit, and has one key line that says how to leave (Esc, Ctrl-C).
- The `prompt_style` setting (`auto`, the default, or `lines`) says how komando asks a person: `lines` keeps the questions one line at a time, which a screen reader reads in order, and `auto` lets the keyboard screen of the interactive mode (not on yet) open where the terminal can carry it. A setting that cannot be read gives lines. No change for anyone today.
- The interactive mode, which is not on yet, can read the keys of a Windows console: the arrow keys, Enter, Esc, Ctrl-C, digits and window resizes. A console that cannot take escape sequences as input still gets komando's questions as lines.
- The interactive mode, which is not on yet, opens only for a person at a terminal: an ssh login from a loopback address (`ssh localhost`), a terminal with no `TERM` (outside Windows) and a `TERM` komando does not know keep the line questions.
- The audit record of a command carries `asked: "lines"` when komando's own questions filled in the line. A line typed in full has no `asked` field.

### Changed

- The mutation workflow (`.github/workflows/mutation.yml`) takes a `timeout` input, the seconds one mutant may take before it counts as a Timeout (a whole number from 1 to 3600; the default stays 120), so a dispatch can repeat the mutants that ran out of time, and a `limit` input, the minutes after which a job stops its mutants (a whole number from 1 to 130; the default is 130). A stopped job still writes the survivor list of the mutants that finished, and the report shows that family as stopped and fails: a stopped family is never read as clean. The guard files are spread over 23 lines of `test/mutation/targets.txt`, a large file over several lines by kind of mutation, so no job runs over about 90 minutes; `internal/cli/sensitive.go` has its own line with the command-level tests that read a secret file. When the tests of a family fail before any mutation, `scripts/mutation.sh` prints the last 40 lines of that run, so the failure explains itself.
- More tests of the guard: how it reads paths, links, globs and `~` words, the folder a command moves to, the options of `cp`, `mv`, `tar`, `git` and others, the hook's refusals, the calls each agent harness sends, how it keeps its place in quotes, command outputs, continued lines and here-documents, and the refusals that mutation testing found without a test. This item changes tests only.

### Security

- Hardening of the agent guard (`komando guide guard`). Update every computer where an AI agent works with komando. An agent no longer writes what runs later as you, without the agent: the shell start files, git's and the GitHub CLI's settings, LaunchAgents, systemd user units and autostart entries. Refused are its Write and Edit tools, a redirect, `tee`, `sed -i`, and `cp`, `mv`, `install` or `ln` to such a file or into the folder it is in (`cp dotfiles/.zshrc ~/`), also where a link leads; a copy from such a file stays open. It gives you the exact line or command instead, so it can no longer add a `PATH` line to `~/.zshrc` itself. `git config` with `--global` or `--system` written out in full, or with `--file` naming such a file, and `gh config set` take only plain settings; one that may name a program (an alias, `core.editor`, `credential.helper`) is yours to set, and so is a `gh alias` that runs a shell. Other ways to reach git's settings (an abbreviated option, `GIT_CONFIG_GLOBAL` on the line) are not read yet. The guard also refuses a line that sets `ZDOTDIR` or `BASH_ENV`, sets `ENV` for an interactive shell it starts, or moves `HOME` for a shell that reads its start files from it (zsh, fish, a login or interactive shell), and it reads a quoted here-document that a line writes to a file and then runs by that name like the line's own commands. The guard stays a seatbelt against an agent's mistakes, not a wall against an agent working against you; a script an agent wrote in an earlier step and then runs is still outside it. The server mode of `ssh-gate` also keeps `.shrc` and `.xsessionrc`.
- The agent guard (`komando guide guard`) knows an agent's settings folder when a variable moves it: `CLAUDE_CONFIG_DIR` for Claude Code, `CODEX_HOME` for Codex, `GEMINI_CLI_HOME` (a home that holds the `.gemini` folder) for Gemini CLI and `CURSOR_CONFIG_DIR` for Cursor. The moved folder, its hook settings file and its hook scripts are kept as the default folder's are, and the default folder stays kept too. `komando agent skill install`, `komando agent skill uninstall`, `komando doctor` and `komando update` follow the variable for Claude Code, Codex and Gemini CLI, so the hook goes where the agent reads it; Cursor's hook stays in its default folder. This closes the known issue about a settings folder that a variable moves, named in v0.18.0 and again in v0.18.1. Update every computer where an AI agent works with komando, then run `komando doctor`.
- The agent guard now checks a path that holds a space, as it checks one without: a quoted path from its first letter (`"/Users/First Last/.ssh/id_rsa"`) is read as that path, and on Windows a quoted word that starts at a drive or a share (`"C:\Users\First Last\.ssh\id_rsa"`) is read as a path in the same way. Text that only mentions a path (`git commit -m "see ~/.ssh/config"`) stays text. This closes the known issue about a path that holds a space, named in v0.18.0 and again in v0.18.1.
- A line that runs komando may no longer set, clear or unset a variable that moves where komando or an agent keeps its files: `HOME`, `USERPROFILE`, `XDG_RUNTIME_DIR`, `XDG_STATE_HOME`, `XDG_CONFIG_HOME`, `LOCALAPPDATA`, `APPDATA` and the four variables of the agents' settings folders. Before, the guard refused only `HOME` and `USERPROFILE` in front of komando. A command that does not run komando may still set them.
- The agent guard keeps komando's run folder (the approval window's files, its lock and a restore's checked copy) from an agent's reads and writes, in the place each system has it and also in the places a variable of the shell would name (komando's own run folder is not moved by a variable, see Fixed below).
- The agent guard checks the file tools of Cursor and Gemini CLI that change or remove a file as writes, so an agent's hook settings and hook scripts are kept from them as from the other agents' tools.
- The agent guard reads a redirect that writes even when noclobber is set (`>|`, and zsh's `>!`, `>>|`, `&>|` and `>&|`) as a write, as it reads `>` and `>>`: the file it names is checked like every other file a line writes.
- After a directory command whose folder it cannot know (`cd "$(...)"`, `popd`), the agent guard also refuses a bare protected name read through a pattern option (`grep -e PATTERN`, `sed -e SCRIPT`), a file option (`grep -f FILE`), an input redirect or a here-string, or by more reading programs (`paste`, `rev`, `fold`, `pr`, `dd if=`, `tar` and others). It refuses a recursive `grep` or `rg` that names no folder (to read a pipe there, give `-`), and a bare name written there of a file that runs at the next login or ssh session: ssh's `authorized_keys`, `authorized_keys2`, `rc` and `environment`, a shell start file (`.zshenv`, `.bashrc` and the like) or `.gitconfig`. Reading `authorized_keys` and `authorized_keys2` is refused there too, as for any protected name; reading the others stays open. [Safety](docs/features/safety.md#limits) describes the rule.

### Fixed

- The agent guard checks a long line of many short commands about as fast as in v0.18.1 (within 10 percent): after the hardening of this release it read the whole line again for every command, which took about twice the processor time over the measured lines and more for some single lines, and a check that is not done in 3 seconds is refused.
- A restore's private copy of the backup has no name while the restore reads it (Linux, macOS, BSD), and the restore checks every part of the copy against the backup's fingerprint again as it reads it, on every system: another program that writes into the copy stops the restore with `FILE_CHANGED` at that part, and no byte that was not checked reaches the database.
- On Linux and BSD with kdialog, the approval window's text file is checked before an answer counts: a file another program changed while it was on screen (even one changed back) makes the answer a no. On Linux the file has no name while it is shown; kdialog reads it through a descriptor it inherits. zenity, macOS and Windows do not show the text from a file and are unchanged.
- komando's run folder (a restore's copy, the approval window's text and lock) is in the account's home folder from the system's user database, on every system: no variable moves it (`HOME`, `USERPROFILE`, `XDG_RUNTIME_DIR`, `XDG_STATE_HOME`, `LOCALAPPDATA`). Linux and BSD: `~/.local/state/komando/run`; Windows: `C:\Users\NAME\AppData\Local\komando\run` (your profile folder); macOS: `~/Library/Application Support/komando/run`, the same place as before, but `HOME` no longer moves it.
- The guard now does what the v0.18.0 notes said: a line that names a file called `komando` that does not exist is cleared only when no word of it holds an expansion: a variable, a glob or a `{a,b}` list (a `$` in single quotes is plain text, and a `for` loop over plain words is the one exception, and its variable counts only as a whole word: `$n`, `${n}` or `"$n"`, not `down$n`), a variable set with `printf -v`, `read` or `mapfile`, or the file named inside `${...}` or backticks. The refusal tells the agent to write the words out in full. A repository given to `gh` with `-R` or `--repo`, written out as `OWNER/REPO` or `HOST/OWNER/REPO` in a `gh` command that writes no local file, names no file, so `gh pr view $PR -R OWNER/komando` is not refused.
- `copy --sync --delete` on macOS could delete the file it had just written when a source name and a local name put U+0345 (the combining iota subscript) and an accent in a different order (`α` then U+0345 then an acute accent, beside `α` then the accent then U+0345): macOS takes them as one file, and komando took them as two. Names are now put in one spelling before case is folded.
- On Windows, `copy --sync --delete` could delete the file it had just written when a source name had a dot or space at the end of a part (`dir./x.txt` is written as `dir/x.txt`). `--delete` now keeps a file whose name is a source name that way, on every system, and a source with two such names stops a sync into a folder on Windows (`CASE_NAME_CONFLICT`) before anything is copied or deleted.
- `copy --sync` from a server folder written with `/./`, `//` or a trailing `/.` named each file by its whole path, so `--delete` removed a local file the server has and the copy then failed. The folder is now read as one spelling and its files are named from it; a listing that still names a file outside the folder stops the sync before anything is copied or deleted (`UNSAFE_PATH`). This was so in v0.17.5 too.
- `copy --sync` with a server folder that is a symbolic link (`current -> releases/42`) synced up into it without removing anything with `--delete` and refused to sync down from it, unless it was written with a trailing `/`. Such a folder is now the folder it names, however it is written.
- `copy --sync` from or to a server folder written as `.` (the SSH user's working folder) read a name at its top that starts with a dot without the dot (`.env` as `env`), so a sync down with `--delete` removed the local `.env` the server has. Such a name now keeps its dot, and `.`, `./` and `b/..` name the same folder. This was so in v0.17.5 too.
- `copy -r` from a server folder written as `./` or `./.` saved a name at its top that starts with a dot without the dot (`.env` as `env`); with `--overwrite` it replaced a local `env` with the server's `.env`. Such a name now keeps its dot. This was so in v0.17.5 too.
- `copy --sync` with a storage conn on an SFTP or FTP server, and a prefix written with `/./` or `//` (`files:a/./b`), named each file by its whole key, so `--delete` removed a local file the conn has and the copy then failed. Such a listing now stops the sync before anything is copied or deleted (`UNSAFE_PATH`). This was so in v0.17.5 too.
- A storage conn on an SFTP, FTP or SMB server whose folder in its URL held `//` or `/./` (`sftp://deploy@host/srv//site`) named each file by its whole path, so `copy --sync --delete` from the whole conn removed the local files the conn has and the copy then failed. The conn's folder is now read as one spelling. This was so in v0.17.5 too.
- On macOS and Windows, `copy --sync --delete` could delete the file it had just written when a source name differed from a local name only by case (`dir/X.txt` beside `dir/x.txt`, or `straße` beside `STRASSE`, which macOS also takes as one name). `--delete` now keeps a file whose name is a source name in another case, on every system, and a source with two names that differ only by case stops a sync into a folder on macOS or Windows, which do not tell them apart by default, before anything is copied or deleted (`CASE_NAME_CONFLICT`). This was so in v0.17.5 too.
- On macOS, `copy --sync --delete` could delete the file it had just written when a source name and a local name wrote an accented letter two ways (`é` as one letter, or as `e` and an accent). `--delete` now keeps such a file too, and a source with two such names stops a sync into a folder on macOS or Windows before anything is copied or deleted (`CASE_NAME_CONFLICT`). This was so in v0.17.5 too.

### Corrected in the notes of 0.18.0

- The notes of 0.18.0 said the guard no longer clears a line that names a file called `komando` when the line holds an expansion. The code of 0.18.0 and of 0.18.1 did not do this; this release does (see Fixed).

### Known issues

- A recursive read aimed directly at a credential folder (the ssh folder, docker's folder, the GitHub CLI's folder) is not stopped.
- After a directory command whose folder the guard cannot know, a recursive `grep` or `rg` whose folder is a variable or a command's output, a redirect on a compound command or inside a loop, `find ... -exec` and a file of a folder that runs at login written from inside that folder's parent are not read as the plain forms are.
- Other ways to reach git's settings than `--global`, `--system` and `--file` written out in full (an abbreviated option, `GIT_CONFIG`, `GIT_CONFIG_GLOBAL` or `GIT_DIR` on the line) are not read as a write to git's settings. `gh alias set NAME -` (the expansion comes from the input) and a LaunchAgents file written by `defaults write` are not read as writes either.
- A relative name in text that a line pipes or hands to a shell (`| sh`, a here-string) is not read from the folder the line moved to; text given with `bash -c` is. A file whose name the guard does not know can be read that way.
- A shell started with an option that names a start file to run (`bash --rcfile`, `bash --init-file`, fish's `-C`) runs it unseen. The guard refuses `ZDOTDIR`, `BASH_ENV`, `ENV` for an interactive shell and a moved `HOME`, not these. `HOME` or `ENV` set in front of `bash -c` for a shell that its text starts, the value of `-o`, `+o` or `-O` before `-i` or `-l`, and `csh` and `tcsh` (not read as shells) are not read either. A quoted here-document that a line writes to a file and then runs by another spelling of that file's name is not read either.
- In zsh with extended globbing on in the user's start file, a `#`, `~` or `^` in a word is not read as a glob.
- A word that ends in `/komando` (a `gh api` path, a URL, a folder that does not exist) on a line that also holds a variable or a command output is refused, and so is `gh ... -R OWNER/komando` behind a `$(...)`. Write the words out in full.
- `copy -r` from a server or conn without `--overwrite`, and `copy --sync` without `--delete`, can replace a local file on macOS or Windows whose name differs from the source's only by case or accent spelling. `--delete`, and a source with two such names, are handled (see Fixed).
- The run folder is in the account's home folder from the system's user database. An account whose home there is missing or not writable (a system account, a container user) cannot restore a database or show the Linux kdialog window: they stop with `FILE_ERROR`, where a writable `HOME` was enough before.
- Program text an agent gives to an interpreter on the command line (`python3 -c`, `perl -e`, `node -e`), and a script an agent writes and then runs, are not read as a write; only code that names komando, an agent's hook settings or the variable that moves an agent's settings folder is refused.
- The commands that print a stored token (`gh auth token`, `git credential fill`, `kubectl config view --raw` and the like) are not stopped.
- A hard link to a protected file is not always read as that file.
- Command lines that go through a shell start file, through a `sudo` form the guard does not read (a program given by a command's output, a shell fed by its input), through `su` or `pkexec`, or through a word that is only put together while the line runs are not all stopped.
- On Linux, a folder on a file system that ignores case (ext4 with casefold) is read in the case it is written: `~/.SSH` is not read as `~/.ssh`. On macOS and Windows every case is read.
- Three tests depend on the speed of the computer (the work bound of the guard's text reader and of the policy reader, and the terminal's restore on a signal) and can fail on a busy one; run them again.
- `komando fs` (files on servers) still answers in v0.18.x. v0.19.0 removes it, with every caller, doc and test; a removal is a breaking change and does not come in a patch.
- `komando pkg` (packages on servers) still answers in v0.18.x. v0.19.0 removes it, with every caller, doc and test.
- `komando docker` still answers in v0.18.x. v0.19.0 removes it, with every caller, doc and test.
- `komando logs` still answers in v0.18.x. v0.19.0 removes it, with every caller, doc and test.

## [0.18.1] - 2026-12-01

### Highlights

- **Update every computer where an AI agent works with komando.** This patch closes more of what v0.18.0 named under Known issues for the agent guard: the guard follows each form of a directory command, and refuses komando run through `sudo` or `doas` without the variables that mark an AI agent. The guard is still a seatbelt against the mistakes of an AI agent, not a wall against an agent that works against you ([Safety](docs/features/safety.md#what-the-guard-is-for)). What it does not stop yet is listed under Known issues below.
- **A patch release.** No command is renamed and the store stays in format 3. Update with `komando update` ([Update to v0.18.1](docs/features/install.md#update-to-v0181)).
- Do not use `--delete` with a sync from object storage or SFTP, or between names that differ only by case on macOS and Windows, until a later patch: see Known issues.

### Security

- The agent guard treats komando run through `sudo` or `doas` (directly, or through a shell or another program that `sudo` or `doas` starts) as run without the variables that mark an AI agent, and refuses it, unless it can prove the variables are kept: `sudo -E` or `sudo --preserve-env` with no list, and no `-i`. A program the guard cannot name (`$K`) behind `sudo` is refused too. The guard also reads the word after `env -P`, `-L` and `-U` (macOS) as that option's value, not as the program. It may refuse a few command lines it let through before; run komando without `sudo`, which it does not need on this computer.
- The agent guard reads a relative name from the folder the shell is really in after each form of a directory command. `pushd -n` only adds to the folder stack, so the shell stays where it was; so does `cd`, `chdir`, `pushd` or `popd` behind a program that runs outside the shell (`env`, `nohup`, `nice`, `timeout` and the other wrappers). An option no shell knows for the command, `command` before `cd`, and a `CDPATH` set in front of `cd` make the folder unknown. After a directory command whose folder it cannot know, the guard refuses a relative name that a command reads when a part of it names a protected folder or file, as it already did for a name a command writes; a recursive read there is also refused for the folder itself or one above it. The guard may refuse a few command lines it let through before; run such a line in your own terminal.

### Fixed

- The refusals of `--ask-password` and `--ask-psk` no longer name a flag that does not exist (`--password-ref`, `--psk-ref`) or a `credential:NAME` form the flag does not take: given together with the flag that takes a saved secret, on an edit, the refusal names `--credential` or `--psk-credential`; the hints of the refusals when nobody can type the password and when the secret's name is already taken name the same flag and the name alone. A refusal of `--credential` together with `--unset credential` (and of the other credential flags) names the flags as typed.
- The docs no longer name commands that do not exist: `dump` where the command is `komando database KIND backup` (the databases page and the table of verbs), and `komando guide install` and `komando guide uninstall` where the commands are `komando agent skill install` and `komando agent skill uninstall`. A test now catches these spellings.

### Corrected in the notes of 0.18.0

- The notes of 0.18.0 named the built-in snippets `fs-cat` and `fs-list`. They do not exist. The 15 built-in snippets are `facts`, `facts-only`, `svc-list`, `svc-status`, `docker-ps`, `docker-images`, `docker-stats`, `docker-prune-preview`, `logs`, `docker-logs`, `pkg-upgradable`, `pkg-security`, `pkg-security-refresh`, `helm-list` and `helm-release`; `komando snippet list` shows them.
- The Breaking lines of 0.18.0 did not list `fs`, `pkg`, `docker` and `logs`, and they were not removed: all four still answer in v0.18.0 and in v0.18.1. See Known issues.
- The Known issues of 0.18.0 said the next patch closes four things. v0.18.1 closes one of them, the folder `pushd -n` leaves the shell in. The other three are not closed and are listed under Known issues below: a path that holds a space, an agent's settings folder moved by a variable, and a recursive read aimed directly at a credential folder. The two lines on `copy --sync` with `--delete` are not closed either.

### Known issues

- An AI agent's settings folder that a variable moves (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`, `CURSOR_CONFIG_DIR`) is not protected: the guard, `komando agent skill install`, `komando doctor` and `komando update` know the default folder only.
- The guard does not check a path that holds a space; on Windows this includes every path under a home folder whose name holds a space.
- A recursive read aimed directly at a credential folder (the ssh folder, docker's folder, the GitHub CLI's folder) is not stopped.
- Program text an agent gives to an interpreter on the command line (`python3 -c`, `perl -e`, `node -e`), and a script an agent writes and then runs, are not read as a write.
- The commands that print a stored token (`gh auth token`, `git credential fill`, `kubectl config view --raw` and the like) are not stopped.
- A hard link to a protected file is not always read as that file.
- Command lines that go through a shell start file, through a `sudo` form the guard does not read, or through a word that is only put together while the line runs are not all stopped.
- Do not use `copy --sync` with `--delete` from an SFTP source folder written with a double slash or a dot part (`//`, `/./`, a trailing `/.`) until a later patch.
- Do not use `copy --sync` with `--delete` between names that differ only by case on macOS and Windows until a later patch.
- `komando fs` (files on servers) still answers in v0.18.x. v0.19.0 removes it, with every caller, doc and test; a removal is a breaking change and does not come in a patch.
- `komando pkg` (packages on servers) still answers in v0.18.x. v0.19.0 removes it, with every caller, doc and test.
- `komando docker` still answers in v0.18.x. v0.19.0 removes it, with every caller, doc and test.
- `komando logs` still answers in v0.18.x. v0.19.0 removes it, with every caller, doc and test.

## [0.18.0] - 2026-11-30

### Highlights

- **Run the dry run first.** Before you update, run the new version's `komando doctor --dry-run`, installed beside the one you have ([Update to v0.18.0](docs/features/install.md#update-to-v0180)). It changes nothing and says whether the store moves to format 3, or what to fix first, with the last v0.17 release, its install line and the commands to run there.
- **One way to move the store.** Only `komando doctor`, typed by you in your own terminal, moves the store to format 3, after it shows the plan and you answer `y`.
- **A new command tree.** Every command is under its type and provider (`komando database postgres query`, `komando host ssh exec`, `komando copy`). The old words are gone and no alias is kept; the lines marked **Breaking** below name each one and what replaces it.
- **Update every computer where an AI agent works with komando.** The guard is a seatbelt against the mistakes of an AI agent, not a wall against an agent that works against you ([Safety](docs/features/safety.md#what-the-guard-is-for)). It stops the ordinary command lines that would touch a protected place; it does not stop a script an agent writes and then runs, or a value hidden on purpose. v0.18.1, the patch after this release, closes more of those. If `~/.aws`, `~/.ssh` or an AI agent's settings folder is a link to another folder (a dotfiles repo, a synced folder), upgrade: v0.15.0 to v0.17.5 compared the `~/.aws` and `~/.ssh` stores by their name only, and so did v0.17.2 to v0.17.5 for an agent's settings folder and its hook settings files (they were not protected before v0.17.2), so a write or a read where the link leads was not stopped.
- **Do not use `--delete` with a sync from object storage or SFTP before you update, and not from some sources after it.** A sync down with `--delete` (`sync` before v0.18.0, `copy --sync` now) could remove a local file the source has, for some spellings of a source folder or key, and on macOS and Windows for names that differ only by case. This is proven for v0.17.5; the earlier releases that have `sync` (v0.13.0 on) were not checked, so treat them the same. v0.18.0 refuses an object-storage key with an empty or dot part before anything is copied or deleted (see Fixed). It does not yet cover an SFTP source folder written with a double slash or a dot part, or names that differ only by case on macOS and Windows: see Known issues, and do not use `--delete` there until the next patch.

### Added

- `komando credential key install SERVER --user NAME --public-key-file FILE [--from-address ADDRESS]` installs a phone's key for that user on one server, always behind komando's gate there (`restrict`, `command=` to the server's own `komando ssh-gate --here`, `from=` when given). A person at a terminal only. komando checks the key file, the user (never uid 0), and that the server's komando is owned by root, not writable by others, outside the home and has the server mode (`KEY_USER_INVALID`, `KOMANDO_MISSING`, `GATE_BINARY_INVALID`, `GATE_UNSUPPORTED`, `KEY_LINE_CONFLICT`).
- `ssh-gate --here`, the gate's server mode for such a key: no write to the gate, `~/.ssh`, a shell start file or komando's own files by any name (`SSH_GATE_REFUSED`, naming the path), only readings and the package and file-read commands, no `exec` or other command that runs a program of your choosing, no dangerous command, no `--sudo`, no read of another user's home, and nothing at all as root. `ssh-gate status` reports `here`. Each record also goes to the server's system log. This version answers `ssh-gate status` only in server mode; the commands follow in a later release.
- `komando policy edit RULE --off` switches a rule off, everywhere or with `--add-server` and `--add-group` only on those servers (a group as its servers are when you switch it); `--off=false` switches it on again everywhere, and `--rm-server` and `--rm-group` on those servers. komando asks first, naming the rule, the servers and what it will no longer stop; an AI agent's request opens the approval window, and for a rule that keeps the others working (such as `check-failed`, `decode-run` or `rm-root`) you type its name at a terminal. `policy show RULE`, `policy list`, `policy check` and `komando doctor` show every rule that is off, and the audit log keeps each switch with the servers before and after.
- Built-in snippets for what some removed commands read are on by default: `facts`, `svc-list`, `svc-status`, `pkg-upgradable`, `pkg-security`, `docker-ps` and more. `komando snippet list` shows all of them and what each runs.

### Changed

- **Breaking:** `host ssh shell` comes back to a shell session with `--resume ID`, not `--attach`: `--attach` is now only `host ssh exec`'s (a list of session IDs), so one flag name has one type. No alias is kept; shell sessions are not built yet, so nothing ran with the old flag.
- On Linux and BSD the approval window and the password window of a `--login ask` server show their text in a window of its own, with a second window for the approval code or the password. Both windows carry the same request tag in their title, and a second request opens its windows only after the first has closed both of its own. The answer counts only while the text window is still open: closing it, or Deny or Cancel in either window, is a no.
- komando starts faster as commands are added: a run prepares only the commands its line names (and lists their sub-commands), not every command. `komando schema` still reads every command. A command that was not prepared runs nothing and stops with `PREPARE_FAILED`, a bug to report.
- Credentials have one path: `komando credential password` and `credential token` take add, show, rename and remove (both kinds read the same saved values; `add` saves a new name as the kind of its leaf, and a rename keeps it); `credential list` and `credential run` replace `secret list` and `secret run`. SSH keys are `credential key` (add, create, edit, install, uninstall, list, show, rename, remove: `key gen` is `create`, `deploy` is `install`, `revoke` is `uninstall`), and the server CAs are `credential certificate` (add, list, remove). A key's passphrase is `--passphrase-credential NAME` (was `--passphrase-ref secret:NAME`). `secret keychain` and `secret passphrase` are `config vault keychain` and `config vault passphrase`. The old `key`, `secret` and `host ca` commands are gone.
- **Breaking:** `komando credential list -o json` names its rows `credentials`, not `secrets` (`data.credentials[]`, with `count` as before), and each row has a `kind` (`password`, `token` or `key`) beside `name`, `updated_at` and `used_by`. No alias is kept: a script that reads `data.secrets` reads `data.credentials`. A value saved before this change that was saved as a token shows `token`, whatever it holds. For an AI agent a row shows only its name, kind, changed time and where it is used.
- Groups, policy, snippets, the audit log and the agent skill have their new paths: `group add` and `group rm` are `group create` and `group remove` (`group show GROUP` and `group list GROUP` print the same); `policy deny` and `policy rm` are `policy create` and `policy remove`; `recipe` is `snippet` (`snippet create`, `list`, `show`, `exec`, `remove`); `audit` is `audit list` and `audit verify` is `audit check`; `guide install` and `guide uninstall` are `agent skill install` and `agent skill uninstall`. The old words are gone, with no alias; `guide` itself still prints the playbook.
- The error codes of snippets are `SNIPPET_BUILTIN`, `SNIPPET_CHANGED`, `SNIPPET_EXISTS` and `SNIPPET_NOT_FOUND`; they were `RECIPE_BUILTIN`, `RECIPE_CHANGED`, `RECIPE_EXISTS` and `RECIPE_NOT_FOUND`. A script that matches the old codes changes them (no alias is kept).
- The bare `komando audit` no longer lists the log: on a terminal it prints the help of `audit`, and piped or with `-o json` it is a `USAGE` error (exit 2, "komando audit needs a command"). A script that called the bare form must name a command: `komando audit list`.
- One `komando copy SOURCE DESTINATION` copies files between this computer, servers and storage conns in either direction, and from one server or conn to another. `cp`, `upload`, `download`, `sync`, `storage upload` and `storage download` are gone: `copy ./app.tar.gz web1:/tmp/app.tar.gz` sends, `copy web1:/var/log/app.log ./logs/` fetches (the old `--to` is the destination), `copy - web1:/tmp/motd` reads stdin and `copy web1:/etc/hosts -` streams to stdout, and `--sync` (with `--delete`, `--emptied` and `--exclude`) is the old `sync`. A read-only ssh-gate key may still stream one file to its own output; every other copy is a change.
- A copy from a server or a storage conn to this computer is now the change tier, stricter than the read tier that `download` and `storage download` had.
- `komando copy` does not take the `s3://` and `gs://` forms that `storage upload` and `storage download` took; name the conn and the key as `CONN:KEY`.
- Storage has a path per provider: `komando storage s3|gcs|azblob|sftp|ftp|smb|webdav` take add, edit, list, remove, rename, show and test, and `storage PROVIDER object` takes list, read, create, move, delete (and link on s3, gcs and azblob). `storage add`, `list`, `cat`, `mkdir`, `mv`, `rm` and `link` are gone; `--credential NAME` names the stored password. `storage chmod CONN MODE PATH` is `object move NAME PATH --mode MODE` (SFTP only). `storage upload` and `download` stay where they are until the copy step.
- Databases have a path per provider: `komando database postgres`, `mysql`, `sqlserver`, `oracle`, `clickhouse`, `snowflake`, `bigquery`, `sqlite` and `mongodb` take add, edit, list, remove, rename, show, test and query; PostgreSQL and MySQL also take backup and restore, SQLite backup, and every SQL kind shell. `db add`, `db query`, `db dump`, `db restore` and `db shell` are gone, no alias: `db dump` is `database KIND backup`. `--credential NAME` names the stored password. A database of another provider is refused with the path that fits it (`WRONG_KIND`). A kind without a backup, restore or shell has no such command (`USAGE`), where `db dump` said `NOT_SUPPORTED`. `db schema`, `info`, `explain`, `activity`, `locks`, `sizes`, `kill`, `user`, `grant` and `revoke` stay until their removal. The noun aliases `database` and `databases` now name the new group; `db` keeps `dbs` and `sql`. The short flags `-g` and `-t` of `db add` have no form in the new tree.
- The command that the audit log and the JSON envelope name for a database command is now `database.<provider>.query` (and the same for add, edit, backup, restore, shell and the other verbs), not `db.query`: `komando audit list --command db` no longer matches new records, use `--command database`. Records written before keep their old names.
- Servers have a path per provider: `komando host ssh` and `komando host winrm` take add, edit, list, remove, rename, show, test, exec and shell; `host ssh` also takes trust and `tunnel` (start, list, stop). `host add`, `edit`, `mv`, `list`, `show`, `rm`, `test` and `trust`, the top-level `exec`, `shell` and `tunnel`, and their aliases `run`, `x`, `ssh`, `connect` and `pf` are gone. A server must be of the provider in the path: another provider's server is `WRONG_KIND`, and the hint names the path that fits it. The ssh-gate key that opens a shell sends `komando host ssh shell SERVER`. `host ca` and `host ssh-command` stay where they are for now.
- **Breaking:** The store moves to format 3 only from `komando doctor`: typed by a person in their own terminal (not over SSH), or run by the Komando app through komando's safety-tier approval window drawn by the signed bundled core. komando first shows the plan (the counts, the backup, that v0.17.5 and older no longer open the store after the move, the way back) and asks one yes or no, default no; a no changes nothing. Every other command, `komando doctor --dry-run`, an AI agent and a script change nothing on a store that has not moved and say to run `komando doctor`; help, version, completion, schema and guide keep working. A backup `store-v0-17-backup-YYYY-MM-DD-HHMMSS.db` is made first, beside `store.db`; `komando doctor` names it with its age. Back to v0.17.5: stop komando, move `store.db` aside, copy the backup to `store.db`, run v0.17.5 and `komando doctor --accept-old-copy` in your own terminal.
- In text output a dry run ends with `Dry run: nothing was changed (the audit log may note the dry run)`: the audit log may keep a row for a dry run, so you can see who tried what.
- A reference is spelled `credential:NAME` everywhere (flags, `--env`, URL options such as `?ca=credential:NAME`), and a secret in text for a file is `{{credential:NAME}}`. The old `secret:NAME` and `{{secret:NAME}}` are refused with `REFERENCE_UNSUPPORTED` and a hint that names the new spelling; the migration rewrites the ones in the store.
- A password komando keeps for a server, service, VPN or key (`--password-ref`, `--sudo-ref`, `--psk-ref`, `--passphrase-ref`) takes `credential:NAME` only. A reference to an outside store there (`env:VAR`, `file:PATH`, `op://...`, `bw://...`, `kdbx:...`, `vault:...`, `aws-sm:...`, `gcp-sm:...`, `azure-kv:...`) is refused with `REFERENCE_UNSUPPORTED`, and the forms ask for a saved secret instead of a password manager. This stops working in this release: logging in to a server, service or VPN with a password that komando reads from an outside store at each login. Save the secret as a credential and use `credential:NAME`; reading a credential from an outside store comes back with the credential store paths in a later release. The move to format 3 stops on one already in the store before it writes anything or makes a backup: it names each server, service, VPN or key by kind and field (never the reference), and gives the steps of the fix: install the last v0.17 release (named, with its install line), save the secret there with `komando secret set NAME` and point the field at `secret:NAME`, then `komando update` again; the move makes it `credential:NAME`. `komando doctor --dry-run` lists the same fields and the same steps, so the fix can be made before the update. `--env` and `db user add` and `passwd` still read an outside store for one command.
- **Breaking:** the columns of `komando import csv` are `credential` and `sudo-credential`, the same words as the flags `--credential` and `--sudo-credential`; they were `password-ref` and `sudo-ref`. No alias is kept: a file with the old column names stops with `USAGE` ("the file has a column komando does not import", nothing is imported), so rename the two header cells.
- **Breaking:** `import komando` refuses an export file written by v0.17 or older, plain or sealed, when it names passwords the old way (`secret:NAME`): `REFERENCE_UNSUPPORTED` names the fields and nothing is imported; [Import](docs/features/import.md#an-export-file-from-v017) has the steps to bring such a file in. Before, the file came in with those references cleared and a server whose environment named one left out. A v0.17 file without such a name imports as before.
- A server logs in with one credential: a password given beside a key (`--password-ref` with `--key` or `--identity`) is a usage error; before, the password was dropped without a word. A server that moves from its stored password to a key lets the password go, as the migration does.
- A key that servers use under different users gets a copy per user (`KEY-USER`; a key komando made is copied, sealed as the original). The copies are separate: each is rotated and removed by its own name, and the audit log records each copy.
- The move to format 3 keeps the time each saved password or token last changed: the credential made from it shows that time, and so does each copy when users of one value get a credential each. A value saved with no such time keeps none; the move never gives it the time of the move.
- `komando doctor --dry-run` on a store that has not moved to format 3 shows what the move would do, in counts, and writes nothing.
- `exec` on one Linux or Unix server (no `--pty`) runs in a session on the server, so it survives a dropped connection: it prints the session ID first (the first JSON line), waits `--wait` (default 1 minute) and returns the output and exit code, or exits 7 (`SESSION_WAIT_TIMEOUT`) with `next_from` while the run goes on. `exec SERVER --attach ID` reads the rest (`--offset N` only what is new), `--attach ID --stop` stops it (`--signal`), `--attach ID --remove` deletes a finished one, and `--log-max` caps the output the server keeps. `komando status` lists the sessions as `exec_sessions`. The single-server result merges stdout and stderr into one output.
- An `exec` session that runs under `sudo` ends at its timeout also with a sudo older than 1.9.13, and its output file does not grow after the stop. At a timeout, up to 4 KiB of the last output can be lost when a process that survived the stop still holds the output.
- `pkg-upgradable` and `pkg-security` no longer refresh the package index when they only read (dnf and yum with `-C`, zypper with `--no-refresh`); with no cache they say `index-age: never` and give an empty list with a warning. A saved recipe with the name of a built-in snippet stops with `SNIPPET_NAME_CONFLICT` and a hint to save it under another name.
- The `job` group is gone: `job start`, `status`, `logs`, `wait`, `kill`, `rm` and `list` are `exec` in a session, `exec SERVER --attach ID`, `--stop` and `--remove`. The error codes `JOB_FAILED`, `JOB_KILLED`, `JOB_LOST`, `JOB_NOT_FOUND`, `JOB_RUNNING`, `JOB_START_FAILED` and `WAIT_TIMEOUT` are gone with it; a run that ends without an exit code is a session whose result says so. This version cannot read, stop or list v0.17 jobs: before you update, end each one with v0.17 (`komando job wait ID`, or `komando job kill ID`, then `komando job rm ID`). A job record komando has not seen end blocks the store's move to the new format (`STORE_IN_USE`) until you mark it ended: `komando doctor` lists each one (ID, server, program, start) and asks, for all at once or one by one; one whose process still runs is not marked, and doctor names its server and folder. The job folders on the servers (`~/.komando/jobs/ID/`, whose `out.log` may hold secrets or personal data) are never read or removed by this version: delete them by hand, for example `komando host ssh exec SERVER -- rm -rf ~/.komando/jobs`.
- Registries have a path per provider: `komando registry oci` takes add, edit, list, remove, rename, show and test, and `registry oci image` takes list, show, copy, delete and prune. `registry add`, `list`, `inspect`, `copy`, `rm` and `prune` are gone, with the aliases `get`, `show` and `cp` of the old ones; `--credential NAME` names the stored password. The arguments name the registry as NAME, not CONN.
- Queues have a path per provider: `komando queue kafka`, `rabbitmq`, `nats`, `sqs` and `pubsub` take add, edit, list, remove, rename, show, test and info; `topic` takes list, show, create and delete; `message` takes list, create and delete (`--all` empties a topic); Kafka, NATS and Pub/Sub also have `consumer` (list; Kafka and NATS also show). `queue add`, `list`, `ls`, `describe`, `create`, `rm`, `peek`, `send`, `purge`, `groups`, `lag` and `info` and the aliases `kafka`, `rabbitmq`, `nats`, `sqs` and `pubsub` under `queue` are gone. A conn must be of the provider in the path: another provider's conn gets `WRONG_KIND` with the path that fits. `message delete` without `--all` deletes nothing. RabbitMQ and SQS have no `consumer` commands, and Pub/Sub has no `consumer show`: they answered `NOT_SUPPORTED` before and are not in the path now.
- VPNs have a path per kind: `komando vpn wireguard`, `openvpn`, `globalprotect`, `fortinet`, `anyconnect`, `pulse`, `f5`, `l2tp`, `ipsec`, `ikev2`, `tailscale`, `system`, `socks` and `proxy` take add, edit, list, remove, rename, show, test, start, stop and status. `vpn add NAME KIND`, `up`, `down`, `rm`, `mv`, `status`, `list`, `show`, `edit` and `test` and the kind aliases `pritunl`, `cisco` and `xauth` are gone; a kind takes only its own flags, and `--credential NAME` and `--psk-credential NAME` name the stored password and pre-shared key (a full reference such as `env:VAR` or `op://...` is still accepted). A VPN must be of the kind in the path: another kind gets `WRONG_KIND` with the path that fits. `stop` takes one name (`vpn down --all` is gone), `status` lists the VPNs of its kind or the one VPN named, and `komando schema vpn KIND add` lists the options of that kind. The short flags `-g` and `-t` of `add` and `edit` have no form in the new tree.
- Caches have a path per provider: `komando cache redis` and `komando cache memcached` take add, edit, list, remove, rename, show, test and raw. `cache add` and `cache run` are gone (`cache redis raw NAME -- COMMAND` is `cache run`, with `--write` as before); `--credential NAME` names the stored password. A URL of another provider, or an entry saved for another one, is refused with the path that fits. `cache get`, `keys`, `info`, `set` and `rm` stay until their removal. The short flags `-g` and `-t` of `add` have no form in the new tree.
- Clusters have a path per provider: `komando cluster kubernetes` takes add, edit, list, remove, rename, show, test, raw, exec and shell, and `cluster kubernetes tunnel start` is the old `cluster forward`. `cluster add`, `cluster run`, `cluster exec`, `cluster shell` and `cluster forward` are gone (`cluster kubernetes raw NAME -- COMMAND` is `cluster run`, with `--write` as before; `--credential NAME` names the stored kubeconfig). `cluster swarm raw MANAGER -- COMMAND` runs docker on a Swarm manager server; the other swarm verbs wait for the Swarm entry of the stored-data move. The aliases `k8s`, `kube` and `swarm` of `cluster` are gone, and the tunnel no longer offers `--bind` (it listens on 127.0.0.1 only, as before). A URL of another provider, or an entry saved for another one, is refused with the path that fits. `cluster status`, `list`, `get`, `describe`, `events`, `logs`, `deploy`, `history`, `rollback`, `restart`, `scale`, `apply`, `rm` and `helm` stay until their removal. The registry `list` now shows its entries.
- The agent guard's hook line refuses a tool call when the guard cannot answer (komando missing, not a program, or failing), in each agent tool's own format. The guard refuses an AI agent's change to the agents' hook settings and folders and to the komando program the hook runs. `komando doctor` checks every agent's hook line and its program, `komando guide install` replaces an older line, and `komando update` says when one is left. On Windows no guard hook is set up for now; `komando doctor` says so.
- The macOS approval window no longer answers to Space or Return: a stray key cannot deny (or allow) for you. Click **Deny** or **Allow once**, or press Esc or Cmd-W to deny. The agent's error names how the person said no (`details.denied_by`: `click` or `key`), and after a key it asks whether that was a slip.
- The macOS approval window now shows a script of up to 200 lines whole; it scrolls and allows only after the last line. Windows and Linux keep 40 lines.
- A script too long for the window ends with its own error code, `SHORTER_SCRIPT_REQUIRED`, and the message names the counted number of shown lines and the script's own line count.
- The agent guard (`komando guide guard`) refuses a tool call larger than 4 MiB, which it cannot check whole, in each agent tool's own format.
- **Breaking:** `komando cluster kubernetes raw` ends with the codes the removed `cluster` commands had, as every other cluster path does: a cluster that does not answer within `--timeout` is `TIMEOUT` (exit 7), a login program that is not on this computer is `TOOL_MISSING` (exit 3, with the kubeconfig's install hint), a login that fails is `LOGIN_FAILED` (exit 4). Before, raw said `TOOL_FAILED` (exit 5) for all three. A change that timed out is in the audit log, as a broken connection is.
- An AI agent's `db dump` stops with `NEEDS_PERSON` on every database, not only where personal data is hidden: the file holds every row as it is, passwords and tokens included. No flag lifts it; a person runs the dump in their own terminal.
- **Breaking:** these commands are removed. `host ssh-command`: a key komando made never goes to your ssh-agent for plain `ssh`, `scp` or `git`; use a key file of your own for those. `host ca revoke`: to revoke a host key or a CA key, put it in a `known_hosts` file as an `@revoked` line and run `credential certificate add NAME --from FILE`; a file with only `@revoked` lines adds no CA, says `revoked` and writes an audit row for each key. To stop trusting a CA, `credential certificate remove` it and sign the servers' keys again. `secret check` and `secret cp`: `credential password rename` renames a saved value, and nothing compares a typed value with a stored one. `conn kinds`: `komando schema` lists the kinds and their URL schemes. The top-level `rename`, with `--starts-with`, `--in-notes` and `--in-labels`: rename each entry with the rename command of its kind, for example `komando host ssh rename OLD NEW`. The error codes `SECRET_MISMATCH`, `SSH_AGENT_NEEDED`, `SSH_AGENT_REFUSED`, `VPN_NOT_FOR_OPENSSH` and `NOTHING_TO_RENAME` go with them.
- **Breaking:** these commands are removed: `cron` (`list`, `set`, `rm`), `svc` (`list`, `status`, `logs`, `start`, `stop`, `restart`, `reload`, `enable`, `disable`, `daemon-reload`), `user` (`add`, `list`, `lock`, `unlock`, `rm`), `net` (`check`, `dns`, `http`, `ports`), `facts` and `reboot`. Run the program yourself with `komando host ssh exec SERVER -- COMMAND`; the rules that stopped a reboot, a locked account, a removed user and a stopped SSH service read that line as they read these commands. `komando snippet exec facts SERVER`, `snippet exec svc-list` and `snippet exec svc-status` read what `facts`, `svc list` and `svc status` showed.
- **Breaking:** these commands are removed. `cert` and `cert check`: no replacement in the command line for now. `help`: use `--help` at any level. `environment`, `exit-codes`, `output` and `safety`: the same text is in the docs (`settings.md`, `error-codes.md`, `output.md` and `safety.md` in `docs/features/`).
- The Kubernetes form protects each cluster the import adds when you answer yes to Production, also one added under another name such as `prod-2`; a known cluster the import leaves as it is stays as it is, and the form names the command that protects it. When komando cannot read what the import added, the form stops there, says that nothing was protected and names the command that protects each cluster.
- **Breaking:** `komando login SERVER` and `komando logout SERVER` are gone. A person logs in to a server with `komando test NAME` at a terminal: it asks what the server asks (the password, a code) and keeps one login for the `login_for` time (8 hours by default), which an AI agent's commands then use. `komando test NAME --end` ends it, and `komando test --end` ends every kept login, and several servers are `komando test a,b --end`; `komando status` lists them as before. `test` keeps a login only for a server that needs a person step (a code, a typed password, a login ask), where `login SERVER` kept one for any server. `login --dry-run` and the `login` and `logout` output records (`login.host`, `logout`) are gone, and the audit record of ending a login is now `test.end`. `komando login aws` and `komando logout aws` stay for AWS IAM Identity Center (SSO), and `komando login gcp` and `komando login azure` still say they are not built.
- **Breaking:** the selector `kind:conn` is gone, and it is no longer offered by completion. Before, `komando list kind:conn`, `komando test kind:conn` and `komando export kind:conn` picked every conn at once; now a selector with it is a `USAGE` error (exit 2). No one selector picks every conn. Name the type instead: `kind:database`, `kind:cache`, `kind:queue`, `kind:storage`, `kind:cluster` or `kind:registry` (`kind:db` and the other family words still work), or a kind such as `kind:postgres`, or a group, a tag or a glob. `kind:host` and `kind:vpn` are unchanged.
- **Breaking:** the 13 `db` commands that `database KIND query` replaces are gone, and with them the `db` group: `db info`, `db schema`, `db activity`, `db locks`, `db sizes`, `db explain`, `db kill`, `db grant`, `db revoke` and `db user` (`list`, `rm`, `show`). Send the SQL (or the MongoDB command) with `database KIND query`; a statement that changes users or rights, or ends a session, needs `--write` and, for an AI agent, `--allow-dangerous`. `db user add` and `db user passwd` are `database KIND user add` and `database KIND user edit` (PostgreSQL, MySQL, SQL Server, Oracle and ClickHouse): the password comes from a saved credential named with `--credential NAME` (it replaces `--password-ref`), an AI agent still needs `--yes` and a person's yes before it goes to the server (`SECRET_DESTINATION`), and PostgreSQL and ClickHouse still get a hash komando computes, so the password never reaches those servers or their logs. A role that cannot log in (`--no-login`) is SQL now: `create role NAME nologin`. What goes with them: a plan without running the statement on SQL Server and Oracle (`db explain` used `SET SHOWPLAN_TEXT`, `SET STATISTICS PROFILE` and `EXPLAIN PLAN`): read the plan of a statement that ran from `sys.dm_exec_query_plan` or `V$SQL_PLAN`; BigQuery's plan table (use `--dry-run`); MariaDB's `explain --analyze` (komando rewrote it as `ANALYZE`); the preview of `db kill --dry-run`, which named the session it would stop; the one schema view across engines (indexes, foreign keys, checks and keys) and the sizes and durations in human units, which the catalog queries give per engine; and for grant and revoke at your terminal, typing the user's name: you type the conn's name. Dropping a user through `query` still asks you to type the user's name. The error codes `DB_USER_IN_USE`, `KILL_FAILED` and `SESSION_NOT_FOUND` are gone (the server's own error says why a user is not dropped or a session not stopped).
- **Breaking:** The `conn` group is gone, with its alias `conns`; no alias is kept. Each entry is under its type and provider: `conn add NAME URL` is `TYPE PROVIDER add NAME URL` (`database postgres add`, `cache redis add`, `queue kafka add`, `storage s3 add`, `cluster kubernetes add`, `registry oci add`); `conn edit`, `conn show` and `conn rename` are `TYPE PROVIDER edit`, `show` and `rename` (`conn mv` has no synonym); `conn rm` is `TYPE PROVIDER remove`, which takes entries of that type and provider only; `conn list` and `conn ls` are `TYPE PROVIDER list`, or `komando list` for everything; `conn test` is `komando test TARGET` or `TYPE PROVIDER test`. `conn kinds` is gone: `komando schema TYPE PROVIDER add` lists the kinds a provider takes under `add_kinds` (URL schemes, URL example, default port, flags). The audit log and the JSON envelope name the new IDs (`database.postgres.add`, not `conn.add`); `conn.kinds` is gone.
- **Breaking:** `--password-ref credential:NAME` of `conn add` and `conn edit` is `--credential NAME` on each provider's add and edit, and `--unset password-ref` is `--unset credential`. `-g` and `-t` of `conn add` are `--group` and `--tag`; on `conn edit` they are `--add-group` and `--add-tag`.

### Security

- The approval and password windows pass their text to their helper program on standard input, or in a file of komando's own.
- In the SQL of `database KIND query`, the approval window hides a password literal in user statements (`PASSWORD '...'`, `IDENTIFIED BY '...'`, `SET PASSWORD = '...'`, `WITH PASSWORD = '...'`) and a plain literal for a column whose name ends in a secret word (`token = '...'`, `api_key = '...'`, an `INSERT ... VALUES` item; `token_type` shows in clear), when each statement is a user statement or an `UPDATE`, `DELETE`, `SELECT` or `INSERT` with no function call, `CASE`, subquery or variable. They show as `[hidden]`; the rest shows in clear, and the statement runs as typed. The audit log keeps those literals as `***`.
- The agent guard (`komando guide guard`) refuses the shell's own ways to print every variable (`env`, `printenv`, `set`, `export`, `declare`, `typeset`, and `ps` with the environment flag), and follows a folder word that holds a variable. A program an agent writes, or a value hidden on purpose, is not stopped. Update every computer where an AI agent works with komando.
- Hardening of the check of destructive commands (`komando policy`). Update every computer where komando runs commands on servers. komando now reads more of the text a command line hands to a shell or to another program to run, so a rule may stop a few command lines it let through before; a line it cannot read to the end is refused (`check-failed`): run such a line in your own terminal.
- A replace keeps the protected mark: a protected server, conn or VPN replaced by `import ... --overwrite` or `add --overwrite` (after a yes) stays protected. Before, it came back unprotected. Only its `edit` with `--protected=false` takes the mark away; `add --overwrite --protected=false` says so in a warning that names that edit.
- The agent guard and komando's own writers check a protected folder or file by where it really is, not only by its name: when `~/.aws`, `~/.ssh`, `~/.config`, an agent's settings folder or its hook settings file is a link (a dotfiles manager makes such links), or a file ssh, kubectl, gpg, docker or the cloud tools read in such a folder is one (`~/.ssh/config` a link into a dotfiles repo), a write where it leads is refused as a write to the name is, also when that place is not made yet, and a read there of a file with credentials (the kube config, the aws credentials, docker's `config.json`), also a recursive read of a folder that holds it, is refused as a read by the name is. If your protected folders are links, update every computer where an AI agent works with komando.
- The agent guard refuses an AI agent's write, by the ordinary commands that write (an edit, a redirect, `tee`, `cp`, `mv`, `ln`, `sed -i`, `rm`) and by its Write and Edit tools, to any file in the ssh folder, docker's folder, komando's folder and the credential stores, files it may read there (an ssh config, `known_hosts`, `authorized_keys`, a public key) too, and to an agent's hook scripts (the `hooks` folder in its settings folder). Program text an agent gives to an interpreter on the same line (`python3 -c`, `perl -e`, `node -e`) is not read as a write yet. It keeps the GitHub CLI's hosts file from an agent's reads by name; a recursive read of its folder, and the commands that print a stored token (`gh auth token` and the like), are not stopped yet. komando's own writers also keep the home's secret dot files (`.npmrc`, `.pgpass`, `.my.cnf`, `.pypirc`, `.env`).
- `import komando` refuses a sealed file whose scrypt settings ask for more than 256 MiB of memory (`SEALED_FILE_UNSUPPORTED`). The limit was 4 GiB. Files komando makes take 128 MiB and open as before.

### Fixed

- The agent guard no longer takes the repository name of a `gh` command (`gh pr view 1 -R OWNER/komando`) for the path of a program. A literal `OWNER/REPO` after `-R` or `--repo` of `gh` counts as a repository when the command writes no local file and the line names it nowhere else; any other name ending in `/komando` is judged as before.
- `import komando` refuses an export file written by v0.17 or older, plain or sealed, when it names passwords the old way (`secret:NAME`): `REFERENCE_UNSUPPORTED` names the fields and nothing is imported; [Import](docs/features/import.md#an-export-file-from-v017) has the steps to bring such a file in. Before, the file came in with those references cleared and a server whose environment named one left out. A v0.17 file without such a name imports as before.
- `import` keeps a conn's URL setting or option that names a secret (`?creds=credential:NAME`, `?ca=credential:NAME`) only when that secret is not on this computer yet, from any source; an export file's password reference already had this rule. Otherwise the setting is left out and the result names the conn and the setting. A credential that reads its value from an outside store counts as on this computer, for these settings, for password references and for a sealed file's secrets.
- The agent guard (`komando guide guard`) on Windows checks a long command line in a fraction of the time: it follows each path's links, looks up each file and finds the komando program once for each check of a tool call, not again for every word. On Windows the agent guard read a path that starts at the root but names no drive (`/Users/me/.komando`, `\Users\me\.komando`) as a folder inside the working folder: an agent's Read or Write of komando's folder written that way got through, and `/.komando` from the home folder was refused as if it were `~/.komando`. Such a path is now read on the drive of the working folder, so `cd /tmp` on a line also no longer goes one folder deeper each time.
- `ssh-gate`: a key's run connects only to addresses the gate judged. komando looks a name up once, refuses it when the lookup fails or any answer is this computer, and connects to those answers, not to the name again, so DNS can no longer answer the gate's check one address and the connection another. An address a server hands back (a Kafka listener, a Mongo member, a Redis redirect, an FTP data port) is judged the same way. This computer is: loopback, `0.0.0.0/8`, `::`, `::127.0.0.1`, multicast and broadcast, any address of its network interfaces (its LAN), every link-local address (`169.254.0.0/16`, `fe80::/10`), the cloud metadata addresses, which hand out the machine's own credentials (`169.254.169.254`, all of AWS's `fd00:ec2::/32`, `fd20:ce::254`, `100.100.100.200`, `168.63.129.16`, `192.0.0.192`; `fd00:c1::a9fe:a9fe`, which Oracle's pages do not name, is refused as a precaution), an IPv6 address that carries one of these as IPv4 (NAT64 `64:ff9b::/96`, `::ffff:0:a.b.c.d`), and any address written with a zone (`%en0`). 6to4 (`2002::/16`), Teredo (`2001::/32`) and local NAT64 (`64:ff9b:1::/48`) addresses are refused too: the gate cannot read the IPv4 address they lead to (`SSH_GATE_REFUSED`). For a key this also means: a name that resolves only through a VPN is refused, a Kubernetes conn's kubeconfig `proxy-url` is not used, a conn with `?resolve=IP` is judged by that IP (its name only as written), a server or jump host reached by its proxy command (an SSM bastion) is refused only when its address is this computer, and a server whose jump host is this computer is refused at the dial, also when the target behind it is elsewhere. A person's and an AI agent's runs connect as before.
- The agent guard no longer refuses lines that only name komando: an Orca worktree of the komando repo (`--repo komando`), `2>&1` or `>&2` on a line with `gh -R sgnd/komando`, a komando run or a reader printing to the screen next to another command on a plain line (`python3 -c ...; komando version`, `sleep 5; komando list`). A line is plain when it holds no `$`, backtick, `!`, parenthesis outside quotes, heredoc, file redirect, group, loop, background job or `BASH_COMMAND`, and no word that runs code, reads the line back, changes the folder or changes what a program name runs (`eval`, `trap`, `source`, `.`, a shell, `exec`, `command`, `builtin`, `declare`, `export`, `alias`, `hash`, `set`, `history`, `cd` and the like). Any other line, and a reader whose output goes on through a pipe or that sets a variable (`printf -v`, `read`), is checked whole, as before.
- The agent guard (`komando guide guard`) no longer opens komando's store and vault on each tool call: with several agent sessions it took up to 600 MB and several seconds per call, now about 50 MB and under 0.1 s. It also caps its own memory and CPU, and a path with more than one name (a hard link) is checked about six times faster. An idle VPN now closes at the next komando command, not at an agent's next tool call.
- The agent guard no longer refuses read-only lines that name its hook settings or the komando program: `cut`, `sort` and `uniq` without an output file, `sed` and `awk` without an in-place edit and without a write or a command in their program, `go version -m`, and any of them after `rtk`. The forms that write are still refused. A word ending in `/komando` that names no file, such as `gh pr view -R sgnd/komando`, a git URL or a loop over repo names, is no longer taken for the komando program on a line that only reads with gh, git or the readers; creating, linking, moving or changing a file named komando is still refused everywhere.
- Commands that ask you first (removing a protected server, conn or VPN, editing one that sends a stored password elsewhere, removing a deny rule, renaming, deleting a big group) now ask before they take komando's store lock, not while they hold it. Other komando processes, such as an agent's commands or background jobs, no longer wait for your answer. The questions are the same; when the store changed while you answered, so that the change now covers more, komando asks again.
- The approval window shows a script with a word such as `BYPASSRLS` again: `bypass` is not read as the name of a password.
- Every edit that can turn protection off (`host`, `vpn`, `cache` and `registry` with `edit --protected=false`) reads as a safety change in `komando schema`, as the old `conn edit` did; at run time they were stopped all along.
- `import` of a sealed file keeps a credential that reads its value from an outside store as it is: the file's value replaces it only with `--overwrite` and your yes. Before, the file's value stood in for the outside one wherever that credential is used.
- Importing the same file again skips a conn whose URL named a secret that was not on this computer yet, once you have set that secret; before, it added a copy without the setting.
- When several komando processes write komando's store at once on a slow disk, a write now keeps trying instead of failing after 10 seconds with `database is locked`: up to a minute to start the change and up to a minute to save it, so at most about two minutes in all. When it first finds another komando process holding the store (after about 10 seconds), komando says so in one line on stderr, once per change. It tries again only to take the write lock and to commit, so each write still runs once and whole; past that it ends with a clear message (`STORE_BUSY` where a host key is checked, naming how long it waited).
- `copy --sync --delete`: an AI agent's `--emptied` no longer stands in for the approval window. The window names each folder the sync would empty, as the guide says; `--emptied` stays a script's answer.
- A sync down with `--delete` could delete a file it had just written when a source key held an empty part (`a//b/x` was written as `a/b/x`, then removed as a file the source does not have). `copy --sync` now refuses a source key with an empty part, a `.` or `..` part, or a slash at either end before it copies or deletes anything, in a dry run too (`UNSAFE_PATH`). A sync down with `--delete` whose listing held a key starting with a slash (such as `pfx//x` under the prefix `pfx/`) no longer hangs; this was so in v0.17.5 too.
- The guard and komando's own file-writing commands check a protected folder or file by its name and by where it really is, also when the place a link leads to is not made yet, and a written path that is itself a link is read where it leads. The refusal names the protected folder. Other files in the same dotfiles repo stay open.
- The guard no longer clears a line that names a file called `komando` when the line holds an expansion. The refusal tells the agent to write the words out in full.
- `import komando` on a file with a `null` entry in one of its lists (`hosts`, `conns`, `vpns`, `recipes`, `secrets_needed`, `keys_needed`, `deny_rules`) no longer stops with a crash: plain or sealed, the file is refused whole with `USAGE` naming the list and the position (`hosts[1] is null`), and nothing is imported. A list that is `null` as a whole still means an empty list.

### Known issues

- Do not use `copy --sync` with `--delete` from an SFTP source folder written with a double slash or a dot part (`//`, `/./`, a trailing `/.`) until the next patch.
- Do not use `copy --sync` with `--delete` between names that differ only by case on macOS and Windows until the next patch.
- The guard protects an AI agent's settings in its default folder. Where the agent is started with its settings folder moved by a variable (for example by a session manager), or the path holds a space, the settings are not protected yet; the next patch closes this.
- The guard does not check a path that holds a space; on Windows this includes every path under a home folder whose name holds a space; the next patch closes this.
- The guard reads a relative name after `pushd` with the `-n` option from the wrong folder: one option form of a directory command that does not change folder is still read as a change; the next patch closes this.
- Program text an agent gives to an interpreter on the command line (`python3 -c` and the like) is not read as a write yet.
- A recursive read aimed directly at a credential folder is not stopped yet; the next patch closes this.

## [0.17.5] - 2026-11-28

### Security

- A fix in the command guard (`komando guide guard`). Update every computer where an AI agent works with komando.

### Fixed

- The command guard no longer refuses a few harmless command lines that only name komando.

## [0.17.4] - 2026-11-26

### Fixed

- The agent guard (`komando guide guard`) answers each tool call without starting komando's commands, store and vault, so it uses much less memory and answers much faster; with several agent sessions open this was felt on every tool call. It also caps its own memory and CPU, and checks a file with more than one name (a hard link) faster. Every decision stays the same. An idle VPN now closes at the next komando command, not at an agent's next tool call.

## [0.17.3] - 2026-11-25

### Changed

- An AI agent's `komando db dump` of a database whose connection hides personal data needs a person.
- A server that a connection hiding personal data names counts as holding personal data for an AI agent's commands on it.

### Fixed

- The agent guard lets read-only commands that name its hook settings or the komando program through, and no longer refuses a repository name ending in `/komando`; changing a guard file or a file named komando is still refused.
- SQL password literals are masked in the audit log and in command output.

## [0.17.2] - 2026-11-25

### Changed

- The agent guard's hook line refuses a tool call when the guard cannot answer (komando missing, not a program, or failing), in each agent tool's own format.
- The agent guard refuses an AI agent's change to the agents' hook settings and folders and to the komando program the hook runs.
- `komando doctor` checks every agent's guard hook line and its program; `komando guide install` replaces an older line, and `komando update` says when one is left.
- Every guard hook names komando by its full path; `komando guide install` refuses with GUARD_PATH_MISSING when komando cannot tell its own path, and `komando doctor` flags a hook that names komando without one.
- The agent guard refuses an AI agent's write, move, link or mode change of any file named komando or komando.exe, and a command that names an agent's hook settings or a komando path anywhere on its line unless it only reads.
- On Windows the guard hook calls komando directly, as in 0.17.1, and `komando doctor` says that it lets a call through when komando is missing.
- A guard hook set up by an older version keeps working the old way until `komando guide install` is run again, once per computer and per project that has one.
- A refusal of a file named komando says to build it under another name (`go build -o komando-dev`) or ask the user.
- The guard also refuses hook-file and komando paths written with `\` (PowerShell and cmd); like on every system it reads the command line only, not a script file the agent wrote or an encoded PowerShell command. `komando doctor` reads a Windows program without Unix modes, and its Windows line says what the guard cannot do there.

## [0.17.1] - 2026-11-24

### Changed

- The agent guard (`komando guide guard`) answers every tool call within 3 seconds: a check that takes longer, or stops with an internal error, refuses the call.
- The agent guard refuses a tool call larger than 4 MiB, which it cannot check whole, in each agent tool's own format.

## [0.17.0] - 2026-11-22

### Highlights

- **Shell keys.** `ssh-gate line --shell-access` lets a key open a login
  shell on one server; ssh-gate checks, audits and limits it.
- **A steadier approval window on macOS.** It stays open when another app
  takes the focus, and a window that fails is reported as its own error
  (`APPROVAL_WINDOW_FAILED`), never as a Deny.
- **Agent recognition by process ancestry.** komando reads the processes
  above it, so an agent that clears its variables is still an agent.
- **SSH certificate authorities** for host keys (`host ca`), a handshake
  view in `vpn status`, and a `body_sha256` for every script or content a
  command sends.

### Added

- `KOMANDO_APPROVAL_DEBUG`: on a Mac, each approval window adds what it
  saw to `approval-debug.log` in komando's run folder (0600): the keys,
  the focus, handler errors, how it ended and `osascript`'s exit and error
  output, never the texts it shows (C237). A key is named (Tab, Return,
  Esc, Space, an arrow, Page Up, Page Down, Home, End) only while one of
  the window's own controls has focus; otherwise, as in a selectable text
  field, the log writes only a class: digit, letter, Tab, arrow or other
  (C256).
- `komando ssh-gate line --shell-access`: a key that may change things
  may also open a login shell on one server, `ssh -t HOST komando shell
  SERVER`. Its line starts with `restrict,pty,`, so sshd gives it a
  terminal when it asks for one. ssh-gate refuses the shell on a
  protected server, a Windows server or this computer, with any other
  word or flag, and without the terminal (`SSH_GATE_REFUSED`); `db shell`
  and `cluster shell` stay refused, and every other command gets the
  answer a key without `--shell-access` gets. `ssh-gate status` and
  `ssh-gate line` show `shell_access`. Not with `--read-only` (`USAGE`).
  ssh-gate opens the shell in its own process, after its checks; `komando
  shell` itself still opens none for an AI agent or a key. When the key's
  terminal changes size, the server's terminal follows. A shell key is
  full control of the server it opens on, outside komando's per-command
  policy, masking and audit.
- `komando host ca add|list|rm|revoke`: trust servers through the SSH
  certificate authority that signs their host keys (`@cert-authority`),
  with no pin per server (C38b). A pattern names at least the domain
  (`CA_HOSTS_INVALID`); only a person at a terminal can add a CA
  (`NEEDS_PERSON`). `--from` reads a known_hosts file's `@cert-authority`
  and `@revoked` lines. A `--login ask` server is never trusted through a CA.
- `komando vpn status` shows a WireGuard session's last handshake, its
  age and the tunnel's state: `up`, `idle` (no handshake for 3 minutes
  and nothing sent) or `dead` (no handshake for 3 minutes although
  something was sent or a keepalive is set). JSON: `last_handshake_at`,
  `handshake_age_seconds`, `tunnel_state` and `tunnel_dead`.
- A command that sends a script or content (`exec --script`,
  `--stdin-file`, `fs write`, an upload, `queue send`, `cluster apply`,
  `db restore`, `recipe run`) records its full SHA-256 as `body_sha256`
  in the audit record and in `meta` of its JSON output, so a person can
  match the 16 hex characters the approval window shows to the exact
  file (C197). Safety (History) says what each command's hash covers.

- The approval window speaks Indonesian (C191): `komando config set
  approval_language id`, or the default `auto`, which follows the system
  language. Every line komando writes in the window is translated, the
  risk words of each built-in rule too; the command and script are not.

- The approval window names encoded data it cannot show in a readable
  way (C208): a block of base64, base32 or hex of 64 or more characters
  (a heredoc or `a+="…"` pieces count as one block), or a long run of
  `\xNN` or octal escapes, gets a risk line with its kind, size, decoded
  size and lines, in English and Indonesian. A 64-digit hash on a line
  that names it and public PEM blocks do not count.

### Changed

- `secret set`, `import`, `vpn add` and `doctor` warn when a secret's
  value is a common word (only letters and shorter than 10 characters, or
  a common password such as `password1`). The warning names the secret,
  never the value. Such a value is easy to guess, and one of 6 or more
  characters is hidden wherever that word appears in komando's output
  (C186).
- The safety docs now say what the approval window and the approval code
  stop: an agent that works through komando or is held in a sandbox. A
  program that runs freely as you can read the vault key (keychain or
  `store.key`) and so every secret; a passphrase or the agent's own sandbox
  is the boundary.
- The approval window an AI agent's `--yes`, `--allow-dangerous` or
  `--reveal` opens on macOS and Windows is a plain system window, 440
  points of text wide, with no icon: the action as the title ("Run a
  command on db-2.example.test", "Change 4 servers"), then "Asked by"
  the agent, "Status: Protected", one "Risk:" line per risk in plain
  words ("Deletes a system folder recursively (rm -rf)", no rule ids),
  "Skips:" only for a check the other lines do not name, "Options:" for
  every flag that changes what runs or where (an --env value never),
  and "Command:" with what runs. A script shows its line count, size,
  the first 16 digits of its SHA-256 and every line, as before (a longer
  one opens no window).
  Deny stays the default and the Esc key, and the window still closes
  itself after 2 minutes.

### Security

- An AI agent is no longer a person because it cleared its variables.
  komando also reads the processes above it (macOS and Linux): a parent
  with the agent's variables, or a harness known by name or command line
  (`claude`, `codex`, `cursor-agent`, `gemini`, `opencode`, a node
  package such as `claude-code`, and others; Safety lists them), makes
  the call an agent's. A terminal from an ssh login from this computer
  no longer counts as a person. The shell refusal
  (`NEEDS_TERMINAL`), the ssh-gate refusal of an agent caller
  (`SSH_GATE_REFUSED`), the login and approval windows and the agent
  home folder all follow the caller, so `env -i komando ...` from an
  agent no longer reaches them. A program that leaves the process tree
  first (the system adopts a helper that outlives its parent) still goes
  unseen; see Safety, Limits.
- `ssh-gate`: no `--shell-access` key opens a shell while a deny rule of
  your own is set (`extra_deny_patterns`, `SSH_GATE_REFUSED`): komando
  does not see what is typed in a shell, so a shell would get past them.
- `ssh-gate`: each shell session of a key is in the audit log when it
  starts and when it ends, with the key's name (`ssh_gate`), the server
  (`hosts`) and `session`; the end record adds `duration_ms`, why it
  ended (`end`: `exit`, `idle`, `hangup`, `lost` or `error`) and the
  shell's `exit_code`. Both are written even when the audit setting is
  off, and no shell opens when the start record cannot be written. If
  the gate's process is killed, there is no end record; the start record
  still shows the session.
- `ssh-gate`: started by an AI agent on the komando computer instead of
  by sshd for a key, the gate runs nothing (`SSH_GATE_REFUSED`); the
  agent runs komando directly, under its own rules.
- `ssh-gate`: a key's shell with no input and no output for 30 minutes
  ends (`SHELL_IDLE_TIMEOUT`, exit 7).
- `komando shell`: when komando's terminal closes or a signal stops it,
  the session on the server is closed too (`CANCELLED`).
- The safety rows of `store.db` carry a policy MAC (C187, C234): the
  protected marks of servers, conns and VPNs, the other server, conn and
  VPN settings komando asks a person for (`forward_agent`,
  `proxy_command`, a trusted login program, `mfa`, `legacy_crypto`,
  `allow_pap`), the deny rules and safety settings, the approval code
  settings, pinned and revoked host keys, trusted host CAs and the
  settings row's sealed copy. It is an HMAC-SHA256 under a policy key made
  from the store's key, checked on every read and write; komando writes it
  again with each change it makes. A row changed outside komando stops
  every command with `POLICY_MAC_FAILED`, naming the row. The store's
  keys now come from its key under one label each (row, value, runtime,
  ticket, policy), and records are sealed under a new row key: a program
  given the row key alone opens no secret value, makes no ticket and
  cannot change a safety row unseen. A store made by an older komando
  gets its MAC once, on its first open; after that an older komando
  stops with `STORE_NEWER`, so update every komando that uses the folder
  and restart VPN sessions, tunnels and server logins started before.

- A new deny rule, `decode-run` (and `win-decode-run` for PowerShell),
  stops a script or command that decodes hidden text and runs it: a
  decoder (`base64 -d`, also as `-di` or `-dw0`, `basenc -d`,
  `python3 -m base64 -d`, `xxd -r`, `openssl enc -d`, `printf` with escapes
  or `%b`, `rev`, a rot13 `tr`)
  piped into a shell or interpreter, `eval "$(… base64 -d)"`, a
  `python -c` or `perl -e` that runs decoded text, a decoded file that a
  later step runs, and `FromBase64String` with `iex` or
  `[scriptblock]::Create`. It needs `--allow-dangerous` and a person's yes,
  like the other rules (C208).
- A script or command that holds a private key (its BEGIN line is
  enough, or a PuTTY key file header) is refused, for AI agents and
  people alike, with the new `ENCODED_SECRET_INVALID`: the key would
  reach the approval window, the audit log and the server (C208).
- An upload of one file hashes the bytes as they are sent. When an
  agent's approval window showed other bytes (the file changed after the
  yes), the upload stops with `FILE_CHANGED` before the file on the
  server is touched, and the stop is in the audit log (C213).
- `db restore` takes its `body_sha256` in the same read that seals the
  file, for every caller, so the record names the bytes the restore
  sends. A file whose window read differs from the sealed bytes stops
  with `FILE_CHANGED` before anyone is asked.
- `db restore` is atomic against a changed file. It used to check the
  backup chunk by chunk while restoring, so a change in a later chunk
  stopped with `FILE_CHANGED` after the earlier chunks had reached the
  database. It now copies the file into a private file (mode 0600) in
  komando's own run folder, checks the whole copy against the seal, and
  only then restores from that copy's open descriptor. A `FILE_CHANGED`
  leaves the database untouched; the copy is removed on every way out.
  Too little free space for the copy stops with the new
  `RESTORE_SPACE_MISSING` (exit 3) before anything is sent.
- `cluster run` reads each `--from-file` file once: the approval window
  and the secret or config map that is sent use the same bytes (C214).

- On macOS "Allow once" in the approval window now counts only after you
  confirm with Touch ID, an Apple Watch or your login password, in the
  same step. A click alone, by you or by a program that can click, no
  longer allows an AI agent's `--yes`, `--allow-dangerous` or `--reveal`.
  A cancelled or failed check, or none within 50 seconds, is a no. The window has no
  code field on macOS: `komando config approval-code` still works and keeps
  the code for Linux, BSD and Windows on the same vault, but the macOS window
  does not ask for it. A terminal that has Accessibility permission now
  gets the window too, since a click cannot answer the check. Only where
  the check cannot run (no Touch ID, watch or password set up, or komando
  cannot tell) does such a terminal get no window: the agent asks you to
  run the command yourself.
- `komando secret run` for an AI agent with secrets: `--env` may not set
  a tool's config file (`KUBECONFIG`, `DOCKER_CONFIG`, `*_CONFIG_FILE`,
  `AWS_*_FILE`) or a toolchain variable that picks binaries (`CC`, `CXX`,
  `GOFLAGS`, `CARGO_HOME`, `RUSTC_WRAPPER`, `JAVA_HOME`).
- `komando secret run` on Linux: the program gets `SIGTERM` when komando
  dies, so it does not run on with the secrets.
- Streamed output (`exec`, `secret run`, `service log --follow`): a cut
  of a line over 256 KiB no longer splits a masked pattern
  (`password=...`), and a private key open at the cut is hidden through
  its `END` line. The held tail is bounded at 1 MiB.
- `cluster run` and `cluster apply`: a Namespace manifest that sets
  pod-security labels without `enforce` needs `--allow-dangerous`, as
  `cluster label ...enforce-` does. `-k` (kustomize) is refused, since
  komando cannot read what it renders.
- The `~/.kube` exception for credential files folds ASCII case only, so a
  lookalike such as the Kelvin sign no longer matches `.kube`.

### Fixed

- The macOS approval window stays open when another app takes the focus:
  it no longer hides on deactivation and comes back to the front when it
  stops being the key window. Only **Deny**, Esc, Return, the close button,
  Cmd-W or the 2-minute timer end it. When the window itself fails before
  anyone answers (its helper crashes or prints nothing), the command is
  still refused, now with the error `APPROVAL_WINDOW_FAILED` and a hint to
  update komando and not to ask the person again, instead of reporting a
  Deny nobody gave. When the panel does come back to the front, it does so
  at most 3 times in 10 seconds and not when another komando panel is key;
  Allow once is held for half a second after each return, and the panel
  shows over another app's full-screen Space.
- The macOS approval window takes the keys as soon as it opens (C237).
  The script that scrolls has the focus, so the arrows, Page Up, Page
  Down, Home, End and Space scroll it with no click. Before, they did
  nothing until a click on the window: macOS may refuse to make komando
  the active app while another app has the keys. The window now takes
  the keys without becoming the active app. Tab and Shift-Tab move the
  focus from the script to **Deny** and, once it is on, **Allow once**,
  and round, whatever the macOS keyboard-navigation setting, with a ring
  around the part that has it; before, they moved nothing while keyboard
  navigation was off. Space presses a focused button (when nothing
  scrolls, **Deny** has the focus); Return still means Deny wherever the
  focus is. A click on the script gives it the focus back, also after a
  click on a line of text above it, and so does a click on the window's
  background.
- In the macOS approval window, Tab, Shift-Tab, the arrows, Page Up,
  Page Down, Home, End and Space no longer close the window as a Deny
  (C237, #370). Any key closed it: the window's key monitor handed each
  key back to AppKit as a JavaScript value, AppKit raised an exception
  outside the window's script, `osascript` exited with 1, and komando
  read that as a Deny. The window now takes keys in its own key handler,
  which hands AppKit nothing back. Tab and Shift-Tab move the focus
  between Deny, **Allow once** (once it is on) and a script that scrolls;
  Up, Down, Page Up, Page Down, Home and End scroll the script whatever
  has the focus, and Space while the script has it (Space on a focused
  button presses it, as anywhere in macOS). The focus ring is now a plain
  box in the system focus colour, and an error in a key, focus or scroll
  handler no longer ends the window. Only Esc, Return, Cmd-W, the close
  button, a click on Deny or the 2-minute timeout end it as a no.
- `recipe run` hashes exactly the command it sends; it added a newline
  before.

- The macOS approval window can be read to the end without a mouse
  (C209). A script that scrolls has the focus when the window opens,
  shows a focus ring, and scrolls with the arrows, Page Up, Page Down,
  Home, End and Space; **Allow once** still turns on only after its
  last line has been in view. Return and Esc still mean Deny. A long
  script line that wraps now hangs under its text, not under its line
  number, so a wrapped part cannot pass for a line of its own (C215).
- The macOS approval window no longer grows past the screen when a
  script has long lines (C207). It stays inside the visible screen: the
  title, the lines above the command and the buttons always show, and
  the command and script scroll in a monospace region that takes the
  space left. When it scrolls, the scroller is always drawn, a line
  over the buttons says how many lines there are, and **Allow once**
  stays off until the last line has been in view once, so padding
  cannot push risky lines out of sight. Deny is still the default; a
  window that fits looks as before, with no scroller.
- The approval window now names everything a power or remote-access
  rule catches ("shutdown or reboot", "Stop-Computer or shutdown",
  "stopping sshd or WinRM"), not just one command.
- Two `vpn up` with the same WireGuard key at the same moment no longer
  end in `VPN_DOWN` or a brief `VPN_KEY_IN_USE`: the second waits up to
  5 seconds for the first session of the same home to come up, then
  reuses it. The key lock folder is checked with Lstat: a symlink or a
  folder of another user is refused with a clear error.
- A second WireGuard session with the same key (another komando home,
  or another VPN entry) no longer fights the first over the peer. A
  per-user lock outside any home records the session by its public key;
  `vpn up` reuses a running session of the same home and otherwise stops
  with the new code `VPN_KEY_IN_USE`. A lock of an ended process is taken
  over. `vpn down` on one VPN of a shared session leaves it running for
  the other.
- `db restore`: an archive whose table of contents holds more than 256 MiB
  of SQL is refused with `FILE_TOO_LARGE` (was `BAD_FILE`), naming the
  limit and a way forward instead of asking for the same dump again. Any
  tar file is refused as a tar, not with an SQL error. The `BAD_FILE` hint
  covers archives too.
- `komando secret run` no longer waits for a background process that the
  program left holding its output: it stops reading 3 seconds after the
  program exits.

## [0.16.0] - 2026-11-19

### Highlights

- **Run a local program with vault secrets.** `komando secret run --env
  KEY=secret:NAME -- COMMAND` puts secrets in a program's environment, never
  in its command line, and masks its output. An AI agent needs a person's
  yes for every secret, and its program gets a clean environment.
- **pg_dump archives.** `db restore` refuses tar and directory archives with
  a clear message, and refuses a custom archive it cannot read instead of
  approving it unchecked.
- Smaller fixes to masking of very long output lines, the pod-security
  label check, docker target errors and `~/.kube` paths on macOS and Windows.

### Added

- `komando secret run --env KEY=secret:NAME -- COMMAND` starts a program on
  this computer with vault secrets in its environment, never in its command
  line. Its output is masked and komando exits with its exit code. An AI
  agent needs a person's yes for every secret, and may not set variables
  that make the program load other code (`LD_PRELOAD`, `NODE_OPTIONS`, ...).
  `SIGTERM` and `SIGHUP` go on to the program, a second Ctrl-C ends it
  with komando, and a program ended by signal N makes komando exit 128+N
  on Linux and macOS.

### Security

- `komando secret run` for an AI agent with secrets: its plain `--env`
  values may add variables but never replace one komando sets (`HOME`,
  `PATH`, `USER`, `LANG`, ..., in any case), and may not name a pager, an
  editor, an askpass helper, an rc file (`PSQLRC`), a proxy, or `GIT_*`,
  `SSH_*` or `XDG_*` settings. Before, `-e HOME=/tmp/x` won over the
  account's `HOME`, so the program could read an rc file the agent wrote.
- `komando secret run` refuses every secret reference form in the
  program's arguments (`env:`, `vault:`, `op://`, ...), not only `secret:`.
- `komando secret run` for an AI agent on Linux gives the program an empty
  temporary `HOME` when the account is not in `/etc/passwd`, instead of the
  `HOME` from the agent's environment.
- Streamed output lines over 256 KiB (`exec`, `secret run`, service logs)
  are no longer cut inside a hidden value, which printed it as two
  unmasked halves.
- `cluster apply -f` and `cluster run -- apply|create -f` read the label
  `pod-security.kubernetes.io/enforce=privileged` on a Namespace with the
  same rule as `cluster label`: case and spaces around the value do not
  matter, so the manifest needs `--allow-dangerous` either way.
- A docker command whose target komando cannot find now stops with that
  error before the rating, instead of rating it without reading the
  compose files on the server.
- `db restore` refuses a pg_dump custom archive whose table of contents
  komando cannot read (`BAD_FILE`). Before, it was approved as
  `sql-opaque`, so a person could approve SQL nobody had checked.
- Reading an archive's table of contents no longer allocates a string's
  full stated length (up to 64 MiB) before its bytes arrive.

### Fixed

- On macOS and Windows, an AI agent's `import kubeconfig` accepts the
  files it names under `~/.KUBE` (any case), as it does under `~/.kube`.
- `db restore` names pg_dump tar (`-Ft`) and directory (`-Fd`) archives and
  refuses them with `USAGE`, saying to dump with `-Fc` or `-Fp`. Before, a
  tar archive was read as plain SQL (with a misleading `UNSAFE_BACKUP`, or
  a check that passed and a restore that then failed), and a directory
  archive failed with `BAD_FILE` "is a directory".

## [0.15.0] - 2026-11-19

### Highlights

- **Passwords komando never stores.** `--login ask` on `host add`, `host
  edit`, `conn add` and `conn edit`: a person types the password when it is
  needed, and an AI agent cannot move where it goes.
- **Strict read-only.** `exec --read-only` (and `job start`, `docker exec`,
  `cluster exec`, read-only recipes) runs a command only when komando knows
  it cannot change anything, on every server.
- **Riskier changes need a person.** `db grant`, `db user add`, `cluster
  apply` of a file that gives out rights, and a `DELETE` or `UPDATE` that
  keeps every row now need `--allow-dangerous`.
- **Output contract 2.** Every error code means one thing and has one exit
  code; `meta.contract` is 2. Scripts that read error codes should check
  "Changed for scripts and agents".
- **New commands.** `import securecrt`, `storage mkdir`, `storage mv`,
  `storage chmod`, `cp` between two remote places, `--continue` for a cut-off
  transfer, `db kill` on MongoDB, `svc --user-units`, and `facts --only`.
- **Releases name their version.** The signature of `checksums.txt` now
  covers the version, so an older release cannot pass as a newer one.
- Many security fixes for AI agents, VPNs, file transfers and approval
  windows; see Security.

### Added

- `komando import securecrt FILE|FOLDER` adds SecureCRT's SSH2 sessions,
  from its exported settings (File > Export Settings, an `.xml` file) or
  its `Sessions` folder: host, port, user and key file, with each
  session's folder as a group. Other session types, a firewall and a
  `.ppk` key are listed with what to do. Stored passwords and key
  passphrases are never read.
- `komando pkg security` works on zypper (security patches; `pkg upgrade
  --security` runs `zypper patch --category security`), and on pacman
  with `arch-audit`. Where the repositories publish no security notices
  (apk, pacman without `arch-audit`, dnf/yum repositories such as
  CentOS's) the list is no longer silently empty: the new
  `security_notices` field is false, `unclassified_updates` lists every
  pending update, and a warning says why. `pkg upgrade --security` stops
  there with `SECURITY_UNSUPPORTED` (exit 3) and changes nothing; apk,
  zypper and pacman servers are no longer in `meta.skipped`.

- `--user-units` on `komando svc status`, `list`, `start`, `stop`, `restart`,
  `reload`, `enable`, `disable` and `daemon-reload` manages the login
  user's own units (`systemctl --user`), without sudo. A user with no
  systemd manager running stops with the new code `NO_USER_MANAGER`
  (exit 3); the hint names `loginctl enable-linger USER`.
- `komando docker prune --volumes` takes `--older-than`. Docker has no age
  filter for volumes, so komando prunes with the age filter, then removes
  only the unused anonymous volumes made before the cut-off, by name; the
  dry run lists exactly those, and the answer lists them in
  `volumes_removed`. A volume whose age komando cannot read stays. A dry
  run with `--volumes` now always has `volumes`, empty when none would go.
- MongoDB conns take `komando db kill CONN OPID` (stops the operation
  `db activity` shows, with `killOp`; `--dry-run` shows it first; no
  `--session`), `komando db user list` (the users of every database, with
  their roles, never their stored credentials) and `komando db user show
  CONN USER` (roles, and the actions they give). The JSON has the same
  shape as for SQL databases. `db user add`, `passwd`, `rm`, `db grant` and
  `db revoke` stop with `NOT_SUPPORTED`, whose hint says to send the
  command with `db query --write` (it needs `--allow-dangerous`).

- `komando host trust NAME --fingerprint SHA256:...` pins a server's key
  only when the server shows the key with that fingerprint: compare and
  pin in one step. Any other key stops with `HOSTKEY_MISMATCH` and
  nothing is pinned. The answer has `expected_fingerprint` next to
  `fingerprint`; the approval rules for AI agents and `--reset` are as
  before.
- `komando secret set NAME --new` stores a secret only when NAME is not in
  the vault yet. A taken name stops with `SECRET_EXISTS` (exit 8) and
  keeps its value, `--dry-run` included. The check and the write are one
  step of the store, so of several komando commands creating one name at
  once exactly one wins.

- `komando host add NAME ADDRESS --login ask` and `komando host edit NAME --login ask`: a server whose password komando never stores. A person types it whenever komando connects (every command, fleet run, jump host, `shell`, `cp`, `sync`, job and tunnel), and it is used for that command only: at a terminal komando asks `NAME: Password:` (hidden); for an AI agent's command komando opens its own window on the person's screen, which names the agent, the server as `user@address:port` and the command (or says it is hidden), and where they type it; the agent never sees it. Apps get the same question through the new `engine.Call.AskPassword` hook. A script, an agent with no screen and `ssh-gate` get `NEEDS_PERSON` (exit 6), and a cancelled window gives `DECLINED` (exit 6) whose hint is `komando login SERVER`; after a cancel the window stays shut for that server for a minute (`DECLINED` at once). These are new exit paths for every command that connects to such a server, including `tunnel start`, which asks before it starts the tunnel and hands the password to the tunnel's process on its input (that process keeps it in memory for the tunnel's life). Only a person sets where the password goes: an AI agent that adds a `--login ask` server, turns one to `--login ask`, changes its address, port, user, `--via`, proxy command or transport, or changes a server or VPN on its way (edit, `vpn add --overwrite`, import, or replacing the vault secret that holds an OpenVPN profile) gets `NEEDS_PERSON` (exit 6), which no flag lifts; a dry run names it in `meta.would_be_blocked`. The window names the way komando dials (VPN, each jump host with its address, proxy command). The first connection to such a server (a host key nobody has seen, `host_key_policy off`, or WinRM `tls=off`/`skip-verify`) needs a person at a terminal, and so does a key that is pinned but that nobody has logged in to this server with (pins are by address, and any server added at that address can pin one): an agent gets `NEEDS_PERSON` and nothing is pinned. Each pin now keeps the login-ask servers a person logged in to with it (a new optional `logins` list in the pin record; `host trust --reset` clears it). An AI agent that starts `komando login`'s background process (`login-holder`) itself gets `NEEDS_PERSON`. One command asks once per server; a refused password is asked again on the next connection. The typed password is hidden in all output and never written to disk, the audit log or a program's environment; komando zeroes its own copy when the command ends. A `komando login NAME` that is still live is used without asking.
- `komando conn add NAME URL --login ask` and `komando conn edit NAME --login ask` (also `komando db add` and the other `KIND add`): a conn whose password komando never stores, typed by a person at every connect through the same questions as a `--login ask` server (terminal, app window, komando's window for an AI agent with the same cool-down; `NEEDS_PERSON` for a script or an agent with no screen; `DECLINED` after a cancel). `--login` on conns takes `ask`, `password` or `none`, the words of the new `login` field of `conn show` and `list`. Only a person sets where the password goes (`NEEDS_PERSON` for an agent's add, `--url`, `--via`, turn to ask, or change to a server or VPN on its way). An agent's `db dump`/`db restore` of such a conn gets `NEEDS_PERSON` (the dump tool would get the password in its environment). SQLite files and clusters refuse `--login ask` (`USAGE`). The guided database forms offer "Yes, and I type it each time".
- `--login ask|password|key|agent` on `host add` and `host edit`: the same words as the new `login` field of `host show`, `host list` (and `list`), `host add` and `host edit`, so what you read back is what you can write. `password` is a stored password (with `--ask-password` or `--password-ref`) and drops a key; `key` needs `--key` or `--identity`; `agent` is ssh-agent and `~/.ssh` only and drops the key and the stored password. A flag that contradicts the word is a `USAGE` error. Switching to `ask` or `agent` unlinks the stored password but never deletes the secret: `host edit` names an unused one in the new `secrets_unused` field. `komando schema host add` and `host edit` list the new `--login` flag (type string, no default).
- `komando storage mkdir CONN PATH` makes a folder (and any missing parents) in a bucket or on a file server. On S3, Google Cloud and Azure, which have no real folders, it stores an empty folder marker, as their consoles do, and `storage list` now shows such an empty folder instead of `FOLDER_NOT_FOUND`.
- `komando storage mv CONN SRC DST [--overwrite]` moves or renames inside one conn. File servers (SFTP, FTP, FTPS, WebDAV, SMB) rename on the server, folders too. S3, Google Cloud and Azure cannot rename: there `mv` copies the object on the server, checks the copy's size and checksum, and deletes the original only after that check (`method: copy_then_delete`). Where a file server cannot rename over a file, `--overwrite` moves the old one aside first and puts it back if the rename fails. A file or folder already at DST stops it with `FILE_EXISTS` (exit 8). New error codes: `MOVE_FAILED` (exit 5: the copy did not check out, so the original was kept, or the original could not be deleted after a good copy) and `STORAGE_UNSUPPORTED` (exit 2). For an AI agent, a file that is secret by its name (`.env`, a private key, a key store) keeps such a name: renaming it to another kind of name stops with `SENSITIVE_FILE`. An FTP server whose listing hides dot files is asked for the file itself, so a hidden file at DST is not replaced without `--overwrite`.
- `komando storage chmod CONN MODE PATH` sets the Unix mode of a file or folder on an SFTP conn and says the old one; other kinds stop with `STORAGE_UNSUPPORTED` before anything is contacted.
- All three are changes like `storage upload`: `--dry-run` shows what would happen and is never blocked (`meta.would_need`), a protected conn needs a person's yes, and every run is in the audit log. New JSON: `storage.mkdir` `{conn, path, created, dry_run}`, `storage.mv` `{conn, src, dst, folder, replaced, method, size_bytes, dry_run}`, `storage.chmod` `{conn, path, mode, old_mode, dry_run}`.
- `komando cp SRC_TARGET:PATH DST_TARGET:PATH` copies between two remote places: server to server, storage to storage, or a server and a storage conn. The data streams through this computer and is never saved on its disk; folders go with `-r`. A single file reports its `sha256`, the result names its `source`, a protected destination asks once, `--progress` writes the same lines as an upload, and the audit log has one record for the whole copy (source, destination, size, `sha256`). For an AI agent the copy is read on its way: a file holding anything komando hides from an agent (a vault value, a secret by its shape, or personal data where the source hides it) stops with `SENSITIVE_FILE` before it is put in place (in a folder copy it is listed in `errors` and the rest go), as a file that is secret by its name does. A folder without `-r` stops with `IS_A_DIRECTORY` (exit 2).
- `--continue` on `upload`, `download`, `cp` and `storage upload/download` goes on with one file that was cut off: the part already at the destination is checked against the source (sha256), only the rest is sent, and the whole file is checked before komando says it worked. The result has `continued_from_bytes` and `sha256`. A destination that is longer or differs, before the copy or by its sum after it, stops with `RESUME_CONFLICT` (exit 8: copy the whole file again without `--continue`); one that changed while komando copied stops with `FILE_CHANGED` (exit 8: run the same command again); S3, Google Cloud Storage, Azure Blob and WebDAV, which store a file whole, stop with `RESUME_UNSUPPORTED` (SFTP, FTP, FTPS and SMB conns can go on). Servers work out the sums themselves (`sha256sum` or `shasum`).

- `komando ssh-gate status` says which ssh-gate key runs it, and whether it
  may change things or reach the network (`gate`, `name`, `read_only`,
  `network`, `komando`). ssh-gate answers it itself; typed on the komando
  computer it says `gate: false`.
- `komando facts` lists every real file system as `disks`: mount point,
  device, size, used and free in MiB, and use %.
- `komando facts SERVER --only load,mem,disks` runs just those probes, in
  about a second, for an app that polls: the same keys, the other sections
  left out. `--only system` gives the OS name and the time the server has
  been up (`os`, `os_version`, `os_pretty`, `uptime_sec`). A read-only
  ssh-gate key without `--network` runs it.

- A `--login ask` conn follows the same rule as a stored password for where its password goes (every URL setting except the few that move nothing): an AI agent's other change of its URL gets `NEEDS_PERSON`. A WinRM server's `ca=` and `auth=` count as where its password goes too.
- An AI agent's `config set default_user` gets `NEEDS_PERSON` while a `--login ask` server has no user of its own; replacing a secret on the way to a login-ask server or conn (a VPN's key or profile, a WinRM or conn CA) does too. The same holds for `default_user` while a jump server on the way to a login-ask server or conn has no user of its own, and for an `import --overwrite` that would replace such a secret (a conn's password in the file is stored as `NAME-pass`); a secret a protected entry uses needs a person's yes there, as in `secret set`.

- An AI agent that changes the user or the transport (WinRM, its `tls=`) of a server with a stored password now needs a person's yes (`SECRET_DESTINATION`), as it did for the address, port and `--via`: the password goes there.

### Changed

- Windows: a program under Program Files or the system folder counts as one only an administrator can change (so an AI agent's command may hand it a password, or run a kubeconfig's login program without asking again) only when the file and each folder up to Program Files belong to the system or the administrators and no one else may write them (C116). An installer that let every user write its folder no longer makes its programs count. A ProxyCommand runs with Windows' own `cmd.exe`, never the one `ComSpec` or `SystemRoot` in the environment names.
- An old copy of `runtime.json` put back no longer opens (C115). store.db keeps a mark that changes whenever a VPN session or a held server login starts, ends or changes, and `runtime.json` must carry the same mark; one that does not is read as empty, like a plain one, so its sessions are found or made again. Marking a VPN used does not change the mark. Folders from before keep working: neither file has a mark until the first session change.
- The release signature covers the version (C114). From 0.15.0 on, the first line of `checksums.txt` is `komando-release vX.Y.Z YYYY-MM-DD`, signed with the rest. `komando update` and `install.sh` install a release only as the version that line names, so the signed files of an older release put under a newer tag, or served as the newest, stop with `RELEASE_SIGNATURE_INVALID` (exit 2) and nothing is changed; a release after 0.14.1 without the line stops the same way. 0.14.0 and 0.14.1, signed before the line, still install when asked for by version. `install.sh` prints the version and day it installs. Known limit: a real, older release served as the newest is not detected (`update` never goes back on its own). For releases: `releasesig sign` takes the tag and refuses a `checksums.txt` that does not name it.
- `exec --read-only` (and `job start`, `docker exec`, `cluster exec`,
  read-only recipes) is now a strict allowlist on every server: the
  command runs only when komando knows every part of it only reads, and
  anything else is `READ_ONLY_VIOLATION`. Before, an unknown command ran
  on an unprotected server and through a read-only ssh-gate key. No longer
  accepted under `--read-only`: a program komando does not know (`curl`,
  `wget`, `nc`, your own tool), `git` (a repository's config can run a
  program), `less`, `patch --dry-run`, `lz4`, `ldd`, `nm`, `chrt`,
  `taskset`, `nohup`, `busybox`, `sudo -i`/`-s`/`-E`, `set -x` and any
  `set` but `-e`, `-u` and `-o pipefail`, `let`, `unset`, `declare`,
  `shopt`, `kubectl --kubeconfig`/`--server`/`--token`/`--as`, `psql`
  and `mysql` (use `komando db query`, which runs in a read-only
  transaction), setting a variable with an upper-case name (`PATH`,
  `PS4`, `TAR_OPTIONS` ...; `LANG`, `LC_*`, `TZ`, `TERM` and `COLUMNS`
  still pass) by `NAME=`, `export`, `read`, `for` or `-e`, an `-e` value
  in a command with double quotes or with `*`, `?`, `[`, `{`, `~` or a
  backslash in it, `kubectl config view --raw`, a long
  option not written in full or not on komando's
  list, a subcommand it does not know, unquoted `{a,b}`, and
  `${x@P}`-style expansions. For a server's state use `komando facts`,
  `logs`, `svc status` or `fs read`. See
  [Commands](docs/features/commands.md#protected-servers-and---read-only).

- `komando export --for-phone` now seals the file with post-quantum encryption: HPKE with X-Wing (ML-KEM-768 and X25519), HKDF-SHA256 and AES-256-GCM, the suite komando's sync uses, so a copied export file stays closed even to a future quantum computer. The phone's key is now a 1216-byte X-Wing public key; a 32-byte X25519 key from an older iPhone app is refused with `PHONE_KEY_INVALID` and a message to update the app. The file's recipient header is version 2; a file for the phone made by komando 0.14.0 (X25519 only) is refused as outdated and never opened: make it again. It needs the iPhone app for iOS 26 or later. Passphrase files (`--sealed`) are unchanged. `internal/sealfile/testdata/vectors.json` now pins every byte of both modes, with files that must be refused; `docs/design/sealed-file.md` has the layout.
- **A read key stays off the network.** An SSH key added with
  `komando ssh-gate line --read-only` now runs only komando's own reads of
  the servers and conns in your list. Every `net` command, `cert check` of
  a website, and `exec`, `job start`, `docker exec`, `cluster exec` and
  `recipe run` are refused for it (`SSH_GATE_NETWORK_REQUIRED`, exit 6): they can
  reach any host and carry what the key reads in a URL or a DNS name. A
  read komando adds later is refused until it is known to stay on listed
  targets. Add `--network` to the line for a read key that may run them
  (`komando ssh-gate line --name NAME --read-only --network KEY`); the line
  JSON has `network`.
- `--read-only` no longer lets through the forms of read tools that write
  or kill: `xxd IN OUT`, `yq -i` and `--split-exp`, `xmllint --output` and
  `--shell`, `fuser -k`, `ss -K` and `-D`, `arp -d`, `-s` and `-f`, and
  `sar -o`. Their plain reads still pass.
- `db query` on SQL Server: a linked-server name (`lnk.db.dbo.t`) and the
  functions that read a file path (`fn_xe_file_target_read_file`,
  `fn_get_audit_file`, `fn_trace_gettable`, `fn_dump_dblog`) need
  `--write`, as `OPENQUERY` and `OPENROWSET` did: a path can be
  `\\HOST\share`, a connection to any host.
- `db query` on Oracle: `xmltype()`, `XMLPARSE` and `createxml()` of text
  the query builds need `--write`: a DTD in it can name a URL the parser
  fetches. `xmltype(column)` stays a read.

- No ssh-gate key, read, network or full, makes komando read a file on the
  komando computer any more: `--script FILE`, `--stdin-file FILE`,
  `db query --file`, `db restore --from`, `cluster apply --file`,
  `fs write --from`, `upload`, `storage upload`, `cp` and `sync` from a path
  there, and `cluster run -- apply -f`, `--from-file` or `cp` to a pod are
  refused (`SSH_GATE_REFUSED`). A private key sent to a server could come
  back in its answer. `-` (the key's own input) still works.
- `--read-only` reads tool options as the tools do: a start of a writing
  long option (`ss --kil`, `arp --del`, `yq --in-pl`), xmllint's
  `-output` and `-shell`, and xxd's second file even when it starts with a
  dash.
- `db query` needs `--write` for more ways out: SQL Server
  `dm_os_file_exists`, `dm_os_enumerate_filesystem` and any `\\HOST\share`
  path; Oracle XML parsed from anything but a bare column (a bind value,
  `CONCAT`, `XMLTRANSFORM`); Postgres `http_*` (pgsql-http, pg_net),
  `aws_s3.*`, `aws_lambda.*`, `aws_commons.*` and `pg_background_*`; a
  BigQuery routine or model named with a project (`proj.ds.fn`), which may be
  another project's remote function.

### Changed for scripts and agents

- A `DELETE` or `UPDATE` whose `WHERE` keeps every row (`WHERE true`,
  `WHERE 1`, `WHERE 1=1`, `x OR true`), and a `MERGE ... ON TRUE`, are
  rated like no `WHERE`: they need `--allow-dangerous`
  (`sql-delete-no-where`, `sql-update-no-where`) on every SQL kind.
- `db grant`, `db revoke`, `db user add` and `db user passwd` now need
  `--allow-dangerous` (at a terminal: type the user's name). They send
  the statements `db query` already rates as privilege changes
  (`sql-privileges`); without the flag they stop with `POLICY_BLOCKED`.
- `cluster apply` and `cluster run -- apply|create -f` need
  `--allow-dangerous` for a file that gives out rights (roles, bindings,
  webhook configurations, service account token Secrets) or opens a node
  to a pod (host namespaces, privileged, added capabilities, `hostPath`),
  and for a Swarm stack file that hands a service the server. `cluster
  run -- create role` needs it too.
- `db restore` has a new stop, `FILE_CHANGED` (exit 8): the file
  changed after komando checked it.
- `komando doctor -o json`: a check that one komando command puts right,
  asking nothing, has `fix`, the words to run as a list. `error.message`,
  `error.hint`, `error.suggestion` (also in per-server error objects),
  `meta.warnings`, `meta.skipped` and doctor's `name` and `detail` are
  made safe to show in JSON as they are on the terminal: escape
  sequences, text-direction marks and invisible format characters show
  as `\e`, `\xNN`, `\uNNNN`. The rest of `data` is unchanged.
- **One error code each (output contract 2).** `meta.contract` is now 2.
  Every error code means one thing and has one exit code; there are no old
  names to fall back on. Scripts and apps that read `error.code` change
  these (old -> new):
  - `PROTECTED_HOST` -> `PROTECTED_TARGET` (any protected server, conn, VPN
    or secret).
  - `CONNECT_FAILED`, `K8S_UNREACHABLE`, `REGISTRY_UNREACHABLE`,
    `WINRM_UNREACHABLE`, `RELEASES_UNREACHABLE` -> `CONN_UNREACHABLE` (the
    message still names what could not be reached).
  - `HOST_NOT_FOUND`, `CONN_NOT_FOUND`, `VPN_NOT_FOUND` -> `TARGET_NOT_FOUND`
    for an unknown name, whatever the command; a group, tag or pattern that
    picks nothing -> `TARGET_EMPTY`.
  - `KEY_NOT_FOUND` -> `SSH_KEY_NOT_FOUND` or `CACHE_KEY_NOT_FOUND`;
    `NOT_FOUND` -> `SWARM_SERVICE_NOT_FOUND`, `SWARM_STACK_NOT_FOUND`,
    `SWARM_OBJECT_NOT_FOUND`, `DOCKER_OBJECT_NOT_FOUND` or
    `CACHE_SECTION_NOT_FOUND`; `REGISTRY_NOT_FOUND` ->
    `REPOSITORY_NOT_FOUND` or `IMAGE_TAG_NOT_FOUND`; `K8S_NOT_FOUND` for a
    pod -> `K8S_POD_NOT_FOUND`, for a container (and `CONTAINER_NOT_FOUND`
    of `cluster deploy`) -> `K8S_CONTAINER_NOT_FOUND`.
  - `FAILED` -> `COMMAND_FAILED` (exit 5) when one server's command exited
    non-zero; any other one-server failure gives that server's own code
    (`CONNECTION_REFUSED`, `TIMEOUT` ...); kubectl failing in `cluster run`
    -> `TOOL_FAILED`.
  - `REVEAL_NEEDS_HUMAN` -> `REVEAL_NEEDS_TERMINAL`.
  - A statement that ended komando's transaction while running ->
    `SQL_TX_CHECK_REQUIRED` (exit 6); a conn whose settings change how SQL
    is read -> `SQL_SAFE_SETTINGS_REQUIRED` (exit 6). `SQL_TX_CONTROL` and
    `SQL_STRING_RULES` are now only for SQL you wrote (exit 2).
  - A file komando cannot write on a server -> `REMOTE_WRITE_FAILED`
    (exit 5); `WRITE_FAILED` (exit 1) is a file on this computer.
  - `storage download` of a folder without `-r` and `storage rm` of a
    folder key -> `IS_A_DIRECTORY` (was `USAGE`).
  - `error.thing` is gone from the JSON: the code says it.
- **Breaking for scripts:** a script (no terminal, not an AI agent) that runs
  `komando login`, `komando login aws` or `--ask-password` / `--ask-psk` now
  gets `NEEDS_PERSON` (exit 6), as an agent does; it was `NEEDS_TERMINAL`
  (exit 2). `NEEDS_TERMINAL` is only for interactive commands (`shell`,
  `db shell`, `cluster shell`). `VIA_CYCLE` is exit 2 everywhere (it was 1
  when found while connecting).
- `SECRET_INPUT_INVALID` is gone. An AI agent's arguments, script or
  file that hold a vault value now get the answer any other value gets,
  and the value it typed is not hidden as `[secret:NAME]` in that
  command's output: the refusal told it which guess was a secret as
  surely as the mask did. The audit log still records it.
- komando takes no proxy from an AI agent's environment (`HTTPS_PROXY`,
  `HTTP_PROXY`, `NO_PROXY`): an agent that needs the company proxy uses
  it as a VPN with `--via`, or a kubeconfig's `proxy-url`. A person's
  proxy works as before. `SSL_CERT_FILE` and `SSL_CERT_DIR` are ignored
  for everyone, on every system: komando trusts the system's CAs and the
  CAs a conn, VPN or kubeconfig names. On Linux, and on macOS with Go
  1.27, an agent's own CA plus its proxy read stored VPN passwords,
  cluster tokens and registry and storage logins.
  The AWS SDK, minio and the Google token clients get komando's transport
  too, and an agent's `AWS_CA_BUNDLE` and `VAULT_CACERT` are ignored.
- A Kubernetes Secret's values in `cluster get`, the hidden arguments in
  `cluster run`'s audit and dry run, and the `cluster apply --dry-run`
  diff now read `[hidden]`, `[hidden, changed]` and `[hidden, new]`, the
  marker the rest of komando uses, not `(hidden)`. A file holding either
  marker is still refused with `HIDDEN_VALUE`.
- `cluster run`'s own errors keep kubectl's `error: ` line and exit code 1,
  but say what is wrong in komando's words (`name the type of resource to
  get`, `--timeout "x" is not a duration`), not kubectl's.
- Hints no longer say "nothing was changed/imported/lost/run": that state
  is now at the end of the message.

### Removed

- The refusal for an OpenVPN saved with the old OS mode (`--os-mode`,
  removed earlier): `VPN_OS_MODE_REMOVED` is gone, and `vpn show` no
  longer has a `runs` line for it. Re-add such a VPN with `vpn add ...
  --overwrite` before updating.
- The reader for sealed stores from before the record index (a change
  count with no index beside it). No released komando wrote that form,
  only development builds in the hours before 0.12.0. A store in that
  form now stops with "changed outside komando".
- The reader for audit entries from before the audit chain (an entry
  that does not hold the sum of the one before it). Only the same
  development builds wrote them. `komando audit` stops at such an entry
  with "changed outside komando", after the entries before it.

- `komando download TARGET PATH --to -` streams one file to stdout, from a server too now (and `komando cp TARGET:PATH -`); `komando upload TARGET - DEST`, `komando storage upload CONN - KEY` and `komando cp - TARGET:PATH` read it from stdin, for the phone apps' Files view. With `--to -`, stdout carries the file's bytes and nothing else, whatever `-o` says; komando's own answer goes to stderr (with `-o json` one envelope at the end: `{host|conn, path|key, to: "stdout", bytes, sha256, masked}`, or the error), and the exit code says which. Storage downloads to stdout no longer need `-o text`. An upload from stdin goes to one server or conn through a temporary file (an object store finishes it only at the end); `--size N` makes a stream of another length fail with `SIZE_CONFLICT` (exit 8) and replace nothing, and a stream holding a `[hidden]` value is refused (`HIDDEN_VALUE`). `--continue`, `-r` and several servers are refused with `-`; a dry run reads nothing. For an AI agent a stream keeps what a download to a file keeps, before a byte is written: text with secret values as `[hidden]`, a binary file holding a vault value, a secret or personal data komando hides refused (`SENSITIVE_FILE`), anything over 16 MiB refused (`FILE_TOO_LARGE`). Through ssh-gate, `download --to -` is a read (allowed for a read-only key), and uploads from stdin need a key that may change things.

### Security

- The store's readable settings row (key mode, salt, scrypt cost) has a
  sealed copy (C08). A change made outside komando stops every command
  with `STATE_CORRUPT`; `komando doctor --reseal-meta` (a person only)
  checks the store with your key and seals the row again; it does not
  write into an older copy than the keychain remembers. `doctor`
  reports the key mode and scrypt cost only once the key opened the
  store. A store from an older komando gets the copy at the first command
  a person runs at a terminal, never from an AI agent's or a script's.
- `cluster run` and `docker raw|compose` read a compose or stack file
  that is already on the server before they rate the command: a
  privileged service or a bind of `/` there now needs `--allow-dangerous`,
  as in a local file, and so does a file komando cannot read or one that
  pulls in files it does not check (`include:`, `extends: file:`, a
  `COMPOSE_FILE` in `.env`, `privileged` left to a variable). Manifests
  that install through a controller (k3s `HelmChart`, Argo CD, Flux), EKS's
  `aws-auth` ConfigMap, a `kube-system` pod with one of its service
  accounts, `label ... pod-security.kubernetes.io/enforce=privileged` (or
  removing it), `set serviceaccount`, `create configmap aws-auth` and
  Argo Workflows need it too. (C113)
- An AI agent's `import kubeconfig` no longer copies a file from `~/.ssh`
  or another credential store (other than `~/.kube`) into the vault when
  the kubeconfig names it as a client key, certificate or token file
  (`SENSITIVE_FILE`). (C113)
- `db restore` of a PostgreSQL archive now checks the SQL inside it, as
  for a plain SQL file: what it does beyond writing data (`COPY ...
  PROGRAM`, `GRANT`, ...) is named in the approval; before, an archive
  went to pg_restore unread. (C113)
- Four more ways an AI agent could move where a person's typed password
  (`--login ask`) goes now stop with `NEEDS_PERSON`. A server with no
  user logs in as the account komando runs as, from the system, no
  longer as `$USER`, which an agent sets. A `cert check --via` path that
  reaches a login-ask server another way than its own stops. A login-ask
  conn's URL user is part of where its password goes. And an agent's
  `vpn add --overwrite` or import of a VPN on such a way stops even with
  the same flags: its profile or key secret may be new.
- `cluster run -- cp POD:SRC DST` by an AI agent, with SRC named like a
  secret (`.env`, a private key), now stops with `SENSITIVE_FILE` before
  komando reads the pod, as `download` does; before, the pod's files were
  read first and refused afterwards. (C04)
- Moving a VPN now counts for the stored passwords behind it (C111). An AI agent's `vpn edit` that changes how a VPN connects, `vpn add --overwrite`, an import that replaces a VPN, or a new OpenVPN profile in the vault, gets `SECRET_DESTINATION` (exit 6) when servers or conns with a stored password reach their server through that VPN, and the window names each one, as for a moved jump server. Login-ask servers and conns behind it still need a person (`NEEDS_PERSON`). A person's own commands are unchanged.
- An AI agent's approval window now shows what an upload, a restore or a kubectl `-f` sends from this computer (C111). `cp`, `upload` and `storage upload` of a file show it, or name its size and SHA-256 when it is too long or not text; `cp -r` and `sync` list each file with its size and SHA-256 (more than 40 files: no window); `cluster run -- apply -f FILE` and `--from-file` show the files; `db restore` shows plain SQL whole or opens no window (a 60-line SQL file is no longer a way past that rule) and names a pg_dump archive by its SHA-256. Indentation past 16 spaces shows as `(+N)`, so deep YAML keeps its nesting. A person's own commands are unchanged.
- An approval code works once (C10). komando keeps the last accepted
  30-second step in its sealed store and refuses that code, or an older
  one, a second time: two windows in the same 30 seconds need two codes.
  The agent's hint says so (`code-used`).

- An AI agent that set both `HOME=/x` and `KOMANDO_HOME=/x/.komando` in
  front of komando moved komando's data folder: komando counted
  `~/.komando` of the changed `HOME` as the usual folder, so only the
  guard hook refused the line. For an agent the usual folder is now only
  `~/.komando` of the account's home in the computer's user database (or
  a link to that folder); any other `KOMANDO_HOME` stops (see the next
  entry), whatever `HOME` says. The e2e lab,
  which leaned on the old rule, now builds a komando of its own with the
  build tag `e2elab`, which takes the agent's account home from
  `KOMANDO_E2E_ACCOUNT_HOME`. It is built outside the checkout and
  removed after the run; a released komando has no such variable, and
  `make bins` and `make dist` refuse a binary that has it.
- An AI agent's command with `KOMANDO_HOME` set to another folder than
  `~/.komando` now stops for good (`NEEDS_PERSON`, was `SAFETY_SETTING`): no flag and no
  window lets it through, and a dry run stops too. Before, `--dry-run`
  went on and still connected to servers from a folder without the
  person's pinned host keys, protection and deny rules, and `--yes`
  opened a window that could not ask for the approval code, which lives
  in the usual folder. `komando guide uninstall` stops the same way; it
  used to skip the check, and `--reveal` opened its window before it.
  komando makes nothing in the other folder (a stopped command used to
  leave a new store there). The hint tells the agent to take
  `KOMANDO_HOME` out and run the command again. This is the one case
  where a dry run is blocked.
- The agent guard keeps all of `~/.aws` from an AI agent, like `~/.kube`
  and `~/.azure`: the SSO token cache and the CLI's cached credentials
  too, not only the `credentials` file. An AWS profile whose web identity
  token file lies under `~/.aws` now needs a person for an agent's
  command (`NEEDS_PERSON`), as a token file elsewhere already did.
- On Windows, komando takes the Windows and Program Files folders from
  Windows itself when it decides that a program there is safe to run
  with a password, and only System32 and SysWOW64 count of the Windows
  folder (every user can write to its Temp and Tasks folders). It used
  to read `SystemRoot` and `ProgramFiles` from the environment, which an
  AI agent sets. A login program's PATH (kubeconfig) takes the Windows
  folder from Windows too.
- The audit log no longer keeps a password, key or token that a command
  line carried (`PGPASSWORD=... psql`, `--password=...`): the command
  of `exec`, `job start` and `cluster exec` is recorded with those
  values as `[hidden]`, in the sealed log and in the copy sent to a
  syslog server (`audit_syslog`), which travels in clear text.
- One approval window no longer answers for what it did not show. An AI
  agent's `--reveal` (or `--host-key-policy off`) opened its window
  before the command had read its script, and that yes then covered the
  script, the matched rules and the protected server, even a script no
  window can show. A yes now covers the script and the reasons its
  window showed, and a `--reveal` yes no longer answers a `--yes` or
  `--allow-dangerous` check (nor the other way round); anything new asks
  again. A destructive
  change on a protected server or conn asks once, in a window that names
  both flags.
- The approval window for `recipe run` shows the command the recipe
  fills in, and says when it runs with sudo. An agent could replace a
  saved recipe and have a person allow it by its trusted name.
- The approval window of `db query --file`, `fs write --from`,
  `cluster apply --file` and `queue send --from` shows what the command
  sends: the SQL whole, or no window, like a script; other content whole
  when it fits, a named file that is only too long by its size and
  SHA-256, and anything else (stdin, invisible characters, what looks
  like a secret) gets no window.
- `import env` and `import csv --overwrite` also run `secret set`'s
  check of whom komando trusts on the secrets they store: an OpenVPN
  profile or a CA certificate an agent replaces this way needs a
  person's yes.
- Replacing a protected VPN's key, pre-shared key or profile in the vault
  (`secret set`, `secret cp --overwrite`, `secret rename --overwrite`)
  needs a yes (`PROTECTED_TARGET`), like a protected server's password.
- An AI agent that replaces a secret deciding whom komando trusts needs
  a person's yes: an OpenVPN VPN's profile (`SECRET_DESTINATION`; the
  window names the new servers), and the CA certificate a WinRM server
  or a conn is checked against (`SAFETY_SETTING`), also when the secret
  did not exist yet. Pointing a WinRM server at another CA certificate
  with `host edit` asks the same way.
- An AI agent that moves a jump server (address, port, `--via`, proxy
  command) is asked about every password other servers and conns send
  through it, also through a second hop (`SECRET_DESTINATION`). Only the
  moved server's own secrets were checked.
- A protected `sftp://` conn protects the SSH server at its address: a
  host entry or `user@address` for the same server needs a yes too.
- `pkg upgradable --refresh` and `pkg security --refresh` count as a
  change (they rewrite the package index as root): a protected server
  needs a yes, and `--dry-run` no longer refreshes.
- `db query` and `exec --read-only` rate more statements by what they
  do: MariaDB's `SET STATEMENT ... FOR <statement>` as the statement
  after `FOR`; the Postgres functions `pg_replication_slot_advance`,
  `pg_logical_slot_get_changes`, `pg_copy_*_replication_slot`,
  `pg_logical_emit_message`, `pg_backup_start`/`stop`,
  `pg_sync_replication_slots`, `pg_truncate_visibility_map` and
  `pg_*_reset` as destructive (and a wrapped DDL no longer runs inside
  the transaction a dry run rolls back); MongoDB `profile` (any level but -1), `validate` with
  `repair` or `fixMetadata` and `killCursors` as writes, `bulkWrite`
  that deletes or updates every document like `delete` and `update`
  do, and `aggregate` with `$out` as replacing a collection.
- `--read-only` could be talked into a change on a protected server, or
  through a read-only ssh-gate key, with no person's yes: a shortened long
  option (`sed --in`, `sort --o=FILE`, `tar --checkpoint-act=exec=...`),
  text bash evaluates inside an argument (`let 'a[$(cmd)]=1'`, `${x@P}`),
  brace expansion (`systemctl {restart,status} nginx`), a wrapper komando
  did not follow (`timeout 1d rm`, `coproc`), subcommands it did not list
  as writes (`systemctl soft-reboot`, `ip netns exec`, `npm explore`,
  `sysctl name=value`), read tools with a writing option (`rg --pre`,
  `file -C`), `\gexec`, `\set` or a backquote in SQL fed to `psql`, an
  `-e` value inside double quotes (`find /tmp "$x"` with `x=-delete`),
  variables programs read as code (`read PS4`, `PATH=...`,
  `TAR_OPTIONS=...`), `git` in a repository whose config runs a program,
  and `kubectl --kubeconfig FILE`. `--read-only` now runs only what
  komando knows only reads (see Changed).
- An ssh-gate key could run the shell-completion helper with
  `-o -- __complete`, which the gate recorded as an empty command. The
  gate now finds the helper the way komando does and refuses it.
- The install line (`install.sh`) installs a release only when its `checksums.txt` is signed with the komando project's key, the check `komando update` already made; before, it checked only the checksum, which someone able to replace a release's files could replace too. It needs OpenSSL 3 or perl for the check (macOS and most Linux systems have one), installs nothing on a computer with neither, and downloads over HTTPS only. Releases up to 0.13.0, which have no signature, still install with `KOMANDO_VERSION`: the installer knows the checksums each was released with and takes no other files for them. The install line itself is now `curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/sgnd/komando/main/install.sh | sh`.
- Releases: the jobs that build and sign a release no longer use a build cache other jobs can write, and `make dist SIGNED=DIR` stops when a signed macOS binary is missing instead of building an unsigned one in its place.
- A cloud login of this computer no longer goes to an address an AI agent
  picked.
  - Kubernetes: a kubeconfig that logs in with `aws eks get-token`,
    `aws-iam-authenticator` or `gke-gcloud-auth-plugin` needs a person's
    yes for an agent to import, or to use after its cluster block changed
    (`SAFETY_SETTING`). For everyone, people too, that login no longer
    travels over `http://` or with the certificate unchecked
    (`insecure-skip-tls-verify` with no CA): a usage error.
  - Kubernetes: a login program a person trusted is now one file. An
    agent's command runs the file the person's import found, with that
    import's `PATH`, the user's real home and only a few plain variables
    of its own environment, so `PATH=dir:$PATH komando ...` (or
    `LD_PRELOAD`, `KUBECONFIG`, a proxy) no longer hands the kubeconfig's
    arguments to another program. The trust covers the file's contents,
    each argument, and the CA, `tls-server-name` and `proxy-url`. An
    import an agent made with a person's yes trusts nothing for later.
  - A Pub/Sub conn with an `endpoint=` that is not Google's gets no gcloud
    login. An Amazon ECR login goes only over https with the certificate
    checked. No cloud registry login (ECR, Google, Azure), and no gcloud
    login for Cloud Storage, BigQuery or Pub/Sub, goes to a conn with a CA
    of its own (`?ca=`) or `?resolve=`.
  - `AZURE_AUTHORITY_HOST` has to be one of Azure's sign-in hosts. A Google
    login file sends only to Google's token services
    (`sts.googleapis.com`, `iamcredentials.googleapis.com`), also inside
    `source_credentials`.
  - For an AI agent: only a gcloud login or a service account key is used
    as Google login file; `AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_*`, a
    profile's `endpoint_url` and a container credentials address that is
    not ECS's or EKS's are not followed (a conn's own `endpoint=` still
    is); and the token file a cloud variable or AWS profile names
    (`AZURE_FEDERATED_TOKEN_FILE`, `AWS_WEB_IDENTITY_TOKEN_FILE`) may not
    be a private key, komando's own data or a file that holds secrets.
    These stops are `NEEDS_PERSON` (no flag lifts them: the user sets the
    login up in their own terminal), as is a login program that changed
    while komando was connecting.
  - After updating, import each kubeconfig that uses a login program, EKS
    or GKE once more yourself (`komando import kubeconfig FILE
    --overwrite`), or agents are asked on every cluster command. For an
    agent, such a login program gets only the environment the kubeconfig
    gives it (`env`), not the shell's proxy, `AWS_PROFILE` or `KUBECONFIG`.
- A running VPN session, a kept server login and a tunnel are now known by when their process started, not only by its process number and program. When that process ended (a crash, or an old copy of komando's runtime file put back), a later process given the same number, even another komando or openconnect, is no longer taken for it: it gets neither the session's SOCKS login nor the addresses it connects to, and is never stopped by komando. After updating, VPN sessions, logins and tunnels started by an older komando count as ended: run `komando vpn down --all`, `komando logout SERVER` and `komando tunnel stop --all` before you update, or end those processes yourself; komando starts new ones when needed.
- `komando secret keychain` now gives the vault a new key as it moves the key into the keychain. Before, it moved the same key, so a copy of `store.key` from before the move (a backup, a synced folder's history) still opened every later copy of the store, secrets added after the move included. A move that stops part way finishes the next time it runs.
- Ways around hiding data from an AI agent are closed. A value that is
  not text (shown as base64) is now checked for what it holds and reads
  `[hidden]` when that is a secret or personal data, in `db query`, `cache`
  and `queue peek`. Stored credentials are hidden whatever their shape
  (MongoDB's SCRAM verifiers under `credentials`, a list under `apiKeys`).
  `mask_columns` now also hides MongoDB fields, and an agent's query that
  names a hidden column (`name AS customer`, `upper(name)`, `WHERE name
  ...`) stops with `REVEAL_NEEDS_PERSON` (exit 6: a person allows it with `--reveal`); `SELECT *` still shows
  it as `[hidden: column]`. `cp`, `sync` and `fs replace` hide personal
  data as `download` and `fs cat` do. For an agent, `db dump` of a
  database whose personal data is hidden, `storage link`, and a binary
  object on `storage download --to -` that holds a hidden value stop with
  `SENSITIVE_FILE` unless a person allows `--reveal`. An agent's `conn
  edit` that takes a column out of `mask_columns` or turns `mask_personal`
  off needs a person's yes (`SAFETY_SETTING`).
- `fs rm`, `fs mv` and `fs mkdir` with `--sudo` no longer follow, as root,
  a link another server user made. A link that user planted in a folder of
  theirs (`cache/x -> /etc`) could have root remove, move or create files
  in the folder it names; now it stops with `IS_A_SYMLINK` (exit 92), as
  `fs chmod --sudo` and writes and reads as root already did. `fs rm`
  removes a link at the end of the path, never what it names, and works
  from inside the real folder, so a folder swapped for a link meanwhile is
  not followed either. `fs mv --sudo` moves only into a folder no other
  user can change (`SHARED_FOLDER_CONFLICT` otherwise, as for a write as
  root), from inside that folder.
- A file komando sends to a server (`fs write`, `upload`, `fs replace`,
  `fs restore`, `--backup` copies, `sync`, and the `--sudo` staging file)
  is no longer readable by other users of that server while it is written.
  SFTP makes a new file at the server's default mode (often 0644) and
  komando narrowed it only afterwards, for `sync` and `upload -r` only
  once the whole file was there: another user who opened it in between
  could read it all. Each file is now made inside a folder only the SSH
  user can enter (0700) and gets its final mode before it moves into
  place. A server that cannot make that folder private stops with
  `CHMOD_FAILED`, as before for a file it could not make private.
- `import komando FILE` no longer turns on, without a person's yes, what
  `host edit` and `vpn edit` ask for: lending the ssh-agent to a server
  (`forward_agent`), old IKEv1 ciphers (`legacy_crypto`) or PAP
  (`allow_pap`) for a VPN, and, for a VPN it replaces with `--overwrite`,
  dropping the CA the VPN checks its server against or turning `mfa` or
  protection off. Each stops with `SAFETY_SETTING`, as the edit commands
  do; an AI agent could write such a file and import it to get around
  them. A protected VPN left out of `--overwrite` without `--yes` now
  gives the same reason as a protected server or conn.
- `--host-key-policy` no longer loosens the setting `host_key_policy`
  without a yes, and no longer fails open. With the setting `strict`, an
  AI agent (or an ssh-gate key) could add `--host-key-policy accept-new`
  and pin a new server's key that `strict` says a person must trust; and
  any value but the exact `strict` (`Strict`, a typo) pinned like
  `accept-new`. The flag now takes `accept-new`, `strict` or `off` in any
  case (anything else is `USAGE`), a value looser than the setting needs
  the same yes as `config set` (`SAFETY_SETTING`), and a stored policy
  komando does not know refuses to connect.
- A folder's name can no longer forge who owns it in the
  `SHARED_FOLDER_CONFLICT` hint of a `--sudo` write. A name with a line
  break and komando's marker made the hint suggest `--sudo-user root` (or
  shell text such as `root;id;#`). The name is now printed on one line,
  only root's own line counts, an owner that is no user name is never
  put in the hint, and the path is quoted.
- An ssh-gate key can no longer reach this computer's own ports through
  `cert check` with a name that resolves to it (`ip6-localhost`, or a
  public name pointing at 127.0.0.1). The gate compared names as text; it
  now resolves a name and refuses it when any address is loopback,
  unspecified or one of this computer's, and a gated `cert check` checks
  the address again when it connects, so a DNS answer that changes in
  between is refused too.
- `storage upload` to an SFTP conn no longer writes through a link another
  user of that server planted. The upload went to a fixed temporary name
  (`.komando-upload-NAME`), opened without refusing an existing file, so a
  link there had komando write and chmod the file it named. It now writes
  in a folder of its own under a random name, made exclusively and
  entered only by the SSH user; a server that cannot make that folder
  private stops with `CHMOD_FAILED`.
- An AI agent can no longer set a WinRM server's `tls=skip-verify`,
  `tls=off` or `auth=basic` without a person's yes. Through `host add`,
  `host edit --address` or `import`, a stored password could go to a
  server komando does not check, or travel unencrypted, with only a
  warning; now it stops with `SAFETY_SETTING`, as a conn's weak TLS does.
- A registry's token service can no longer make komando read a reply of
  any size: komando reads at most 1 MiB of it. (Every SSH, Kubernetes,
  database, queue, VPN and cloud reply was checked for a size limit; the
  memcached and pod-copy gaps are fixed with the cluster tier changes.)

- `db restore` restores the bytes it checked. It used to open the backup
  again by path after the approval, so a file swapped in between was
  restored unchecked. A MySQL `DELIMITER` after a statement on the same
  line, which the check and the restore read differently, is refused.
- A memcached server can no longer crash komando, or make it reserve
  memory, with a bad value length; `cluster cp` refuses a sparse tar
  entry and holds the files of a copy to 512 MiB together; `net http`
  reads the redirect address as text, so a server cannot forge the
  status; `db explain --analyze` on MariaDB refuses `TABLE` (it became
  `ANALYZE TABLE`); Snowflake `INSERT OVERWRITE`, `CREATE OR ALTER` and
  `COPY ... PURGE` need `--allow-dangerous`.
- `import kubeconfig` reads the certificate, key and token files a
  kubeconfig names under the same rule as the kubeconfig: for an AI
  agent, never komando's own folder. `cluster deploy` refuses an
  `--image` with spaces or unprintable characters.

### Fixed

- `komando import filezilla` now stores the password FileZilla keeps for
  an SFTP server in the vault: the server pointed at `secret:NAME-pass`,
  but nothing was stored there.
- `login-holder` started by hand answers every broken input with
  `NEEDS_PERSON`, not with a parse error.
- `key gen --dry-run` shows where the real run keeps the key (`path`
  `sealed:`; the record's ID is made only when the key is written) and
  the key's SSH type (`ssh-ed25519`, not `ed25519`), as the real run does.
  No key is made (C08).
- An upload to a WebDAV conn that is cut off partway (a dropped link,
  Ctrl-C, or a copy komando refuses) no longer replaces the file there with
  the part that arrived, or leaves a part under a new name: it goes to a
  temporary name and is moved into place (WebDAV MOVE) only when it arrived
  whole, as on SFTP, FTP and SMB conns. The server must allow `MOVE`; a server that refuses it says so in the hint, and one that removes the old file and then fails the move keeps the new content under its temporary name (`UPLOAD_NOT_RENAMED`).
- An AI agent's `storage download` from an FTP or FTPS conn that komando
  stops before the end (a file too large to read for personal data) now
  waits for the download to end, so the next command on that connection
  reads its own reply instead of the download's.
- `sync --delete` stops before it empties a folder that the source lists
  as empty while the destination still has files in it
  (`EMPTY_FOLDER_CONFIRM_REQUIRED`, exit 6, with the folders and counts in
  `error.details.folders`): a listing cut short, as on plain FTP, looks
  just like that. A person types the folder; an AI agent needs a person's
  yes in the window (`--allow-dangerous`); a script names each folder it
  empties on purpose with the new `--emptied FOLDER`, since
  `--allow-dangerous` alone no longer does for it.
- An FTP or FTPS conn reached through `--via` could report a transfer that
  had worked as failed, with `the server: EOF`: an upload, a download, a
  listing, `--continue`, or the check `storage mv` makes. When the server
  behind the jump host closed its side first, komando took closing its own
  side as an error. It no longer does, for FTP and FTPS, and the same
  close no longer fails for any conn through `--via`.
- An FTPS listing whose data connection closed before TLS was set up was
  read as an empty folder with no error. `sync --delete` from such a
  source could then remove that folder's files on the destination, and
  `mv`, `cp` and `storage stat` could miss a folder that is there. It now
  stops with `STORAGE_CONNECT`. Every FTP connection error also names the
  FTP command it came from ("EOF (during APPE)").
- A Google Cloud Storage conn reads at most 32 MiB of one listing page or
  one object's details: a broken or hostile endpoint that answers without
  end now stops with `STORAGE_ERROR` ("the answer is larger than 32 MiB")
  instead of being read, and kept in memory, whole.
- An FTP or FTPS conn whose connection drops, and whose one new session
  cannot be opened either, now says both in `STORAGE_CONNECT`: the drop
  and why logging in again failed ("...: EOF; logging in again failed:
  ..."). The second error used to be thrown away.
- A Tailscale VPN logs in only at its `--server` or Tailscale's own
  server: `TS_CONTROL_URL`, `TS_AUTHKEY`, `TSNET_FORCE_LOGIN` and the
  other tsnet variables are ignored. A Tailscale VPN replaced by `vpn add
  --overwrite` or an import starts as a new node, as after `vpn rm`.
- An AI agent may no longer move a VPN whose login a person types at
  `vpn up` (`--portal`, `--server`, a new OpenVPN profile): it gets
  `NEEDS_PERSON`.
- `vpn add --config` never quotes the file's text in an error (it named
  the first word of the line it refused, which for a `.pgpass` or a
  token file is the secret), and refuses komando's own folder for an AI
  agent. `--ca` is read as any local file (`SENSITIVE_FILE` for an agent
  on a secret file) and keeps only the file's certificates.
- `vpn add --dry-run` no longer tells an AI agent whether a WireGuard key
  it guessed is the one in an unused vault secret NAME-key; WireGuard
  keys must be 32 bytes in base64.
- `vpn serve`, `tunnel serve` and `login-holder`, the background
  processes `vpn up`, `tunnel start` and `login` start, now run only
  when one of those commands started them. Run by hand, an AI agent got a
  SOCKS port into an `--mfa` VPN that `vpn up` refuses it, a tunnel or a
  held login without its checks, and no audit record. They now stop with
  `NEEDS_PERSON` unless their parent's ticket comes first on stdin: an
  HMAC of their whole command line (flags too) under a key made from the
  store's master key, good once and for five minutes, so a file written
  by hand is not one. An AI agent's `KOMANDO_HOME` set to another folder
  needs a person's yes for them too (`SAFETY_SETTING`).
- IKEv2 VPNs read only the IKE_SA_INIT response unencrypted. A forged
  plaintext Delete or CREATE_CHILD_SA from anyone on the path could end
  the tunnel or move its traffic to an SA of their choosing.
- IKEv1 (L2TP/IPsec, Cisco IPsec) moves an exchange on only after the
  server's hash checks out, so a forged message no longer breaks the
  real one after it, and an error in a quick mode answer counts only
  with the server's hash. Hash checks are constant-time. Cisco IPsec's
  mode config fails on an answer without the server's hash, or one that
  is not a REPLY or SET, instead of going on with no address and
  crashing in quick mode.
- An IPsec server given as an IPv6 address now gets a clear error
  (komando's IPsec client speaks IPv4) instead of a crash.
- Three crashes on what an SSL VPN server sends: Pulse ESP keys cut
  short, a DPD interval or GlobalProtect timeout too large for a
  duration, and an IPv6 address for PPP (F5, Fortinet), which carries
  only IPv4.
- An OpenVPN server that pushes a huge `ping` or `ping-restart` no longer
  makes the client spin without waiting: both are kept to at most a day.
- L2TP's PPP link no longer comes up before the login. An IPCP answer, a
  CHAP Success before komando answered the challenge, a PAP ack nobody
  asked for, or a server dropping the login it asked for could bring it
  up without the MS-CHAPv2 server proof; now IPCP waits for the login,
  and a dropped login ends the link with an authentication error. A
  server that asks for CHAP-MD5 or no login, which prove nothing about
  it, is now asked for MS-CHAPv2 like one asking for PAP; `--allow-pap`
  allows all three weak logins for one VPN.
- `--ask-password` and `--ask-psk` no longer replace a secret made while
  the person was typing (in another terminal tab, or by an app's
  `secret set --new`). A name that was free when komando asked is stored
  only if it is still free, in one store write; otherwise the command
  stops with `SECRET_EXISTS` (exit 8) and nothing is replaced. A new
  password for a server's own secret still replaces it, as before.
- A `docker` command on a server without Docker now stops with `DOCKER_MISSING` and its hint whatever the shell prints (`docker: command not found` from bash or sudo, `command not found: docker` from zsh, `docker: not found` from dash), not with a generic `DOCKER_ERROR`.
- Three places where commands running side by side in one process (the
  apps) could answer for the wrong command. A connection with no command
  behind it could pin a new server's host key and report it in another
  running command's output and audit log; it now refuses to pin and says
  so. A secret one command read could be shown in another command's
  output if it was read just as that command started; it now stays
  hidden for the whole command. And a login to a jump host that one
  command opened could carry another command's servers: an AI agent's
  command could use a jump-host login a person's command had opened; now
  each command opens its own.
- A command stopped while it followed a server's output (Ctrl-C on
  `logs --follow`) could still print a line after it had ended. Output
  now stops when the command does.

## [0.14.1] - 2026-11-16

### Highlights

- Security fix: a conn's URL settings (Postgres `host=`/`hostaddr=`/`service=`, Redis sentinels, MongoDB seed hosts, RabbitMQ `management=`) could send its stored password somewhere other than the address komando showed. An AI agent's change of any of them now needs a person.
- komando ignores `PG*` environment variables and `~/.pgpass` for Postgres conns, and a SQLite conn can no longer open komando's own store or a credential database; an agent's SQLite query cannot `ATTACH` or `VACUUM INTO`.

### Security

- A conn's URL settings could send its stored password somewhere other than the address komando showed and guarded. Postgres reads `host=`, `port=`, `hostaddr=`, `service=` and fallback hosts from the URL, Redis `sentinels=`, MongoDB more seed hosts and RabbitMQ `management=`, and an AI agent could add them with `conn edit --url` without the yes that a new address needs. The place a conn's password goes is now every address its driver logs in at, read as the driver reads the URL, plus every URL setting except the few that move nothing (`application_name`, `connect_timeout` and other timeouts). An agent's change of any of it stops with `SECRET_DESTINATION`, and the window shows the settings.
- komando no longer reads `PG*` environment variables for a Postgres conn: from its own environment an AI agent could make komando trust its certificate (`PGSSLROOTCERT`) and get the password. `db dump` and `db restore` run their tools without `PG*` and `MYSQL*` variables.
- A Postgres conn with no password of komando's own no longer logs in with the password in `~/.pgpass`, which an agent could collect with a conn to a server it controls. A URL that names a `passfile=` still uses it.
- A SQLite conn could open komando's own store or a credential database (gcloud's `credentials.db`, anything in `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube`, `~/.docker`), so an AI agent could read, copy or delete its rows. komando's own folder is now refused as a SQLite conn for everyone, and for an AI agent so are those login folders and every file the agent guard keeps from it, links followed (`SENSITIVE_FILE`). The check runs when the conn is added or changed and again whenever it is opened, and `db dump --to` and `db restore --from` refuse the same paths for an agent. An AI agent's query on a SQLite conn may not use `ATTACH` or `VACUUM INTO` either (they create a file wherever they are told), and `load_extension` stays off for everyone.

## [0.14.0] - 2026-11-14

### Highlights

- **The apps can run several commands at once.** Inside, each command now
  runs as a call of its own, with its own output, flags, approvals and
  environment, so the Mac and iPhone apps can run a person's command and an
  AI agent's command side by side in one process.
- **See a secret or key again from the Mac app.** `secret show --reveal` and
  `key show --reveal` from a program without a terminal ask the person in
  komando's own window and show the value only after **Allow once**. An AI
  agent still never gets a value.
- **Signed releases.** This is the first release whose `checksums.txt` is
  signed with the komando project's key. `komando update` checks that
  signature before it downloads anything, so someone who replaced a
  release's files cannot make it install them. Releases up to 0.13.0 are
  unsigned: go back to one with the install line.
- **Your store is safer.** A dry run never makes a new, empty store where
  `store.db` went missing, a keychain that cannot answer stops changes
  instead of guessing, and every store leaves a `store.made` marker that
  shows the folder had one.
- **Move everything in one sealed file.** `komando export --sealed` puts
  your servers, secrets and (with `--with-keys`) private keys in one file
  locked with a passphrase, and `export --for-phone` seals it for the
  iPhone app.
- **More for apps and scripts.** `cache keys` shows each key's type and time
  to live, `--progress` writes how far a copy is as JSON lines,
  `cluster describe` and `cluster logs` give structured detail, and
  `komando schema` lists the kinds each `add` takes.
- **More ways in.** SSH certificates, security keys (FIDO2), agent
  forwarding per server, post-quantum key exchange, and imports from PuTTY,
  MobaXterm and AWS EC2.
- **The paid boundary is written down and tested.** komando's own code
  never checks a plan, account or licence; a test fails if the binary links
  the sync library or a Komando Cloud client. Plus over 20 fixes, many for
  safety, among them links in a download folder and hidden terminal text.

### Changed for scripts and agents

- `AGENTS.md` has a new rule 11, the paid boundary: an agent that changes komando's own code never adds a plan, account or licence check, and gives a paid service only a neutral, open capability (an open format, a signature check, a local socket). The old rules 11 and 12 are now 12 and 13. A new test (`internal/boundary`) fails when the komando binary links the sync library or a Komando Cloud client, or names a komando-owned address (any scheme, or a bare host name) other than the release site.
- `fs replace` and `fs restore` take a TARGET: on a group (`@web`) every server gets the same edit, or puts back its own newest backup. Their JSON is now one result per server, as `fs rm` and `exec` give: `data.results[]` (`host`, `ok`, `path`, `changed` or `would_change`, `replacements`, `diff`, `backup`, `error`) and `data.summary`; For one server the fields moved: `data.path` is now `data.results[0].path`, `data.changed` is `data.results[0].changed`, `data.would_change` is `data.results[0].would_change`, and the same for `replacements`, `diff`, `backup`, `from` and `note`. Error codes stay the same (`NO_MATCH`, `BACKUP_NOT_FOUND` ...). `fs write` stays one server.

### Added

- See a secret again from the Komando Mac app: `secret show NAME --reveal` from a program without a terminal now asks the person in komando's own window (with the approval code when it is on) instead of stopping, and shows the value only after **Allow once**. The window names the secret, the command and the programs that started komando. At a terminal nothing changes; an AI agent, and a key through `ssh-gate`, still never get a value and get no window. A Linux or BSD desktop gets the window only with the approval code.
- `key show NAME --reveal` prints the private key of a key komando made (kept in its sealed store, with no file), for a person only, under the same rules; for a key added from a file it names the file.
- Every value shown is in the audit log with how the person allowed it (`via`: `terminal` or `window`) and the programs that started komando (`started_from`), and every refused `--reveal` with the secret's or key's name.
- `komando export --sealed --to FILE` moves everything, passwords included, in one sealed file: komando asks a person at the terminal for a passphrase twice (15 or more characters, hidden), seals the export and the secrets its records use with scrypt and AES-256-GCM, and prints a six-word check phrase. `--with-keys` adds the private keys the servers use. `komando import komando FILE` asks for the passphrase and puts the secrets into the vault, never over one that is there with another value unless `--overwrite` and the person says yes. `komando export --for-phone --to FILE` seals the same to the iPhone app's one-time key (HPKE, X25519 and AES-256-GCM), after checking the key against the key check the phone shows. Only a person makes or opens a sealed file: an AI agent gets `NEEDS_PERSON`; a dry run says what would be sealed. New codes: `SEALED_FILE_INVALID`, `SEALED_FILE_UNSUPPORTED`, `PHONE_KEY_INVALID`, `KEY_FAILED`. The format is in `docs/design/sealed-file.md`, with test vectors in `internal/sealfile/testdata/vectors.json`.
- `export` lists the secrets of a VPN's config and a server's environment variables in `secrets_needed` too, and `export --overwrite` replaces the file as its help says (it stopped with `FILE_EXISTS`).
- `cache keys` gives each key's type and time to live, never its value: the JSON has `items` (`key`, `type`, `ttl_seconds`; -1 = no expiry, null = unknown) next to the unchanged `keys`, and the text shows KEY, TYPE and TTL columns. On Redis and Valkey, `TYPE` and `PTTL` for the whole page go in one round trip (one per master in a Cluster); on memcached the type is `string` and the time to live comes from the LRU crawler's listing, with the server's clock read in the same round trip.
- `komando schema vpn add` and `komando schema conn add` (and `db add`, `cache add`, `queue add`, `storage add`, `cluster add`, `registry add`) list the kinds each takes under `add_kinds`: for a VPN its ID, display name, family (portal, config file, server and pre-shared key, auth key, system, proxy), the flags it needs and may take, and whether `vpn up` opens a browser to sign in; for a conn its ID, display name, family, URL schemes, an example URL and the same flag lists. An app can build its add forms from it. `vpn add --help` now shows its "Which flags go with which VPN kind" table from the same list, and `vpn add` refuses a flag the list does not give that kind, as it did before.
- `--progress` on `upload`, `download`, `cp`, `sync` and `storage upload/download`: with `-o json`, komando writes how far the copy is to stderr, one JSON object per line, at most about four a second (`{"event":"progress","file":…,"bytes_done":…,"bytes_total":…,"files_done":…,"files_total":…}`), then one `{"event":"done",…,"ok":…}` line, so an app or agent can draw a progress bar. A total is `null` when komando cannot know it. The result on stdout is unchanged, and without `--progress` (or in text mode) nothing changes.
- `cluster describe -o json` of a Kubernetes object adds `data.detail` for a program to read: `kind`, `name`, `namespace`, `status` (a pod's phase, `ready 2/3` for a workload), `created_at`, `labels`, `conditions[]` and `events[]` (`type`, `reason`, `message`, `count`, `last_seen_at`). It never holds a Secret's values. `cluster logs -o json` adds `data.lines[]` (`logged_at`, `pod`, `container`, `text`) and `data.truncated` (also `meta.truncated`) when a pod sent `--limit` lines. The fields there before stay as they were.
- `job start --stdin-file FILE` gives the job's command FILE as its input, `job start --sudo-user USER` runs it as USER with `sudo -u` (both as in `exec`), and `job start --timeout 2h` stops the job after that long. A timed-out job is `killed` with `timed_out: true` in `job status`, and `job wait` says the timeout stopped it. When `exec` times out with `--sudo-user` or `--stdin-file FILE`, its hint now names the matching `job start` line.
- `komando status` lists the AWS IAM Identity Center (SSO) logins of the profiles in `~/.aws/config`, with the profiles that share each one, when its token runs out and whether it renews itself (`data.aws_logins`). `komando logout aws --profile NAME` (or `--all`) ends one as `aws sso logout` does: AWS is told to end the token and the login in `~/.aws/sso/cache` is deleted. Before, `komando logout aws` was read as a server named aws.
- Docs: "Restore from a backup" in the import guide: which backups of `~/.komando` open on this computer and on a new one (passphrase, `store.key`, keychain), and what to do about `STORE_OLD_COPY` after a restore.
- `registry rm` and its dry run check every tag of the repository (up to 10000) for other tags on the image it deletes; they read only the first 200. `registry prune` reads repositories of up to 10000 tags (it stopped above 1000 with `TOO_MANY_TAGS`), asking for the tags' digests 8 at a time.
- `key revoke --all-users` (with sudo) removes the key from the `authorized_keys` of every user on the server, not only the login user's or one `--user`'s: someone who left may have put it into another account. The dry run names each user whose file holds it (`users`), and each file is read and written as its own user.
- `config set vpn_idle` to a longer time, or to `0` (never close), now counts as a safety setting like `login_for`: at a terminal komando asks first, and an AI agent needs a person's yes (`SAFETY_SETTING`). A VPN an agent can keep up for ever is a way into the network that nobody closes. A shorter time asks nothing.
- SSH user certificates: a key's OpenSSH certificate (`KEY-cert.pub` next to the key file, as `ssh` uses it) is offered at login, then the key alone, so servers that trust an SSH certificate authority let komando in. `key add --cert FILE` and `key edit --cert FILE` (`--unset cert`) name one kept elsewhere or for a key komando made; a certificate for another key is refused (`KEY_INVALID`) and one that is not valid now is left out with a warning. Keys show `cert_path` when one is set.
- A test now holds komando to the post-quantum SSH key exchange: with a server that offers `mlkem768x25519-sha256` (OpenSSH 9.9 and later), komando uses it first, so traffic recorded today cannot be read later with a quantum computer. The security standards page says so.
- A server's key and `--via` steps, and a conn's `--via` steps, now keep the record ID beside the name (`key_id`, `via_ids` in the JSON). The names stay what commands read and change; the IDs let a reference survive a rename made elsewhere, which sync between devices needs. An existing store gets the IDs at its next change.
- Docs: "What komando sends" in the README and SECURITY.md: nothing on its own (no statistics, crash reports or background update check); it connects only to what you added or named, AWS for `login aws`, and GitHub for `update`.
- `logs --container` (and `docker logs`) take `--since today`, `yesterday` and `now`, as the journal does: the server's own midnight or time, worked out on the server. They stopped with `USAGE` before.
- `net dns --type MX` (and CNAME, NS, TXT, SOA, SRV, PTR, CAA) works on servers without `dig`: komando asks the server's own resolver from `/etc/resolv.conf` over TCP through the SSH connection and shows the records as `dig +short` does. `DIG_MISSING` stays for a server with no resolver listed or no TCP forwarding. A PTR question for an IP address now asks its reverse name.
- `sync --sudo` sends a folder to servers as root, for folders the SSH user cannot write (`/etc/nginx/conf.d`): each file is installed as `upload --sudo` installs one (staged privately, checked by root, never through a folder another user may change, `SHARED_FOLDER_CONFLICT`), with the source file's mode, so the next run sends nothing new. `--delete` removes as root too.
- `komando import mobaxterm FILE` adds MobaXterm's SSH sessions from an exported `.mxtsessions` file, with each session's folder as a group.
- `komando import putty FILE` adds PuTTY's SSH sessions from a `.reg` file (`reg export HKCU\Software\SimonTatham\PuTTY\Sessions putty.reg`, UTF-16 or plain): user, address and port; a key file path is kept, a `.ppk` key, a proxy and telnet or serial sessions are listed with what to do.
- MongoDB: `db explain` shows a read's plan (`queryPlanner`; `--analyze` runs it and adds `executionStats`), and `db activity` lists what runs now (`currentOp`; `--all` adds idle connections), in the same row shape as for SQL databases. They said `NOT_SUPPORTED` before.
- `komando import aws-ec2` adds a server for each running EC2 instance of each AWS profile in `~/.aws/config`, in the profile's region, read with the profile's own login (SSO and roles too; nothing is changed in AWS): named by its `Name` tag, grouped by region, labelled with its instance ID. An instance with no public address, a Windows one and the key pair to add are listed with what to do.
- `host edit --forward-agent` lends a server your ssh-agent while komando is connected, as `ssh -A` does (for a `git pull` over SSH on it, or a hop komando does not make). It is off by default and set per server; turning it on asks first (`SAFETY_SETTING`, a person's yes for an AI agent), because root there can use your keys meanwhile. `--unset forward-agent` takes it back; `host ssh-command` adds `-o ForwardAgent=yes` for such a server.
- Security keys (FIDO2: `ed25519-sk`, `ecdsa-sk`): `key add` takes their key file (the public key from `FILE.pub`), and a server that logs in with one uses the copy in ssh-agent, found by its public key, as `ssh` does; the device asks for a touch. Without the agent holding it, the error says to `ssh-add` it instead of calling the file broken.
- S3 versioning: `storage list --all-versions` shows every version and delete marker under a prefix, and `storage rm KEY --all-versions` removes a key with all its versions, so it is really gone (plain `rm` leaves them behind). It asks first like any `rm`; Google Cloud and Azure buckets say `NOT_SUPPORTED`.

### Changed

- `download -r` from a server keeps the files that are already on this computer and copies the rest, as `download -r` from storage does; it used to stop at the first one with `FILE_EXISTS`. The result says how many it kept (`kept`). `--overwrite` still replaces them.
- A job's `--env` values and its input (`--script`, `--stdin-file`) now reach the command through a pipe from the job's private folder instead of being read from files there, so a command run as another user gets them too. With a sudo password, the job first asks sudo whether it needs one and deletes it unread when it does not.
- Inside the engine (no change you can see): each command now runs as a call of its own, with its own output, flags, approvals and environment, instead of package-wide ones. A dry run previews only its own command's changes to the store and the vault, and only doctor or a dry run may look at an old copy of the store, never a command running beside it. `cli.RunCall` runs one command for an `engine.Call` (its environment, input, output and approval window), so the Mac and iPhone apps can run a person's command and an AI agent's command at the same time in one process. A call that still holds the store after another call opened it again (the file was replaced, or its key changed) gets `STORE_CONFLICT` ("run it again") instead of a raw database error, and such handles are closed once nothing uses them, so a long-running process keeps no pile of them. The plan, and what the lower packages still share, is in `docs/design/engine-per-call.md`.

### Fixed

- A symbolic link inside the folder a `download -r` or a `sync` from a server or storage writes into was followed: a file could land wherever the link leads, outside the folder, and `sync --delete` could remove a file there. komando now stops at such a link (`UNSAFE_PATH`) and writes nothing through it; a file that is itself a link is replaced, never written through.
- `job kill` on a server whose /bin/sh is dash (Debian, Ubuntu) stopped only the job's shell, not the commands it had started: dash refuses `kill -SIG -- -PGID`, and komando then fell back to the shell alone. It now signals the whole process group there too.
- `cluster logs --limit 0` showed no lines; it now reads every line, as `--limit 0` does elsewhere.
- A server could hide text in its output on your terminal (`ESC[8m`), make a line read in another order than it runs with bidi overrides (`U+202E`), or print over the `[web1]` name in front of its lines with a carriage return (`exec` on several servers, `cluster logs` of several pods). These now show as `\e[8m`, `\u202e` and `\r`. Colours and progress bars on one server stay as they were.
- The ssh gate let a key run commands on this computer through a listed server that is this computer under another name: its LAN address, a DNS name, a public IP or a port forward. It now refuses a server at one of this computer's own network addresses, or whose pinned host key is this computer's own SSH host key, as it refuses `localhost`.
- `doctor` checked only komando's folder and its main files for access by other users, not the `vpn/`, `login/` and `tunnels/` folders and the logs and state in them. It checks those too now, and the fix it names covers everything inside (`chmod -R go-rwx`).
- On Linux, another process of the same user (an AI agent's shell among them) could attach to a running komando or read its memory and environment through `/proc`, where vault values and the store's key are. komando now makes itself not dumpable (`PR_SET_DUMPABLE`); programs it starts are not affected.
- The logs of tunnels, server logins and VPN sessions stayed in komando's folder for good (tunnel logs piled up, one per tunnel). A log that nothing running uses is now removed after a week, when the next tunnel, login or VPN starts.
- A komando folder that was already there with others' access (after a copy, an unzip or a chmod) stayed readable by them; komando now makes its own folder (one that holds `store.db` or `store.key`) private again (0700) on Linux, macOS and BSD. The `komando-ssh-*` folders `host ssh-command` leaves in the temporary folder are removed by the next run once they are a day old.
- komando could leave a core file when it crashed, holding vault values and the store's key (Go strings cannot be wiped). It now turns core files off for itself (and the programs it starts) on Linux, macOS and BSD.
- `reboot` kept all the output of its commands on the server: a server that flooded it could fill this computer's memory. It now keeps 64 KiB, and a test checks that every remote command komando runs bounds its output.
- A `job start --sudo` that sudo refused before it began (no rights, a wrong password) left its env file, with the server's env values from the vault, and its script in the job folder on the server. Both are removed when the job ends, whatever happened.
- `cluster run TARGET -- cp POD:PATH DST` wrote a pod's files to this computer as they were for an AI agent (a `.env`, a key, real secret values), and held any amount of data in memory. It now copies as `download` does: for an agent a file that is a secret by its name is refused (`SENSITIVE_FILE`), a text file is written with its secret values `[hidden]`, and a binary or larger file holding a vault value is refused, all before anything is written; for everyone a copy from a pod stops at 512 MiB (`FILE_TOO_LARGE`).
- A second Ctrl-C, or closing the terminal (SIGHUP), ended komando without removing its temporary files: a half-copied download, a sign-in browser profile in the temporary folder, a database CA copy, an AWS token file being written. The first signal (SIGHUP too) now stops the command cleanly; the second removes what this run made, then exits. Sign-in profiles, CA copies and AWS token files left by a run that was killed outright are removed by the next run that makes one, once they are a day old.
- A server's own env value from the vault (`host edit --env API_TOKEN=secret:NAME`) went into every AI agent's command there, where `printenv API_TOKEN | rev` read it back unmasked. For an agent such values are now left out (a warning on `exec` and `job start` says which) unless it adds `--yes` and the user allows it in komando's window (`SECRET_DESTINATION`). Plain env values, and people's and scripts' commands, are unchanged.
- Hiding vault values in output told an AI agent which of its guesses was a secret: `secret show GUESS` or `exec web1 -- echo GUESS` printed `[secret:NAME]` on a hit. An agent's arguments, flags, `--script`, `--stdin-file` and `db query --file` that hold a vault value are now refused before anything runs, a dry run too (`SECRET_INPUT_INVALID`, exit 2), and the refusal is written to the audit log. The message never says which secret matched.
- An AI agent could switch off the old-copy check with `KOMANDO_KEYCHAIN=off`: komando then did not read the store's change count from the keychain, so an agent could move `store.db` and `store.key` aside (or put an old copy back) and work with a store that has no pinned host keys or protected servers. For an agent, `off` no longer covers the change count; a missing or older store stops with `STORE_OLD_COPY` as it does without `off`.
- `docker ps`, `docker stats`, `docker images` and `docker inspect` with `--sudo` on a server where sudo wants a password, or the login user may not use sudo, stop with `PERMISSION_DENIED` and a hint that names the fix, as the other docker commands do; they gave a plain remote error. Without sudo on the server it is `TOOL_MISSING`, and their docker failures are typed too (`DOCKER_MISSING`, `DOCKER_PERMISSION`, `NOT_FOUND`). For a login as root, the hint of every docker command now says to leave out `--sudo` (docker has no `--no-sudo`).
- On Windows, the hints for an encrypted key wrote it as `~/'.ssh\id_ed25519'`; they now write `~/.ssh/id_ed25519`.
- On Windows, the AI agent guard (`komando guide guard`) let globs such as `cat ~/.komand?/vault.ke?` through, and reads of `/proc/*/environ` (which Cygwin and MSYS shells have): it split paths only by `/`.
- On Windows, `cluster run TARGET -- cp C:\data pod:/tmp` took `C:\data` for pod `C`: it copied from that pod instead of sending the folder, and so skipped the check that keeps komando's data and secret files on this computer for an AI agent. A path with a drive letter is a path on this computer, as kubectl cp reads it.
- On Windows, a server, cluster or registry that refuses the connection is `CONNECTION_REFUSED` ("connection refused") as on other systems, not `CONNECT_FAILED` or `KEYSCAN_FAILED` with Windows' own words; `test --wait` and `host trust` tell it apart again.
- On Windows, a VPN's web sign-in stopped with "fork/exec ...: not supported by windows" when Chrome, Edge or Brave was installed: komando cannot give a browser its DevTools pipe there. The sign-in now opens in your own browser and you paste the address it ends on, as on a computer without one of those browsers.

### Security

- `komando update` checks that a release comes from the komando project, not only that its files match its `checksums.txt`: someone able to replace a release's files could replace `checksums.txt` too. The release workflow now signs `checksums.txt` with the project's Ed25519 key (`checksums.txt.sig`), and komando checks it with the public key built in, before anything is downloaded or asked (in `--dry-run` too). A release without that signature stops with `RELEASE_SIGNATURE_NOT_FOUND`, a wrong one with `RELEASE_SIGNATURE_INVALID`; nothing is changed. Releases up to 0.13.0 are unsigned: to go back to one, use the install line with `KOMANDO_VERSION`.
- A dry run no longer starts an empty store where `store.db` went missing while the keychain still remembers its change count. Its audit record made a new, empty store and set the keychain's count down to it, so the next plain command ran on the empty store, without its servers, rules, secrets and pinned host keys. Now no command makes a store there: a dry run reads it as missing, and every command stops with `STORE_OLD_COPY` until store.db is put back or a person runs `komando doctor --accept-old-copy`. When the keychain cannot say whether it remembers a count for the folder (locked, or no answer in time), an AI agent's command makes no store (`STORE_OLD_COPY`, or `KEYCHAIN_SLOW`), and nobody's command does in a folder that had a store. Every store now leaves `store.made` in its folder and keeps it there, also a store whose key is in the keychain (it has no `store.key`); a store made by an older komando gets it the next time it is opened. With it, `store.key`, `runtime.pids` and the other files listed in `docs/features/settings.md` show that a folder had a store; the lock files a refused command leaves do not. A person or a script in a folder that never had a store still gets one, with its key in `store.key` and a note on stderr that the key file alone guards it. A keychain that says it has no count, or a computer with no keychain, starts a new store as before. A dry run or doctor looking at an older copy of the store can no longer write into it either (a dry run's audit record now says it could not be written there).
- A store whose key is in `store.key` or a passphrase is no longer changed while the keychain cannot say whether it remembers a newer count for the folder (locked, or no answer in time). It may be a backup from before `komando secret keychain`, and each change would raise its count until it passed for the newest copy. Such a store is read; a change stops with `KEYCHAIN_FAILED` (or `KEYCHAIN_SLOW`) and nothing is changed. Unlock the keychain and run it again; on a computer with no working keychain, a person sets `KOMANDO_KEYCHAIN=off`. An AI agent's `KOMANDO_KEYCHAIN` set to a keychain file is no longer used, for the store's key or its change count: an agent's call keeps both in the login keychain, so a path cannot hide the count, and a store's key and count are never split between two keychains. A person's keychain file works as before for the person; a store whose key is in it is not opened by an agent's call.
- The release can sign the macOS binaries with the project's Developer ID and have Apple notarize them, so Gatekeeper accepts them. Until the owner adds the signing secrets, macOS binaries stay unsigned and the release log says so.

## [0.13.0] - 2026-11-13

### Highlights

- **People type commands too.** The plain-language menu is gone. Type a
  command like `komando db query`; komando asks only for what is missing,
  with a list to pick from, shows the full command, and asks
  `Run it? [y/N, d]` before a change. After it works, `Next:` names the
  usual next step. AI agents see no change in how they are asked.
- **One command standard.** `list` is the listing verb everywhere (`ls`
  still works), flags and short letters mean one thing everywhere, and
  removing something asks you to type its name. `komando schema` says what
  each command needs before it runs (`confirm`).
- **Remote commands go after `--`.** `komando exec web1 -- apt-get install
  -y nginx`: words after `--` belong to the server, so apt's `-y` can no
  longer be read as komando's `--yes`.
- **Breaking for scripts: old names are removed, not kept.** For example
  `recipe add --sudo` is `--needs-sudo`, `db dump --on` is `--run-on`,
  `pkg security --apply` is `pkg upgrade --security`, `-n` in the cluster
  commands is `--namespace`, and `secret rm`, `key rm --delete-file` and
  `fs rm` need `--allow-dangerous`. `komando seal` is gone: a folder from
  before 0.12 is no longer read. The full list is under "Changed for
  scripts and agents" and "Removed".
- **Safer.** Over 35 security fixes, among them: an AI agent could take a
  VPN password through a program it placed in PATH; root could be made to
  write through a link another user planted on the server; the approval
  window now shows a whole script, and every Linux desktop needs the
  approval code; password-manager tokens leave the environment; on Windows
  komando's folder is yours alone.
- **Clearer.** Every message follows one style (what happened, why, the
  command to run next), and the documentation is rewritten for beginners,
  with an install page for Windows too.
- **Also:** `cluster apply` no longer takes over fields another tool owns
  unless you add `--force-conflicts`, and SQL Server certificates with a
  negative serial number are accepted.

### Changed for scripts and agents

This release makes every command follow one standard. `meta.contract`
stays 1. komando is used internally only, so a few answers changed shape
instead of keeping an old one beside the new (listed below under
"Removed"); every other JSON field of 0.12 is unchanged. What a script or
an AI agent may notice is listed here; the sections below say more about
each change.

New fields, all additive (left out when they have nothing to say):

- `error.suggestion`: the name komando thinks you meant, when a command,
  server, conn, group, secret, setting or flag is misspelled. The hint is
  then the whole command line with it in place.
- `error.thing`: which kind of item a shared not-found code is about
  (`KEY_NOT_FOUND` is an `ssh_key` or a `cache_key`, and so on).
- `meta.would_need`: under `--dry-run`, the flags the real run needs
  (`--allow-dangerous`, `--yes`).
- `meta.truncated`: `true` when a list stopped at its `--limit`.
- `meta.not_simulated`: under `--dry-run`, the steps the dry run could not
  try.
- In `komando schema`: `confirm` on each command (its approval tiers and
  the flag each needs) and `default_from` on a flag whose default comes
  from a setting.

Values in `komando schema` that changed (field names are the same):

| What | Before | Now |
|---|---|---|
| `flags[].type` of `--env` (host add/edit), `--label` (10 commands), `--option` (8) | `stringSlice` | `stringArray`: repeat the flag, commas are kept |
| `flags[].type` of `--ttl`, `--warn`, `--older-than` (3 commands) | `string` | `duration` |
| `flags[].type` of `cache get --limit` | `int64` | `int` |
| `--limit` on 34 list commands | not there | `int`, default 0 (all) where there was no limit |
| `flags[].type` of `--max-output` and every `--max-bytes` | `int`, `int64` or `string` | `bytes` (`256KiB`, `1MB`; KB means 1024) |
| `default` of a duration | `1h0m0s` | `1h` |
| `default` of `--timeout`, `--connect-timeout`, `--parallel`, `--host-key-policy`, `--max-output` | the value | `0` or empty, with `default_from` naming the setting |
| `default` of queue `--partition`, `--partitions`, `--replicas` | `-1` | none (the help says "the broker's") |
| `kind` of `storage link` and `cluster forward` | `read` | `change` |
| `shorthand` `-n` on `cluster events`, `cluster logs`, `cluster list` | `--limit` | `--namespace` (as on the other 17 cluster commands, which gain it) |
| `path` and `usage` of renamed commands | `secret get`, `... ls`, `... mv`, `db grants`, `pkg security --apply` | `secret show`, `... list`, `... rename`, `db user show`, `pkg upgrade --security` |
| `command` in the envelope and the audit log of renamed commands | `secret.get`, `fs.ls` (and the six other `.ls`), `host.mv` (and the five other `.mv`), `db.grants`, `pkg.security` for `pkg upgrade --security` | `secret.show`, `fs.list`, `host.rename`, `db.user.show`, `pkg.upgrade` |
| `usage` argument words | `KEY` for several things, `HOST`, `NAME` | one meaning per word (`OBJECT`, `SETTING`, `SERVER`, `USER`, `JOB`, `TUNNEL`, `TYPE/NAME`, ...) |

Synonyms (`ls`, `mv`, `get`, `keys`, plurals) stay for good, and
`komando schema` describes the command they run; `db grants` and `pkg
security --apply` are gone. The retired flags are gone (komando is used
internally only): `db dump/restore --on` (now `--run-on`), `--from` on
`db user`, `db grant` and `db revoke` (`--from-host`), `fs list --max`
(`--limit`), `fs restore --from` (`--copy`), `storage rm --limit` and
`-n` (`--max-remove`), `vpn add/edit --address` (`--proxy-address`),
`rename --prefix`, `--notes`, `--labels` (`--starts-with`,
`--in-notes`, `--in-labels`), `recipe add --sudo` (`--needs-sudo`),
`cron --sudo`/`-s` (`--user root`), `queue peek --wait` (`--idle`),
`cluster rollback --to` (`--revision`), `policy check --for`
(`--conn-kind`), `db query --csv`/`--tsv` (`-o csv`/`-o tsv`),
`key gen --overwrite`, `pkg security --apply` and `--keep-going` (`pkg
upgrade --security`), and `docker logs --priority` and `svc logs
--timestamps`, which did nothing there. Each is an unknown flag
(`USAGE`, exit 2). A bare number of seconds for `svc --wait` and
`reboot --wait` (`--wait 10`) and `-1` for queue `--partition`,
`--partitions` and `--replicas` are usage errors too.

Exit and error codes that changed:

| Command | Before | Now |
|---|---|---|
| `exec`, `job start`, `docker exec/compose/raw`, `cluster exec/shell/run`, `cache run` with words for the server and no `--` | ran (and took komando flags such as `-y` from those words) | `USAGE`, exit 2; nothing runs |
| `cluster events/logs/list -n 50` | a limit of 50 | `USAGE`, exit 2 (`-n` is the namespace; use `--limit 50`) |
| `--option a=on,b=x` (any KEY=VALUE flag with a comma before another KEY=) | two options | `USAGE`, exit 2 (repeat the flag) |
| `update web1` (a server or conn name) | tried to install version web1 | `USAGE`, exit 2, hint `komando pkg upgrade` |
| `host add aws ...` (`gcp`, `azure`; conn add and vpn add too) | added | `USAGE`, exit 2 (the names are kept for `komando login aws`) |
| `secret rm`, `key rm --delete-file`, `fs rm` | ran | `POLICY_BLOCKED`, exit 6, until a person agrees and `--allow-dangerous` is added |
| `storage link`, `cluster forward` through a read-only ssh-gate key | ran | `SSH_GATE_READ_ONLY`, exit 6 |
| `host trust --reset` (or a changed key) from an agent or a script | `SAFETY_SETTING`, exit 6, lifted by `--yes` | `NEEDS_PERSON`, exit 6; no flag lifts it |
| a person answers no to a filled-in command (a person only: no agent or script is asked, so the agent recording has no row for it) | exit 1 | `DECLINED`, exit 6 |
| `forward ...`, `script`, `prompt`, `host import`, `host export`, `db grants` | ran | unknown command, `USAGE`, exit 2 (use `tunnel`, `exec --script`, `status --short`, `import`, `export`, `db user show`) |
| `storage rm -n 10` and the other retired flags listed above | ran | unknown flag, `USAGE`, exit 2 |
| `cluster apply` (and `cluster run -- apply`) on a field another field manager owns | took the field over (server-side apply with force) | `K8S_CONFLICT`, exit 8, naming that manager; nothing is applied; `--force-conflicts` takes it over |

Text output (`-o text`) is not part of the contract, but agents read it:
the `next:` lines moved to stderr (`data.next` is unchanged), tables say
`yes` or `-` for a yes-or-no column and show times with their zone, and
an empty list reads `no <things> yet` or `no <things> match ...`.

`error.message` and `error.hint` are free text, and this release rewrites
many of them in plainer words (see "Changed" below); error codes and exit
codes are the same. A script that matches message text (`invalid port`,
`must be`, `unknown column`, `data.results`) should match the code
instead.

### Added

- `cluster apply --force-conflicts` (and `cluster run -- apply
  --force-conflicts`) takes over fields another field manager owns, as
  `kubectl apply --server-side --force-conflicts` does. Without it,
  apply no longer takes them over: an autoscaler's replicas or a
  `kubectl edit` stop it with `K8S_CONFLICT`, which names the manager
  and the fields, and nothing is applied. A protected cluster still
  needs a person's yes either way.
- `error.suggestion` holds the name komando thinks you meant when a
  command, server, conn, group, secret, setting or flag is misspelled,
  and the hint is then the whole command line with it in place (`run it
  again with exec: komando exec web1 -- uptime`). Additive. Words from
  other tools get the komando command that does that job: `komando ps`
  suggests `komando docker ps TARGET`, `kubectl` `komando cluster run
  TARGET -- ...`, `psql` and `mysql` `komando db query CONN`, `get`
  `komando list`, `delete web1` `komando host rm web1`.
- docs/features/error-codes.md has a table of the codes that mean the
  same (`PROTECTED_HOST` and `PROTECTED_TARGET`, `TARGET_EMPTY` and
  `NO_MATCHING_TARGETS`, ...) and which one new errors use. All of them
  stay.
- `error.thing` says which kind of item a shared not-found code is
  about: `KEY_NOT_FOUND` is `ssh_key` or `cache_key`, `NOT_FOUND` a Swarm
  service, stack or other object, `REGISTRY_NOT_FOUND` a `repository` or
  an `image_tag`, `K8S_NOT_FOUND` a `k8s_object`, `k8s_pod` or
  `k8s_container`, `CONN_NOT_FOUND` a `conn` or a `selector` that picked
  none. Additive; codes are unchanged. docs/features/error-codes.md
  lists the values and the codes a later contract splits them into.
- `vpn add/edit --label KEY=VALUE` and `--protected`, and `vpn edit
  --unset` (user, password-ref, psk-ref, id, remote-id, ca, check, notes),
  as on host and conn. `vpn edit` and `vpn rm` take several names or a
  selector (`NAME|TARGET...`); `vpn rm` lists the VPNs in `removed`
  (`would_remove` under `--dry-run`), even for one. A protected VPN needs `--yes` (a person's
  yes) to be changed, replaced or removed (`PROTECTED_TARGET`);
  `--protected=false` and `--mfa=false` need it too (`SAFETY_SETTING`).
  `vpn edit` of several VPNs prints `{"vpns": [...], "changed": [...]}`;
  one VPN prints `{"vpn": ...}` as before.
- `fs write --value TEXT` works as another name for `--content`.
- `komando rename OLD NEW` renames one entry of any kind: the server,
  conn, VPN, secret, key or group named OLD, through that kind's own
  rename (same checks, same envelope, e.g. `host.rename`). When two kinds
  share the name it names both commands (usage error); a name nothing
  has is a usage error, as before, whose hint shows `--starts-with`.
  `rename --starts-with OLD NEW` renames by prefix.
- `komando schema NAME` describes the command a second name runs:
  an alias (`schema fs ls`), a command ID as the envelope writes it
  (`schema secret.show`, `schema host.rename`) or a hidden synonym (`schema group show`). Before, hidden names gave
  `COMMAND_NOT_FOUND`.
- More names find the command you mean, each for good and silently:
  plurals and help words for every noun (`servers`, `server`,
  `databases`, `dbs`, `files`, `vpns`, `caches`, `queues`, `clusters`,
  `registries`, `tunnels`, `policies`, `crons`, `services`,
  `containers`); `cache list`/`ls` (= `cache keys`); `group show GROUP`,
  `job show`, `tunnel show TUNNEL`, `recipe show NAME`, `policy add`
  (= `deny`), `secret add` (= `set`); `describe` on `docker inspect`
  and `registry inspect`; `create` on `user add` and `db user add`;
  `copy` on `cp` and `secret cp`; `job stop` (= `kill`);
  `secret passwd` (= `passphrase`); `cluster info TARGET`
  (= `cluster status TARGET`). The envelope's `command` is that of the
  command they run.
- Every list command takes `-n/--limit` (`--limit` only in `cluster`,
  where `-n` is the namespace): `list`, `host/conn/vpn/key/secret/
  recipe/policy/job/tunnel/group list`, `svc/user/cron list`,
  `docker ps/images/stats`, `pkg installed/upgradable`, `net ports`,
  `db user ls`, `db activity`, `db locks`, `queue groups`,
  `cluster history` and `cluster helm ls/history`. Where there was no
  limit the default is 0, all, as before. A list that stops at its limit
  sets `meta.truncated: true` (new, additive), and in text mode one line
  on stderr says `showing N of more; use --limit 0 for all`. On commands
  that run on several servers the limit counts per server.
- `fs ls` counts with `-n/--limit` (default 1000, as before; 0 lists
  everything); `--max` there is gone.
  `job logs` takes `-n/--limit N` for the last lines, and `--tail` works
  on every log reader (`logs`, `svc logs`, `docker logs`,
  `cluster logs`, `job logs`) as another name for `--limit`.

- An unknown short flag gets a did-you-mean: `-n` where a command counts
  with `--limit`, `-it` (komando runs one command; `komando shell` or
  `komando cluster shell` for a shell), `-L`/`-R`/`-D` (port forwarding
  is `komando tunnel start`), `-w` for `--wait`, and otherwise the long
  flags that start with the same letter.
- `fs mkdir -p` (and `--parents`) is accepted and changes nothing:
  `fs mkdir` always makes the missing parents.
- More short flags, each with the meaning it has everywhere else:
  `cluster apply -f FILE`; `-c` for `--container` on `logs` and
  `cluster deploy`; `-a` for `--all` on `cache info`,
  `cluster helm values`, `db activity`, `user list` and `guide`;
  `docker compose -C DIR`; `host add/edit -e KEY=VALUE`. A command that
  changes things gets no `-a` (`fs replace`, `tunnel stop`, `vpn down`,
  `logout` keep `--all` only).
- `komando schema` names where a flag's real default comes from:
  `--timeout`, `--connect-timeout`, `--parallel`, `--host-key-policy` and
  `--max-output` carry `default_from` (`setting:default_timeout` and so
  on), and their help names the setting. Help texts give example values
  as "e.g. 30m", so they are not read as defaults.
- `upload`, `download` and `cp` show the progress of a file of 8 MiB or
  more going to or from one server on stderr, at a person's terminal only.
- A [Secrets](docs/features/secrets.md) page: save, use, check, rename,
  copy and remove secrets, where the key is kept, and what an AI agent
  runs or gets at each step.
- `job start --script FILE` (with `--arg` and `--interpreter`) runs a
  script from this computer as a background job, as `exec --script` does
  in the foreground. A long `exec --script` that times out names it.
- `komando schema` gives each command a `confirm` list (additive): the
  approval tier it always has, then each tier it reaches only sometimes,
  with the flag an AI agent or a script adds (`--allow-dangerous`, `--yes`,
  none for a person-only step) and when. It comes from the same rule table
  as komando's own stops.
- A dry run that could not try a step says so in the new
  `meta.not_simulated` (additive): `db query --dry-run` with a statement
  that commits by itself (MySQL DDL, sqlite VACUUM, CREATE DATABASE ...)
  lists it there; its result already said `skipped`.

### Changed

- The docs are rewritten for beginners: every feature page starts with the
  most common task as a command, shows what komando asks when something
  is left out, and ends with its limits and troubleshooting. The README is
  short, installing (also on Windows) has its own page, and the rules
  komando follows are in `docs/design/principles.md` and the command
  standard. Design notes and reviews left the repository.
- Commands named in hints, help and Next: lines use the words of the
  command they name: `komando test TARGET` (was `test CONN` and `test
  NAME`; komando fills in the name you gave, a VPN's too), `komando
  shell SERVER`, `komando conn rm TARGET`, `komando storage download
  CONN OBJECT`, `komando registry rm CONN IMAGE`, `komando cluster
  history TARGET TYPE/NAME`, `komando user lock web1 USER`, `komando
  policy rm RULE`, `komando queue lag CONN CONSUMER` and others. The
  groups `host`, `conn`, `vpn`, `key`, `secret`, `group`, `job`, `fs`,
  `policy`, `config`, `db user` and `cluster helm` show examples that
  walk look, dry run, change.
- Examples use one set of sample names: servers `web1`, `web2`, `db1`,
  `@web`; databases `prod-db`, `staging-db`; cache `prod-redis`; queue
  `prod-kafka`; storage `backups`; registries `ghcr`, `harbor`;
  clusters `prod-k8s`, `swarm1`; VPN `office`; users `alice`, `app`. A
  conn is never named after its family (`cache`, `events`), and cluster
  objects are written `TYPE/NAME` (`pod/api-7d9f-x2`).
- Help says "conn" for a database, cache, queue, storage, cluster or
  registry komando talks to (`conn kinds`, `conn rename`, `list`, the
  name check of the add questions), never "service" or "resource", which
  mean a systemd unit or a cluster object.
- Every change command's `--help` has a generated `Safety:` line after
  its first paragraph, from the same rule table as `komando schema`'s
  `confirm` (what it asks of a person, an AI agent and a script).
  Person-only commands end their summary with "(person only)". Help text
  is wrapped at 76 columns. Each change command shows a `--dry-run`
  example, and an example with `--yes`, `--allow-dangerous` or
  `--reveal` comes right after its dry run and ends with `# after a
  person's yes`.
- Command summaries (`Short`, the line in every list) follow one shape:
  a verb phrase with no flags, semicolons or approval notes ("needs
  --allow-dangerous" is gone from them; the generated Safety line in the
  help says it). Group summaries name the area and its main jobs in plain
  verbs (`Services on servers: check, start, stop, read logs`).
  Inventory `rm` commands end with "(from komando only)", and `secret
  rm` says the value goes for good. `host list`, `conn test`, `svc logs`
  and the other second spellings say what they do; "Same as `komando
  ...`" moved to the first line of their help.
- `komando --help` starts with Start (`host add`, `conn add`, `import
  ssh-config`, `list`, `test TARGET`, `guide install`), and a new
  Inventory group holds `host`, `conn`, `group`, `import`, `export` and
  `rename`, which Setup no longer crowds. `komando` alone at a terminal
  shows the same groups.
- Usage lines give each argument word one meaning (`komando schema`'s
  `usage` values change; every command takes the same arguments as
  before). SSH keys are `key deploy NAME TARGET` and `key revoke NAME
  TARGET`; a storage object is `OBJECT` and a setting `SETTING`, so `KEY`
  is only a cache key; `queue lag CONN CONSUMER`; the `fs` commands that
  take one server and `shell` say `SERVER`; `login [SERVER]`, `logout
  [SERVER...]`, `net check TARGET ADDRESS:PORT...`, `net dns TARGET
  DOMAIN`; accounts are `USER` (`user add TARGET USER`, `db user add CONN
  USER`); `job ... JOB`, `tunnel stop [TUNNEL...]`, `cron set/rm TARGET
  NAME`, `policy rm RULE`; cluster objects are `TYPE/NAME` (`TYPE NAME`
  still works); what runs after `--` is `-- COMMAND...` or `-- ARGS...`;
  a required flag shows with its value (`db restore CONN --from FILE`,
  `cron set ... --schedule SCHEDULE`, `ssh-gate line PUBLIC_KEY --name
  NAME`, `db user add/passwd ... --password-ref REF`, `tunnel start
  TARGET (-L SPEC | -R SPEC | -D SPEC)`); `host add NAME
  [[USER@]ADDRESS[:PORT]]`, `host/conn/vpn edit` and `rm TARGET...`,
  `registry inspect/rm CONN IMAGE`, `cert check TARGET|URL...`.
- A person asked for a TARGET reads which kinds it takes (`Target
  (servers)`, `Target (clusters)`, `Target (servers or file storage)`),
  and the picker and Tab offer only those. `fs cat` and the other
  one-server commands pick one server.
- More error hints name the komando command to run: `AMBIGUOUS_MATCH`
  (`komando fs cat`), `BUILTIN_RULE` (`komando policy list`),
  `CACHE_AUTH` and `DB_CONNECT` (`komando conn show`),
  `CONNECTION_REFUSED` (`komando host show`, now in backticks),
  `DOCTOR_FAILED`, `KEY_UNREADABLE`, `NO_MATCHING_TARGETS`,
  `PORT_IN_USE`, `RECIPE_EXISTS`, `UNKNOWN_SETTING`, `VPN_IN_USE` and
  `STORE_NEWER` (`komando update`).
- An unknown command word suggests at most two names, within one typo
  for a word of four letters or fewer and two for a longer one: `komando
  ps` no longer suggests cp, db, fs, pkg and vpn. The hint names a
  command only when there is one suggestion.
- Commands in hints use the words of the command they name, and komando
  fills them in: drivers say `komando test CONN` (was `komando conn
  test NAME`), and `komando login SERVER`, `komando shell SERVER`,
  `komando fs stat SERVER ~/.ssh` and `komando net check TARGET
  ADDRESS:443` replace HOST. The target the command was given now fills
  SERVER (a server) and NAME (in a command of its own noun, such as
  `komando conn edit NAME`) as well as TARGET and CONN.
- Every safety stop a flag lifts is built by one helper, so its hint
  reads the same wherever it comes from, results per server included
  (`check with --dry-run, ask the user; once they agree, run it again
  with --yes`). `komando schema`'s `error_codes` shows that hint for
  `POLICY_BLOCKED`, `PROTECTED_*`, `SAFETY_SETTING`,
  `SECRET_DESTINATION`, `OPEN_BIND` and `CONFIRM_REQUIRED`. The
  `PROTECTED_HOST` message says "server" (was "host"). Advice a hint
  carried (log in as another user first, trusting a kubeconfig program)
  is in the message now. "re-run with" reads "run it again with".
- Error hints say only the next step. What happened ("nothing was
  changed", "nothing was renamed", "the file was not changed") moved to
  the end of `error.message`, and every retry reads "run it again"
  (was "try again", "re-run", "run the command again"). `RESTORE_FAILED`
  says what the database holds per engine (PostgreSQL: nothing changed;
  MySQL: the statements before the line stay) and its hint is the
  `komando db restore` line to run again. A person's no (`DECLINED`) and
  Ctrl-C (`CANCELLED`) hints say to run it again. Codes and exits are
  unchanged.
- A name komando does not find is worded one way in `error.message`:
  `no server named "web9"`, `no topic named "orders"`, `no cache key
  named "x"` (was `host "web9" not found`, `topic orders does not
  exist` and others). The word is the one people read (server, SSH key,
  VPN), never `host`. `error.message` is free text; codes are unchanged.
- Every error code is written out in the source: `HOST_EXISTS`,
  `CONN_EXISTS` and `VPN_EXISTS` (and the not-found codes of `host`,
  `conn`, `vpn`, `job`, `key`, `recipe`, `secret` and `tunnel`) were
  built from the kind and missing from `komando schema`'s
  `error_codes`; they are listed now. Codes and exits are unchanged.
- Every safety stop that a flag lifts now has one hint wording, naming
  every flag the real run needs. An AI agent reads `check with --dry-run,
  ask the user; once they agree, run it again with --yes (komando then asks
  them in a window on their screen)`; a script reads `check with --dry-run,
  then run it again with --allow-dangerous:` followed by its own command
  line with the flag filled in (the flag goes before `--`). In a dry
  run, `meta.would_be_blocked.hint` says to run it again without
  `--dry-run`. Codes, messages and exit codes are unchanged; a few
  messages gained the advice their hint carried (a credential plugin, a
  proxy command, an open tunnel address, trusting a kubeconfig program).
- `storage link` and `cluster forward` are `kind: change` in `komando
  schema` (were `read`): they hand out access and already stopped on a
  protected target. An ssh-gate key added with `--read-only` is refused
  them (`SSH_GATE_READ_ONLY`, as before); a full key still runs them. At a
  terminal a filled-in one asks `Run it?` like any change.
- **Replacing a pinned host key is for a person at a terminal only.**
  `komando host trust NAME --reset` shows the old and new key and asks
  once (one question for a group, with "(protected)" when it is). An AI
  agent or a script gets `NEEDS_PERSON` (exit 6; was `SAFETY_SETTING`,
  which `--yes` lifted), before anything is fetched when a key is pinned,
  and no flag lifts it; the hint names the command for a person to run.
  A server with no pin yet is pinned as before.
- At a terminal, `registry prune` asks you to type the repository whose
  old images go (`Type the name shop/api`), not the conn's name.
- **`secret rm`, `key rm --delete-file` (a key komando made) and every
  `fs rm` now need `--allow-dangerous`** from an AI agent or a script:
  what they delete has no copy. Without it they stop with
  `POLICY_BLOCKED` (exit 6); `--dry-run` shows what would go and lists
  the flag in `meta.would_need`. At a terminal a person types the name
  of what goes instead. `fs rm` on a protected server stops with
  `POLICY_BLOCKED` first now (was `PROTECTED_HOST`), and its hint names
  `--yes` as well. `cron rm` and `pkg rm` (not an essential package) need
  no flag, as before.
- A command komando filled in at a terminal asks `Run it?` and then, for
  a step that cannot be undone, the typed name once, in the command
  itself; before, a prompted `cache rm` or `cluster rm` asked for a name
  twice (and two different ones). `cron rm`, `pkg rm` (not an essential
  package) and `db kill` ask for the name of what goes instead of `Run
  it?`; they still need no flag from an agent or a script.
- At a terminal, a step that cannot be undone asks you to type the name
  of what goes (the key, file, secret, topic, image or user), or how many
  when several go (`Type 37 (objects under daily/ in backups) to
  continue`), or the server's or conn's name for a whole-target step;
  never the word yes. On a protected target that one question covers the
  protection too, so komando no longer asks a [y/N] after it. A policy hit
  on a `--proxy-command` or a cluster login program asks for the name
  instead of [y/N]. The questions use three forms: `NAME (protected): ...
  Continue? [y/N]`, `Dangerous: ...` with the typed name, and `This turns
  off a komando safety check: ... Continue? [y/N]`.
- A destructive step on a protected target: the POLICY_BLOCKED hint now
  names both flags (`--allow-dangerous and --yes`), and a dry run lists
  every flag the real run needs in the new `meta.would_need`
  (`["--allow-dangerous","--yes"]`); before, a dry run stopped looking at
  the first stop.
- A person who answers no when komando asks before running a filled-in
  command (`Run it?`, the typed name) gets exit 6, like a no at any safety
  question, with the new code `DECLINED` and `Cancelled. Nothing was
  changed.` (was `CANCELLED`, exit 1). Ctrl-C there stays `CANCELLED`,
  exit 1, and now says `Stopped.`. AI agents and scripts are never asked,
  so nothing changes for them.
- `aws`, `gcp` and `azure` are reserved names for conns and VPNs too, as
  for servers and as `all` is: `conn add`, `vpn add`, `rename` and
  `import` refuse them (usage error, exit 2). An older entry with such a
  name keeps working; `komando login aws` stays the cloud login and notes
  on stderr (and in `meta.warnings`) how to rename it, and `doctor` warns.
- `komando update NAME` with the name of a server or conn (or a selector
  like `@web`) is a usage error (exit 2) whose hint is
  `komando pkg upgrade NAME`; before, it was taken as a version to
  install. A version (`update v0.6.0`) works as before.
- **Security updates are installed with `komando pkg upgrade TARGET
  --security`** (with `--keep-going` and `--refresh`): the same rollout
  as before, one server at a time with a check before and after, the
  same stops, and `pkg.upgrade` in the envelope and the audit log (was
  `pkg.security`). `pkg security` now only looks; `pkg security --apply`
  is gone.
- `vpn add/edit --proxy-address` is the address of a SOCKS or HTTP proxy
  VPN (was `--address`, which on `host add` is the server's address), and
  `policy check --conn-kind KIND` rates a statement for a conn kind (was
  `--for`, while `--kind` elsewhere is a list). The old names are gone.
- `recipe add --needs-sudo` marks a saved recipe as one that runs with
  sudo (was `--sudo`, which elsewhere runs the command itself with sudo),
  and `cron` reads root's crontab with `--user root` (`--sudo`/`-s` there
  is gone). The old flags are gone.
- `db dump` and `db restore` name the server that runs pg_dump,
  mysqldump or pg_restore with `--run-on HOST` (was `--on`, which on
  `db grant` names what the privileges are on). `--on` on dump and
  restore is gone.
- `komando rename` switches read as switches: `--starts-with` (was
  `--prefix`, which elsewhere takes a value), `--in-notes` (was
  `--notes`) and `--in-labels` (was `--labels`). The old names are gone.
- `host edit`, `conn edit` and `vpn edit` show `--add-group` and
  `--add-tag` in help; `--group/-g` and `--tag/-t` still work there, for
  good, and are no longer listed.
- `docker logs` no longer shows `--priority` (a container log has none)
  and `svc logs` no longer shows `--timestamps` (the journal always has
  times). Neither command takes that flag any more.
- `queue peek --idle 10s` is how long a Kafka peek waits with no new
  message (was `--wait`, which elsewhere means "wait for the result").
  `--wait` is gone.
- `cluster rollback` takes the revision as `--revision N` (kubectl's
  `--to-revision` works too, for good). `--to` is gone.
- `--from` now always means a file on this computer (`db restore`,
  `fs write`, `queue send`). The MySQL account host is `--from-host` on
  `db grant`, `db revoke`, `db user show/add/passwd/rm`, and the backup
  copy `fs restore` puts back is `--copy PATH`. The old `--from` there is
  gone.
- The top-level `komando forward` (another name for `tunnel`, easy to
  mix up with `cluster forward`) is gone: use `komando tunnel` (or `pf`).
- `db user show CONN USER` shows what a database user may do (was
  `db grants`, one letter from `db grant`, which is gone); the envelope's
  `command` is `db.user.show` (was `db.grants`).
- **`list` is the one listing verb**: `cluster list`, `cluster helm list`,
  `db user list`, `fs list`, `queue list`, `registry list` and
  `storage list` are the names in help, hints and docs. `ls` keeps
  working on every list command for good. The envelope's `command` is
  `fs.list` and so on (was `fs.ls`, `cluster.ls`, `cluster.helm.ls`,
  `db.user.ls`, `queue.ls`, `registry.ls`, `storage.ls`).
- `secret show NAME` is the name for checking a secret (it never prints
  the value to an agent); `secret get` keeps working for good. The
  envelope's `command` is `secret.show` (was `secret.get`), and an
  agent's output is masked as before.
- **Renaming an item is `rename`**: `host rename`, `conn rename`,
  `vpn rename`, `key rename`, `secret rename` and `group rename OLD NEW`.
  `mv` keeps working there for good and prints nothing extra. The
  envelope's `command` is `host.rename` and so on (was `host.mv`,
  `conn.mv`, `vpn.mv`, `key.mv`, `secret.mv`, `group.mv`). `fs mv` is
  unchanged.
- `cache get --limit` is listed as `int` in `komando schema` (was
  `int64`); the values it takes are the same.
- `storage rm --prefix` names its safety cap `--max-remove` (default
  1000), so it is not taken for a list's `--limit`. `--limit` and `-n`
  there are gone.
  The `TOO_MANY` message and hint name `--max-remove`.
- **In `cluster` commands, `-n` is now `--namespace`, as in kubectl**, on
  all 20 commands that take a namespace. `cluster events`, `logs` and
  `ls` keep `--limit`, now without a short form. A number after `-n`
  there (`-n 50`, the old count) is refused (exit 2) with the hint
  "`--limit 50`, or `--namespace=50` for a namespace named 50", so an
  old command line never reads 50 as a namespace.
- **`--env` (host add/edit), `--label` and `--option` take one KEY=VALUE
  each time and no longer split on commas.** Repeat the flag for more:
  `--label team=ops --label env=prod`. A value keeps its commas, and
  `--option a=on,b=x` (two pairs in one) is now a usage error (exit 2)
  that shows the repeated form, never one option. `komando schema` lists
  these flags as `stringArray`.
- `queue peek/send --partition` and `queue create --partitions/--replicas`
  no longer show `-1` as their default: their help says "default: the
  broker's", and `komando schema` lists no default for them. Leaving them
  out means the broker decides; `-1` is a usage error.
- Every size flag reads sizes the same way: `--max-output`, and
  `--max-bytes` on `fs cat`, `storage cat`, `job logs`, `db query` and
  `db explain`, take bytes or `256KiB`, `10MB`, `1GB` (KB = KiB = 1024).
  `--max-output 256KiB` was refused before. `komando schema` lists them
  with type `bytes`.
- Every flag that takes a time (`--timeout`, `--connect-timeout`,
  `--wait`, `--interval`, `--expires`, `--ttl`, `--warn`, `--older-than`)
  reads it the same way: `30s`, `10m`, `2h` or `7d`, and `0`. Days now
  work everywhere, a time below 0 is refused while the flags are read, and
  `komando schema` lists these flags with type `duration` and short
  defaults (`10m`, not `10m0s`). `svc restart --wait 10` and `reboot
  --wait 600` need a unit now (`10s`, `600s`).
- One rule table now says what a command needs before it runs; the
  stops stay in the commands, and a test checks each recorded stop
  against the table. At a terminal, a command komando asked you to fill in asks you to type the
  target's name for every change that stops an AI agent as dangerous:
  `reboot`, `svc stop` of sshd, `sync --delete` and `db kill` now ask
  for the name instead of `Run it?`. What AI agents and scripts get is
  unchanged.
- The test that records what AI agents and scripts get now also records
  every safety stop komando can show without a server (50 command lines:
  dangerous commands, protected servers and conns, safety settings,
  write flags, a large group and person-only commands), so a later change
  cannot quietly drop one.
- At a terminal, `group rm` now ends with the way back:
  `Next: komando group add GROUP TARGET...`. Deleting a group of more than
  3 members still needs `--yes` from an AI agent or a script.
- **Commands that hand words to another program now need `--` before
  them**: `exec`, `job start`, `docker exec`, `docker compose`,
  `docker raw`, `cluster exec`, `cluster shell`, `cluster run` and
  `cache run`. `komando exec web1 apt-get install -y nginx` read `-y`
  as komando's own `--yes`, and a trailing `--dry-run` was taken by
  komando while the rest ran; such a line is now a usage error (exit 2)
  that runs nothing and shows the form with `--`. komando's flags still
  go anywhere before `--`, and `-c` and `--script` are unchanged.
  `job start TARGET COMMAND` without `--` and `cache run CONN "GET k"`
  are refused too: write `job start TARGET -- COMMAND` and
  `cache run CONN -- "GET k"`.
- A flag synonym (`--tail`, `--to-revision`, `--value`, `-g`/`-t` on
  edit) is a hidden spelling of the same flag, so every safety check (the
  ssh gate's read-only keys included) sees the flag under either name. A
  test checks each spelling. A short alias such as `x` for `exec` prints
  nothing extra.
- Every command now carries an ID (its dotted path, such as
  `fs.list`), and the envelopes, the audit log, personal-data hiding, the
  ssh-gate tables and the other checks keyed by command use it. A test
  lists every ID and checks that every table key is one, so a rename that
  forgets a table fails. Audit records written before keep the ID of
  their time.
- `komando --help` now lists the commands under the same headings as
  `komando` alone: Servers, Data, Platform, Access, Overview and Setup.
- At a person's terminal, many more commands end with a `Next:` line of
  what usually comes next (`svc status` suggests `logs web1 --unit UNIT
  --since 30m`), and `group list GROUP`, `key show`, `job status`, `secret
  get` and `config get` now end with the commands for that item, as
  `host show` does. A conn's list fits its kind (a SQLite database has no
  `db user ls`); a Windows server and a Swarm manager get their own.
- A test now records what AI agents and scripts get from every command
  typed with too few arguments (stdout, stderr and exit code, in JSON and
  text). It guards the move from the menu to typed commands that ask a
  person for what is missing: agents and scripts must see no change.
- Shell completion now offers your databases for `db dump` and
  `db restore`. Questions that pick a saved recipe, a `--via` server or
  VPN, a `--key` or a setting now show a list of the ones you have
  instead of a blank line.
- New: komando's line-by-line questions for a person at a terminal (a
  value by its real name, a numbered list to pick from, `Run it? [y/N,
  d = --dry-run first]`, type a name to confirm). They are only ever
  asked when stdin, stdout and stderr are terminals, no AI agent runs
  komando, CI is not set, TERM is not dumb and the output is text.
- A person at a terminal who types a command with something missing is
  now asked for it instead of getting a usage error: `komando logs` asks
  `TARGET:` with a numbered list of your servers, `komando db query`
  uses your only database and asks `SQL:`, `komando fs replace web1
  /etc/x` asks `--old:` and `--new:`. komando then shows the whole line
  (`$ komando logs web1`) and runs it. A change asks `Run it? [y/N, d =
  --dry-run first]` first; one that deletes for good asks you to type the
  target's name; a protected target asks its usual [y/N] instead. A
  protected server is never picked for you. A command typed in full, and
  everything AI agents and scripts get, stays exactly as before.
- `komando host add`, `conn add`, `vpn add`, `db add`, `cache add`,
  `queue add`, `storage add`, `cluster add` and `registry add` typed alone
  at a terminal now ask their questions line by line in the normal screen
  (which kind, name, address or the parts of the URL, how to log in,
  production), show the commands, ask `Run it?`, and run them. A password
  pasted with the address is never drawn. When the test after an add
  fails, komando says the three commands to change, test again or remove
  it, instead of a menu.
- At a terminal, a `--proxy-command` or a cluster's login program that the
  dangerous-command filter blocks now asks `Blocked by policy: ... Run it
  anyway, this once? [y/N]` (No by default) instead of failing; the other
  dangerous commands still ask you to type the name. A yes you give at the terminal is recorded in
  `komando audit` as `confirm: tty`. Nothing is asked, and no answer
  counts, when CI is set. AI agents get exit 6 as before.
- `komando` alone at your terminal now prints what komando does, by
  group (START, SERVERS, DATA, PLATFORM, ACCESS, OVERVIEW, SETUP), with
  examples, and says how to add your first server when nothing is added
  yet. New help topics: `komando help safety`, `environment`,
  `exit-codes`, `output`. At your terminal, `host show`, `conn show` and
  `vpn show` end with the commands that work on that item, and after a
  command ends well komando may say what usually comes next (`Next:`) and,
  when it asked you for something, the line to type next time. All of
  this goes to stderr, and only at a person's terminal.

- **What to run next is on stderr only.** `next:` lines are gone from
  stdout (`host add`, `conn add`, `vpn add`, `import`, `update`,
  `registry list`; job start's "follow it with:" and policy deny's "try
  it:" lines). A person sees one `Next:` line on stderr, at most three
  commands, filled in: `host add web1` gives `Next: komando test web1 ·
  komando host show web1 · ...`, `job start` the real job IDs. JSON keeps
  `data.next` (and `data.next_steps`) as before. A script that read the
  `next:` line from `-o text` reads `data.next` instead.
- Every add, edit, rename and rm says what comes next: add → `test` and
  `show`, edit → `show` and `test`, rename → `show NEW`, rm → `list`
  (`fs rm` → `fs list`, `docker rm` → `docker ps --all`). `tunnel show`
  and `recipe show` end with the commands for that tunnel or recipe.

- A list with nothing in it says so in one wording on stdout:
  ``no SSH keys yet: `komando key gen NAME` ``, ``no conns yet: `komando
  conn add NAME URL` ``, `no cache keys match "user:*"`, `no audit
  entries match --failed (fewer filters show more)`. `conn list`, `vpn
  list` and `host list` with none of their kind, `docker ps/images`, `fs
  list` of an empty folder, `cluster history` and `cluster helm history`
  printed only a header or `(none)` before. JSON still returns an empty
  array.

- Text tables read one way: a yes-or-no column says `yes` or `-` (`vpn
  status` UP, `net check` OPEN, `recipe list` READ ONLY, `user list`
  ADMIN GROUP and LOCKED, where `?` is unknown, `rename` PROTECTED,
  RabbitMQ consumers ACTIVE; they said `yes`/`no`); a time carries its
  zone (`2026-11-07 14:30 WIB` in `audit`, `fs list`, `storage list` and
  `registry prune`, where storage times were UTC shown without one); an
  age is `3h` (`vpn status` SINCE); headers are words with spaces (`USED
  BY` in `key list` and `secret list`). A script that greps `-o text`
  for `no` in these columns reads `-o json` instead, which is unchanged.

- Change commands say what they did in words with `-o text`, never raw
  JSON keys: `host add/edit`, `conn add/edit`, `key gen/add` and `secret
  set` list each field as words (`password ref: secret:web1-pass`, was
  `password_ref`) and each warning as `warning: ...`; `secret rename/cp`
  (`renamed secret s1 to s2`), `secret rm`, `tunnel stop`, `host trust`
  (`would fetch the host key of web1 ... and remove 1 pinned key`) have
  a line of their own. JSON is unchanged.

- The skill, `komando guide` and AGENTS.md use each command's primary
  name (`secret show`, `host rename`, `fs list`, `storage list`, `pkg
  upgrade --security`, `db dump --run-on`, `rename --starts-with`) and
  teach the `--` before the words for another program on every command
  that takes them. `komando doctor` says when an AI agent's skill is from
  another komando version; run `komando guide install` again.
- komando's own lines on stderr start with a capital or a fixed label:
  `Hint:`, `Warning:`, `Note:`, `Dry run:`, `Skipped`, `Nothing to show`
  (were lower case). A stop reads `Stopped: <what>; nothing was changed`,
  every cut list or output says `Note: showing the first N; ...`, and at
  a terminal errors, hints, warnings and notes wrap at 80 columns without
  breaking a backticked command. An AI agent and a pipe still get each on
  one line.
- Ctrl-C reads the same everywhere: `Stopped. Nothing was run.` at a
  question, `Stopped (Ctrl-C) before the end; what already ran stays as it
  is` while a command runs, and `Stopped (Ctrl-C); the login was not kept`
  in `komando login`. A no at `doctor --accept-old-copy` says what stayed in the message and the command to
  run again in the hint (the hint said "nothing was changed in ...").
- Status words in `-o text` are lower case: `ok, exit 0`, `failed: exit 3`,
  `failed: timed out`, `failed: <why>` (were `ok exit=0`, `FAILED ...`),
  `audit log broken at line N`, and a failed server's block in a
  several-server result ends with `Error: <what> (code CODE)` and `Hint:`
  (was `error [CODE]:` and `hint:`).
- The typed question for a step that cannot be undone starts `This <what it
  does>.` (was `Dangerous: <what>.`), and every rule reason reads after
  "This": `deletes / or the home folder recursively` (was `recursive
  delete of / or home`), `starts a fork bomb ...`, `changes the owner of
  / recursively`, `removes every row (DELETE without WHERE)`, `restores
  a backup, which can overwrite existing data`, `matches your deny rule
  ...` (was `matches custom deny pattern ...`). These are also the
  `reason` values of `komando policy list` and part of `POLICY_BLOCKED`
  messages; rule IDs are unchanged.
- Error messages and hints say what is true about the input, never blame:
  `"x y" cannot be a server name`, `the port "0" in the conn URL is not a
  number from 1 to 65535`, `komando cannot read the conn URL ...`, `the
  kafka tls option takes true or skip-verify, not "yes"` (were `invalid
  ...`, `bad ...`, `... must be ...`). "unknown" appears only with the
  known values (`db grant --privileges` lists them). Hints use "for
  example" (not "e.g."), "server" and "conn" (not "host" or "service"),
  "your list" (not "inventory"), and plain words before JSON paths and
  stream names: `each server's result has its exit code and error output
  (data.results in -o json)`, `read the error output (stderr) ...`.
  Flag errors say what a flag takes (`--limit takes 1 or more`, was
  `--limit must be 1 or more`).
- The questions komando asks for a missing argument say "conn" for a
  database, cache or other conn (`To which server or conn?`, `No conns
  yet: ...`) and "like" for an example (`Name, like web1:`, was `Name,
  e.g. web1:`).
- Help says "your list" for the servers, conns and VPNs komando knows
  (`host add`, `host rm`, `doctor`, the target words in `komando schema`),
  and flag help gives examples with "like" or "for example", never
  "e.g.".
- `komando doctor` names each check in words (`komando folder`, `audit
  log`, `servers`, `SSH keys`, `AI agent skill`, `VPN office needs
  openconnect`) and, at a terminal, wraps a long detail at 80 columns (a
  pipe or a script gets each check on one line). `-o json` keeps
  the check names (`state`, `audit_log`, ...).

### Removed

- The old command names `forward` (now `tunnel`), `script` (`exec
  --script`), `prompt` (`status --short`), `host import` (`import
  ssh-config` or `import komando`), `host export` (`export`) and `db
  grants` (`db user show`). komando is used internally only, so a renamed
  command no longer keeps its old name; each is now an unknown command.
- The retired flags: `db dump/restore --on`, `--from` on `db user`, `db
  grant` and `db revoke`, `fs list --max`, `fs restore --from`, `storage
  rm --limit` and `-n`, `vpn add/edit --address`, `rename --prefix`,
  `--notes` and `--labels`, `recipe add --sudo`, `cron --sudo`/`-s`,
  `queue peek --wait`, `cluster rollback --to`, `policy check --for`,
  `db query --csv`/`--tsv`, `key gen --overwrite`, `docker logs
  --priority` and `svc logs --timestamps`. Each is an unknown flag now.
- `pkg security --apply` and `--keep-going`: `pkg upgrade TARGET
  --security` installs the security updates and audits as `pkg.upgrade`.
  A bare number of seconds for `svc` and `reboot --wait`, and `-1` for
  queue `--partition`, `--partitions` and `--replicas`.
- `recipe run` of a built-in recipe removed in 0.12 (`ports`, `dns`,
  `failed-units` ...) no longer names the command that replaced it; it is
  `RECIPE_NOT_FOUND` like any unknown recipe. Typing `ops`, `snippet`,
  `snippets`, `diag` or `policy allow` no longer suggests the command
  that took the name; `inspect` and `systemd` still suggest `facts` and
  `svc`.
- `import komando` reads only the export file (`komando-export/1`, or the
  envelope `komando export` prints); a plain list of hosts or the
  `{"hosts": [...]}` that `host export` printed before 0.12 is refused.
- Command IDs that kept a renamed command's old path: `host.mv`,
  `conn.mv`, `vpn.mv`, `key.mv`, `secret.mv`, `group.mv`, `secret.get`,
  `cluster.ls`, `cluster.helm.ls`, `db.user.ls`, `fs.ls`, `queue.ls`,
  `registry.ls`, `storage.ls` and `db.grants` are now `host.rename` ...
  `secret.show`, `cluster.list` ... `storage.list` and `db.user.show`, the
  command's path.
- Answers kept in an old shape beside the new one: under `--dry-run`,
  `host rm`, `conn rm` and `key rm` print only `would_remove` (no longer
  `removed` too); `vpn rm` always lists the VPNs (one VPN was a string);
  `host trust NAME` answers with `data.results` and `data.summary`, as
  for several servers (one server was a flat object).
- Homes from before 0.12 are no longer read: `komando seal` and `seal
  --undo`, the `NEEDS_SEAL` and `SEAL_UNFINISHED` codes, and the readers
  of `state.json`, a plain `runtime.json`, `vault.json` (with `vault.key`,
  a keychain key or a passphrase, and the old scrypt cost), `known_hosts`,
  `keys/` and a plain Tailscale `tailscaled.state` are gone (every
  internal home has `store.db`). A home without `store.db` starts empty,
  as a new install does; one that had a store (`store.key`,
  `runtime.pids` or the keychain's change count) and lost `store.db`
  still stops with `STATE_CORRUPT`, and the hint says to put `store.db`
  back from a backup. `doctor` no longer warns about old files beside
  `store.db`.
- `meta.deprecated` and the code behind it: nothing uses an old spelling
  now, so no command sets it. `komando schema` no longer resolves old
  names (an alias, a command ID and a hidden synonym still resolve), and
  `komando doctor` no longer lists the old spellings a stale AI agent
  skill teaches (it still says the skill is from another version).
- The menu that `komando` alone opened at a terminal, its task lists and
  the full-screen forms and review screen (owner decision 2026-11-12:
  person mode is commands). Everything it did is a command: `komando`
  alone shows them by group, `host show` lists the commands for a server,
  and a command typed with something missing asks for it. Running now is
  `komando status`, History and undo is `komando audit`, Check everything
  is `komando test all` and `komando doctor`.

### Fixed
- `komando schema` (`confirm`), the commands' Safety line and the tier
  table in docs/features/safety.md now name every stop an AI agent meets:
  `host ssh-command` and `secret keychain` (moving the key in) are for a
  person only (`NEEDS_PERSON`); `--yes` (`SAFETY_SETTING`) for an agent's
  `--proxy-command` on `host add` and `host edit`, a server with a proxy
  command in `import`, a kubeconfig context whose login runs a program or
  sends a file (`import kubeconfig`), `recipe add --overwrite --read-only`
  on a recipe that was not read-only, a first host key pin under strict
  host keys (`host trust`) and `guide uninstall`. The stops are unchanged;
  an agent that planned from `confirm` met them unannounced.
- `import komando` and `import csv` typed at a terminal without FILE ask
  for it (they have no usual file); before, the run stopped with "give the
  file to import".
- SQL Server: a certificate with a negative serial number, which SQL
  Server makes for itself, failed with `x509: negative serial number`.
  komando now parses it (`x509negativeserial=1`); the chain and the host
  name are still checked.
- On Windows, komando's folder (`KOMANDO_HOME`) gets an access list of its own when komando makes it, as does every folder above it that komando has to make: only you and SYSTEM may open it and everything inside. A folder made under `C:\` used to let every user of the computer read it, since file modes do nothing on Windows. `komando doctor` now reads the access lists there and names any file others may open, with the `icacls` commands that fix it (they set the folder's access list whole, so no entry for another account stays).
- On Windows, komando knew no running VPN session, tunnel or `komando login` as its own: it asked `ps` which program a process runs, and Windows has no `ps`. It now asks Windows, so `vpn status`, `tunnel list` and `status` see them and `vpn down` stops them.
- On Windows, `login aws` and a VPN's web sign-in open your browser (they printed the address only), and a VPN sign-in that komando watches finds Chrome, Edge or Brave where Windows installs them.
- On Windows, a server's `--proxy-command` runs in cmd.exe; it called `/bin/sh`, which Windows does not have. `%h`, `%r` and `%n` go in bare or in double quotes, and a server whose address, user or name holds `%`, `"` or a line break stops with `PROXY_FAILED` instead of running.
- On Windows, a server with no user logs in as you (`USERNAME`; komando read only `USER`, which Windows does not set), the audit log names you as the actor, and its `os_user` is your account instead of `uid -1`.
- A SQLite conn takes a Windows path: `sqlite://C:\data\app.db` (and `sqlite:///C:/data/app.db` on Windows). `C:` used to be read as a server name: the URL was refused, or `sqlite://C:/data/app.db` opened `/data/app.db`.
- In a Windows console, the red PROTECTED mark and a question that hides a pasted password show as meant: komando turns on the console's escape sequences while it runs (they showed as text like `←[1;31m`). A console too old for them gets no colour, and the hidden line is redrawn without them.
- An ssh-gate key gets the same answer for `cluster info`, `group show`, `tunnel show` and `recipe show` as for the command each names (`cluster status`, `group list`, `tunnel list`, `recipe list`); they were refused as komando's own plumbing.
- The approval hint a script or a person gets (`check with --dry-run, then run it again with --allow-dangerous: ...`) repeats the command line only when it holds no value that may be a secret: words after `--`, free text such as SQL, a value the mask hides, or the value of a flag such as `--content` or `--password`. Those get the same sentence without the line, so a password typed for a server command no longer lands in `error.hint` or a CI log.
- When komando fills in `cron rm`, `pkg rm` or `db kill` for a person, the name to type counts only what goes: written as an alias (`cron remove`), a plural (`crons rm`) or after `-o text`, the command's own words were counted too ("Type 3" for one task).
- The hidden synonyms `cluster info`, `group show`, `tunnel show` and `recipe show` get every check of the command they name: an AI agent with `KOMANDO_HOME` set to another folder needs a person's yes (`SAFETY_SETTING`), and a command that writes the audit log stops when it cannot (`AUDIT_UNAVAILABLE`). They used to skip both, like komando's own background commands.
- An s3, gcs or azblob conn with `?insecure=1` now needs a person's yes when an AI agent adds it, like the other kinds: an AWS session token would travel in clear.
- On a terminal without Unicode, a result's text (a file, a row, a log line) is no longer rewritten in ASCII; only komando's own lines are.

- `vpn status` could show a SOCKS, proxy or system VPN as down when it
  answered: the row was written over after the check filled it in.
- `queue purge` and `queue rm` name what they would delete: the person's
  "Dangerous:" prompt, the approval window and the agent's `POLICY_BLOCKED`
  message now say `deletes every message in orders-retry`, not only "a
  topic, queue or stream" on the conn.
- `queue ls` shows at most `--limit` (`-n`, default 1000) topics, queues or
  streams, the first by name, and marks a longer list `"truncated": true`
  with a hint to narrow it. On SQS and Kafka it no longer reads every
  queue's counts first, so a big account answers within the time limit.
- `queue peek --idle` on RabbitMQ, NATS, SQS or Pub/Sub is refused
  (`NOT_SUPPORTED`) instead of being ignored: only a Kafka peek waits.
- `queue peek` on a RabbitMQ quorum queue takes no more messages once one
  is near its delivery limit, so a single peek no longer counts down the
  deliveries of every message behind it.
- `komando queue --help` shows examples of the usual journey.
- `komando status` and the restart list after `secret passwd` no longer
  count a tunnel whose process id now belongs to another program (after a
  crash or a restart) as running.
- `komando db ls`, `cache show NAME`, `queue edit NAME`, `storage test NAME`
  and the like now say which shared command does it (`komando list
  kind:db`, `komando conn show`, `komando conn edit`, `komando test`,
  `komando conn rm`, `komando conn mv`) instead of only "unknown command".
- A blocked command given a selector (`host rm @prod`, `tag:edge`) now
  records the servers and conns it picked in the audit log instead of `-`,
  so `komando audit --failed --target web2` finds it.
- The `VAULT_KEY` hint for a server's password reference, and the
  `NO_PASSPHRASE` entry in the error catalog, named the old vault.key file;
  they now say store.key, where the sealed store keeps the key.
- `conn add` and `conn edit` refuse an `s3://`, `gs://` or `azblob://` conn
  whose `http://` endpoint crosses the network (`INSECURE_PROTOCOL`), as
  they already did for `sqs://` and `pubsub://`: the files and the AWS
  session token would travel unencrypted. Use https, `--via HOST`, or add
  `?insecure=1`; an endpoint on this computer is fine. `komando doctor`
  now flags such gs:// and azblob:// conns too.
- `secret set` and `queue send` read at most 1 MiB from stdin and stop
  with a clear `USAGE` error beyond it, so a wrong pipe cannot fill memory.
  `fs write` from stdin is not capped.
- A second Ctrl-C now ends komando at once when the clean stop after the
  first one hangs; before, every later Ctrl-C was ignored.
- Secret masking for AI agents no longer hides words in komando's own
  messages: "Would re-encrypt 3 secrets: the vault's key" and
  "KOMANDO_KEYCHAIN=off: ..." now read whole. Real values after `secrets:`
  or `NAME=` are still hidden.
- Text output on a terminal that cannot show Unicode (`TERM=dumb`, or a
  locale such as `LANG=C` that is not UTF-8) now writes komando's marks in
  ASCII (`+` for ✓, `*` for ●, `->` for →) instead of broken characters.
- `job rm --kill` on a protected server asks first (`PROTECTED_HOST` for
  an agent), as `job kill` does; it stopped the job without asking. The
  stop is in the audit log, and a job it could not stop (started with
  `--sudo`) keeps its record and says `komando job kill ID --sudo`.
- `fs chmod` works on servers with BSD `chmod` (FreeBSD, macOS): the
  `--` came after the mode, which BSD reads as a file name. `fs mkdir`
  and `fs chmod` now say what they did (`made: PATH`, `mode 640: PATH`)
  instead of printing nothing on one server, and `fs mv` into `DIR/` no
  longer prints a double slash.
- `policy deny` says the new rule's id and the commands that follow:
  `komando policy check 'COMMAND'` to try it and `komando policy rm ID` to
  undo it. Its JSON gains `id` and `next`.
- `fs` commands refused with `PERMISSION_DENIED` give the same command
  line with `--sudo` added as their hint (it said only "retry with
  --sudo"). With `--sudo` already given, the hint no longer suggests it.
- `exec` that times out, or loses its connection, now gives the exact
  `komando job start TARGET ... -- 'COMMAND'` line in its hint, with the
  same `--sudo`, `--dir` and `--env`, instead of "use `komando job start`".
- `job start` on several servers prints `komando job wait ID ID ...` with
  the real IDs (it printed `<id>`), and so does `next` in its JSON. A
  `job wait` for several jobs that are still running says
  `komando job wait ID ...` to wait again. It pointed at `data.results`,
  which job results do not have, and in text it suggested `job start`.
  A lost job's hint gives the exact `job start` line to run it again.
- `ssh-gate`: a key that may change things can now run `fs restore`, the
  undo of `fs replace --backup` and `fs write --backup`, on a server.
  It was refused as if it changed komando's own setup.
- Ctrl-C now stops `upload`, `download`, `cp` and `sync` (servers, and
  SFTP, FTP and SMB storage conns). komando caught the signal and went on
  copying to the last byte; a big upload ran for 20 s after Ctrl-C, and
  `sync` had to be killed. The copy now stops within a moment with
  `CANCELLED` (exit 1), and the file being copied is not left behind.
- A folder upload (`upload -r`, `cp -r`) writes each file under a
  temporary name and moves it into place, as `sync` does, so an
  interrupted upload no longer leaves a file on the server cut short.
- A download refused with `FILE_EXISTS` no longer prints
  "downloaded 1 file (0 B)" above the error, and its JSON result no longer
  counts the file.
- `upload -r`, `cp -r` and `sync` copy a folder given as a symbolic link
  (`./current -> releases/42`) as the folder it names. They sent nothing
  and still reported success ("skipped 1 file: .").

- Redis Cluster: `cache rm` with keys in different hash slots failed with
  `CROSSSLOT`; it now deletes them one by one. `cache run -- DBSIZE`
  counted one master only; it now adds up every master. `SCAN`,
  `RANDOMKEY`, `KEYS`, `FLUSHALL`, `FLUSHDB` and `SWAPDB`, which would reach
  one master only, stop with `NOT_SUPPORTED` before any approval is asked,
  and a `CROSSSLOT` error says what to do.
- `komando cache` (the bare group) shows examples of the usual journey;
  its questions for a person name commands (`komando cache add`,
  `--dry-run`) instead of menu rows. The caches page shows `cache add`, what
  happens when an argument is left out, how to test, change, rename and
  remove a cache, and how to save a Redis snapshot.
- `policy check --conn-kind memcached` rates the words memcached reads, like
  `cache run`: a line with a newline or other control character is
  dangerous (new rule `memcached-line`), and `mg "key T30"` is a write.
- `cache keys --limit 0` listed no keys yet said more matched, and
  `cache get --limit 0` (or a negative limit) quietly showed 100 items;
  both now stop with `USAGE` before connecting.
- `cache run` on Redis: more commands that change a cluster or Sentinel
  setup (`CLUSTER MEET`, `ADDSLOTS`, `FLUSHSLOTS`, `REPLICATE`, `SENTINEL
  SET`, `FAILOVER`, `REMOVE`, `CONFIG SET` ...) and that delete keys
  another way (`FT.DROPINDEX ... DD`, `FT.DROP`, `SET`/`GETEX` with an
  `EXAT`/`PXAT` already past) now need `--allow-dangerous` as well as
  `--write`. Read-only `CLUSTER REPLICAS`, `CLUSTER LINKS`, `SENTINEL
  MASTERS`, `SENTINEL GET-MASTER-ADDR-BY-NAME` and `SENTINEL CONFIG GET`
  no longer need `--write`.
- `cache run` on memcached: `stats reset` (clears the counters) and
  `stats detail on|off` (switches per-prefix counting on the server) now
  need `--write`; they were taken as reads. `stats detail dump` still reads.
- Security: `cache run` on memcached now rates the words memcached will
  read. An argument holding a newline (`get "a\r\nflush_all"`) used to
  pass as a read and run `flush_all` without `--write` or
  `--allow-dangerous`; such a line now stops with `USAGE` before anything
  is sent. Arguments are split at spaces as memcached does (`mg "key T30"`
  is a touch, so it needs `--write`), the command word is sent in lower
  case (memcached ignores `GET`), and `watch`, which never returns, stops
  with `NOT_SUPPORTED`.
- `import kubeconfig` notes a context that skips the API server's
  certificate check (`insecure-skip-tls-verify` without a CA), and a
  kubeconfig with both a CA and `insecure-skip-tls-verify` now checks the
  server against the CA instead of checking nothing.
- `cluster rm` and `cluster scale ... 0` at a person's terminal ask to
  type the object's name (`Type the name web to continue`). Before,
  Kubernetes asked for the cluster's name and Swarm for "yes", so the
  answer did not say what would go. Scripts and agents are unchanged
  (`--allow-dangerous`).
- Cluster commands refuse `.` and `..` as an object or namespace name
  before anything is sent (`K8S_INVALID`): as a path segment, `cluster rm
  prod pod ..` named another object than the one typed.
- A cluster whose kubeconfig logs in with a program that is not installed
  (`kubelogin`, `oidc-login` ...) now stops with `TOOL_MISSING` (exit 3)
  and the kubeconfig's own `installHint`, and a login program that fails
  with `LOGIN_FAILED` (exit 4), instead of `K8S_UNREACHABLE` and a hint to
  test the network.
- `cluster apply` sends the whole file to the server as a dry run before
  it applies anything: when the cluster refuses one object, nothing in the
  file is applied (`K8S_INVALID`, "nothing was applied: ..."). Before, the
  objects above the refused one were applied and the file was left half
  done.
- On a Mac whose user has no default keychain (a changed `HOME`: `sudo -E`,
  a sandbox, CI, a test run), komando no longer makes macOS show a
  "Keychain Not Found" dialog. It asks `security default-keychain` first
  (no dialog); without one, a new store keeps its key in `store.key`, the
  change count is not kept in the keychain, and `secret keychain` says
  "no default macOS keychain for this user".
- An AI agent reading `secret passphrase --dry-run` and `secret keychain
  --dry-run` as text saw words of komando's own sentences as `[hidden]`
  ("3 secrets: [hidden] vault's key", "KOMANDO_KEYCHAIN=[hidden]"); the
  sentences are reworded so nothing is masked.
- `secret passphrase --dry-run` previews for an AI agent or a script too
  (what would change, how many secrets, whether the current key opens
  them) with `meta.would_be_blocked: NEEDS_PERSON`, as `secret keychain`
  does, instead of stopping: a dry run is never blocked.
- `secret rm A B` removes every name in one change of the vault, or none:
  a failure part way no longer leaves some removed without an audit entry,
  and a reference another komando adds meanwhile is seen before the
  secret goes.
- `komando secret --help` and the Settings and Moving pages named
  `vault.json` and `vault.key`, the files of an earlier komando; they now
  say `store.db` and `store.key`. The help also lists the other places a
  `-ref` flag can read a password from (`env:`, `file:`, `vault:`,
  `aws-sm:`, `gcp-sm:`, `azure-kv:`, `op://`, `bw://`, `kdbx:`).
- `secret set NAME --from-env VAR` refuses an empty (or blank) variable
  with `USAGE`, as an empty pipe is refused, instead of storing an empty
  password.
- `secret set` and `secret check` never ask an AI agent for a value at a
  hidden prompt, also when the agent runs komando under a terminal: it
  gets `NEEDS_PERSON` at once instead of a prompt that waits forever.
  `secret set NAME --dry-run` without a value previews (`replaced`,
  `would_set`) with `meta.would_be_blocked: NEEDS_PERSON` instead of
  stopping.
- `tunnel stop` never signals a process that is not komando: after a
  crash or a restart a tunnel's pid may belong to another program, which
  it used to end. `tunnel list` shows such a tunnel as down and forgets it.
- A `--via` path that names a server or VPN twice (`office,office`,
  `a,b,a`) is refused with `VIA_CYCLE` and the path without the repeat;
  a VPN named twice got the wrong hint "put the VPN first", and a repeated
  server was accepted.
- `vpn down NAME --all` and `tunnel stop ID --all` are refused with
  `USAGE`, as `logout HOST --all` is; the names, even unknown ones, were
  ignored. `tunnel stop` is now in the audit log.
- `tunnel start -L/-R/-D` takes IPv6 addresses in brackets, as ssh does
  (`-L 8080:[::1]:80`); they were refused as an invalid spec. An open IPv6
  bind (`[::]`) still needs a person's yes.
- Ctrl-C while `vpn up` (or a command that connects a VPN by itself)
  waits for the VPN's session now stops it at once (`CANCELLED`); the wait
  of up to 75 seconds ignored it, so the VPN could come up after the
  person cancelled.
- Ctrl-C while `tunnel start` waits for its tunnel now stops the
  background process and forgets the tunnel (`CANCELLED`); it was ignored,
  so the tunnel could still come up after the person cancelled.
- `komando login HOST --dry-run` with nobody at a terminal (an AI agent)
  now prints the plan with `would_log_in: false` and `NEEDS_TERMINAL` in
  `meta.would_be_blocked`, instead of failing: a dry run is never blocked.
- `vpn down` (and its `--dry-run`) now says what the disconnect does to
  the servers and conns that use the VPN: with a person's login they stop
  answering until `komando vpn up NAME`; otherwise their next command
  connects it again (new JSON field `affects`).
- `vpn test` and `vpn up` of a SOCKS or HTTP proxy VPN without `--check`
  now connect to the proxy itself and fail with `VPN_DOWN` when it does
  not answer; they said ok for a dead proxy while `vpn status` said it was
  down.
- A VPN session no longer drops a connection that is still open when
  `vpn_idle` (30m) passes: a `shell`, `logs --follow` or `tunnel` through
  a WireGuard, OpenVPN, IPsec or SSL VPN session was cut after 30 minutes
  because only new logins counted as use.
- Security: `docker exec` and `logs --container` refuse a CONTAINER that
  is not a container name or ID. One starting with `-` reached docker as an
  option, so `docker exec web1 -- --privileged -u root api sh` ran a
  privileged exec (a way out of the container) without
  `--allow-dangerous`.
- Security: `net dns` refuses a name that is not a host name or an
  address. A name starting with `-` reached `dig` as an option, so
  `net dns web1 --type MX -- -f/etc/passwd` read a file on the server
  through a read-only command.
- `user add` and `user rm` on a server without `useradd` or `userdel`
  (Alpine without the `shadow` package) now fail with `TOOL_MISSING`
  (exit 3) and the hint `komando pkg install TARGET shadow`, like
  `user lock` and `unlock`, instead of a generic remote failure (exit 5).
  The JSON result keeps its shape.
- Menu and guided forms: Esc from the review screen goes back one
  question at a time, and Esc on the first question now leaves the form
  (nothing runs). Before, it went round to the review again, so Esc
  never got you out; only q or Ctrl-C did.
- Guided forms, lists that also take typing (a secret's name, a group,
  servers): what you type is now a row of its own at the top, and Enter
  takes it. Before, Enter took the first row that contained the text, so
  typing a new secret name `db` saved over `db-pass`, and a name that is
  part of another could not be typed. A typed answer also comes back as
  typed when you change it from the review.
- Guided forms can no longer put `--yes`, `--allow-dangerous` or
  `--reveal` in a command, even if a command's form hints name one. No
  form did; a test now checks every command's form for it.
- `import --overwrite --dry-run` now lists a protected conn as skipped,
  as the real run does, instead of "would add" plus a block the real run
  never hit. A protected conn is skipped like a protected server.
- Commands komando prints for you to copy quote every shell character
  (`;`, `|`, `&`, `*`, `~`, line breaks) and an empty value (`''`). The
  `config set` line an import gives for a differing setting is now
  runnable as shown, and a value from an imported file cannot add a
  second command to it.
- `host rm` of a server others go through (`--via`) names every server
  and conn that uses it, each with its `edit ... --unset via` command,
  instead of one per try.
- `key rm` names every server that still uses the key (with one
  `host edit A B --key OTHER` line) and its text output says "removed key
  NAME" instead of printing raw fields. JSON is unchanged.
- `import` ends with the command that checks what came in (`next: komando
  test ...`, JSON `next`), lists the names `--overwrite` replaced
  (`replaced`), and its dry run no longer says "the rest is in" when a
  server would be left out. A setting that differs shows `-` for an empty
  value.
- `import` now applies the TLS default `conn add` gives: a database URL
  without TLS settings gets verified TLS (`sslmode=verify-full`,
  `tls=true`, ...), and a clear-text `redis://`, `amqp://`, `nats://`,
  `kafka://` or `http://` endpoint to another computer is skipped with the
  `INSECURE_PROTOCOL` reason instead of being saved, so a password from a
  `.env` or `.pgpass` file no longer crosses the network unencrypted.
- `group add GROUP A B` and `group rm GROUP A B` take several targets, like
  `host rm` and `host edit`, instead of failing with "too many arguments".
- A server address that starts with `-` is refused (`host add`, `host
  edit`, every import). `user@-oProxyCommand=...` was saved, and `host
  ssh-command` could print it where `ssh` reads it as an option. A server
  saved that way before gets an error from `host ssh-command` instead of
  the line.
- `export` no longer tells you to copy `sealed:...` "key files" for keys
  komando made (they have no file): it says to run `komando key gen NAME`
  on the other computer and deploy that key (JSON `keys_sealed`). The
  import note for a missing key says the same.
- Asked for a missing argument, `import` offers its sources and `config
  get`/`config set` their settings as a list to pick from.

- `db dump` and `db restore` name their argument `CONN` (it was
  `DATABASE`), and no `db` usage line carries flags any more (`restore`,
  `user add`/`passwd`, `grant`/`revoke`), so shell completion and pickers
  offer your databases there. `db restore` without `--from` and `db grant`
  or `revoke` without `--privileges`/`--role` now give a runnable example
  in the hint.

- `db kill --dry-run` now fills `meta.would_be_blocked` (a protected
  conn, or `--session` without `--allow-dangerous`), as every other dry
  run does; before, it skipped the check and looked allowed.

- `komando db` shows five runnable examples and how to list, test,
  change, rename and remove a database (`list kind:db`, `test`, `conn edit`,
  `conn mv`, `conn rm`). The `db dump` question for `--to` is no longer
  marked required: without it the backup is `CONN-<date>.sql.gz`.

- `db dump --to FOLDER` saves `CONN-<date>.sql.gz` inside that folder
  (it failed with `FILE_EXISTS`), and `--to -` is refused with a usage
  error instead of creating a file named `-`.

- `db` error hints name the conn you gave (`komando db schema prod-db
  TABLE`), not a `CONN` placeholder, so the hint is the exact next
  command.

- `db restore` and `db user rm` typed without their arguments now hint a
  runnable `--dry-run` example (the hint said only "see --help").
- Google Cloud Storage: gcloud's own login is sent only to Google's
  HTTPS endpoints (`*.googleapis.com`). A `gs://` conn with an emulator or
  other `?endpoint=` used to send the person's gcloud token there too, in
  clear over `http://`. A service account key with an `http://` endpoint
  is refused with `INSECURE_PROTOCOL`.
- Azure Blob: a SAS token with an `http://` endpoint is refused
  (`INSECURE_PROTOCOL`): the token goes in every request as it is, so it
  would travel unencrypted. The account key, which only signs, still works
  with an emulator such as Azurite.
- `storage rm --prefix` typed at a terminal without `--allow-dangerous`
  now lists what would be deleted (the first 20 objects, the count and the
  size) before asking to type the conn's name; it used to ask first, with
  nothing shown. Agents and scripts are stopped as before, before anything
  is listed.
- S3: a bucket in another region than the conn's `region=` (or its
  regional endpoint) now says which region it is in and how to fix the
  conn (`conn edit NAME --url ...`), instead of a bare `STORAGE_ERROR:
  AuthorizationHeaderMalformed` or `400 Bad Request`.
- Storage errors name the conn in the command their hint suggests
  (`komando conn test backups`, `komando storage ls backups`), not the
  placeholder `NAME` or `CONN`.
- `storage ls CONN db` on a bucket (S3, Google Cloud, Azure) lists what is
  in the folder `db`, as on a file server; it used to list only the folder
  itself (`DIR db/`).
- `storage link` on an S3 conn with an AWS profile (SSO, an assumed role)
  warns that the link ends when the temporary keys do, which can be long
  before `expires_at`.
- `komando storage --help` shows the whole journey (add, test, list,
  edit, remove the conn) with examples; `storage add --help` has examples
  for an AWS profile, MinIO, Google Cloud, Azure and SFTP; `storage rm
  CONN` with no key names the next step, including `conn rm CONN` for
  taking the storage itself out of komando's list.
- S3, Google Cloud and Azure conns take `&ca=secret:NAME`, for an
  endpoint whose certificate comes from a private CA (a company MinIO, a
  TLS-inspecting proxy). There was no way to use one. A certificate that
  does not verify is now `STORAGE_TLS` with that hint, not a generic
  `STORAGE_ERROR`.
- An `azblob://` URL with a SAS token in it (`?sv=...&sig=...`) is refused
  as `URL_HAS_PASSWORD`, with the hint to store it in the vault, instead of
  "unknown azblob URL option".
- registry: Docker Hub's pull limit (HTTP 429) is now `REGISTRY_RATE_LIMIT`
  (exit 5) with when to retry (Retry-After) and the hint to log in, instead
  of a bare `REGISTRY_ERROR`.
- registry: on Docker Hub, `nginx` means `library/nginx`, as with
  `docker pull`; `registry ls dockerhub` without a repository says Docker
  Hub and GHCR have no list of repositories (`REGISTRY_UNSUPPORTED`)
  instead of a misleading `REGISTRY_AUTH`.
- registry: repository, tag and digest names are checked against the OCI
  grammar before they go into a URL or a token scope (`../`, `?` or a
  second `:` gave requests to other endpoints); upper case gets the
  lower-case name to use. `USAGE`, exit 2.
- registry prune: one manifest read per image instead of per tag (Docker
  Hub counts each read as a pull), and the help no longer says a
  multi-platform index always stays: it has its first image's build date
  and can go.
- registry prune: past 1000 tags, `TOO_MANY_TAGS` no longer suggests
  `--match` (every tag is still read, so it cannot help); build dates are
  read only for images a matching tag may take.
- registry ls, rm, prune and inspect read better at a terminal: a cut list
  says to raise `-n`, an empty one says what fills it, `rm` names every
  tag that goes with the image and warns when `latest` is one, `prune`
  lists what goes and why the rest stays, and build dates are in local
  time. JSON is unchanged.
- registry rm: when the tags cannot be listed, `tags` is `[]` (was `null`)
  with a `tags_note` saying other tags may point at the image.
- import docker: a registry that only has a `credHelpers` entry (Amazon
  ECR with `ecr-login`) is imported; Amazon ECR, Google (gcloud) and Azure
  identity-token logins are added without docker's hours-long token, so
  komando logs in with the cloud login each time instead of failing once
  the token runs out; a credential helper name that is a path is not run,
  and a helper gets 30 s.
- `docker rm`, `docker prune` and other docker deletes at a terminal now
  ask the person to type the server's name, like every other destructive
  command, instead of accepting a bare `yes`; `docker prune --all` asks
  once instead of twice.
- `svc`, `pkg`, `user`, `cron`, `docker` and `recipe run` now say why
  when sudo refuses before the command runs: `PERMISSION_DENIED` (sudo
  wants a password komando does not have, or the user may not use sudo)
  with the `host edit --sudo-ref` or `--user` command to run next, and
  `TOOL_MISSING` when the server has no sudo (add `--no-sudo` as root),
  instead of `COMMAND_FAILED` / `SVC_FAILED` with "read stderr".
- `komando svc`, `pkg`, `user`, `docker`, `cron`, `net`, `cert` and
  `recipe` alone now show the usual journey as examples. Examples, form
  hints and docs write times as `30m` (not `-30m`), as komando takes them
  everywhere; `user rm` shows a `--dry-run` first.
- `pkg rm` reports itself as `pkg.rm` in JSON, the audit log, dry runs and
  the Windows refusal (it said `pkg.remove` / `pkg remove`), and `pkg`
  commands given no package give the usual `missing arguments; usage: ...`
  error.
- `reboot --dry-run` puts `would_be_blocked` in `data` too, like every
  other dry run; `user add` and `user rm` show `user rm bob --remove-home`
  in dry runs and the audit log instead of the shell script; `recipe list
  --category` with an unknown category is a usage error that lists them,
  not an empty list.
- `docker start`, `stop`, `restart` and `rm` name their argument
  `CONTAINER...` and `docker pull` `IMAGE...` (was `NAME...`) in help and
  usage errors.
- `user lock`, `unlock` and `rm` check USERNAME like `user add` does, so a
  name starting with `-` is a usage error instead of an option of
  `usermod` or `userdel`.
- Ctrl-C ends `logs --follow` (and `svc logs`, `docker logs -f`) cleanly
  with exit 0 and the lines so far, as `--timeout` does, instead of an
  `interrupted` error with exit 1.
- `pkg upgradable` reads the package index as root when sudo needs no
  password, like `facts` and `pkg security`, so all three agree. On dnf and
  yum the login user's own cache could list other updates (48 against 4
  on Rocky 9).
- `komando login aws --profile ROLE` now works for a profile that assumes a
  role from an SSO profile (`role_arn` with `source_profile`): it logs in
  to that SSO, as the role's commands need. The SSO token file is written
  through a new private temporary file, so a file left at the old
  temporary name (or a link there) never gets the token.
- An AWS profile without SSO and without keys no longer says
  `AWS_LOGIN_REQUIRED` with the hint `komando login aws`, which cannot help
  it: it is `AWS_FAILED` and the hint says where the keys go. Ctrl-C while
  komando talks to AWS is `CANCELLED`, not `AWS_FAILED`.
- `komando login aws` run by an AI agent is now `NEEDS_PERSON` (exit 6)
  with the hint "ask the user to run `komando login aws --profile NAME` in
  their own terminal", like every other person-only step; a script without
  a terminal still gets `NEEDS_TERMINAL`. `--dry-run` is never blocked: it
  checks the profile and shows its SSO start URL and region, with
  `meta.would_be_blocked` for an agent. komando opens only an `https://`
  sign-in address in the browser.
- `komando login gcp` and `komando login azure` say that the browser login
  comes in a later release and what works today (application default
  credentials, a service principal, or a key in `--password-ref`), for any
  arguments, instead of a hint to store a "service account key" for Azure.
- `komando import aws` names the right fix per profile: `komando login aws
  --profile NAME` only for an SSO profile, the credentials file for a
  profile without keys or SSO (it said "the login has expired" for both).
- New page [Cloud logins](docs/features/cloud.md): `komando login aws`, the
  `aws_profile` option, `komando import aws`, the AWS error codes and what
  works for Google Cloud and Azure until their login comes. The agent
  guide lists `AWS_LOGIN_REQUIRED`.
- With `AWS_ENDPOINT_URL` set (LocalStack, moto), a profile that assumes a
  role sent its AssumeRole call to the real AWS, signed with the source
  access key: the AWS SDK leaves the role's STS client out of that
  setting. komando now applies it to STS too (`AWS_ENDPOINT_URL_STS` still
  wins).

- `komando update` on Windows said there was no komando release for
  Windows, although every release has `komando_windows_amd64.zip` and
  `komando_windows_arm64.zip`. It now updates Windows too, and a test keeps
  its list of platforms the same as the ones `make dist` builds.

- Tab completion now turns on as the README and the installer say. In zsh,
  `source <(komando completion zsh)` printed `command not found: compdef`
  in every new terminal when `~/.zshrc` had not run `compinit` (a new
  Mac's has not): the script now runs it when it is missing. For bash the
  line is `eval "$(komando completion bash)"`, because the bash 3.2 of
  macOS reads nothing from `source <(...)`. `komando completion SHELL
  --help` gives these lines instead of the bash-completion package and
  Homebrew paths.

- Tab completion of a CONN offers only the conns the command works with:
  `komando cache info <Tab>` lists caches, `komando db query <Tab>`
  databases (groups, `all` and `kind:` as before). It listed every conn,
  so a database could be picked for a cache command.

- `make licenses` (and so `make dist`) stopped at "archive/tar does not
  have module info" when Go ran a downloaded toolchain (go.mod's `go`
  line newer than the installed Go): the script now hands go-licenses
  Go's own GOROOT. Run on its own, it also covers the Windows builds.

- The install line says what went wrong in words: a `KOMANDO_VERSION`
  that does not exist, no connection, a missing `curl` or `tar`, a
  checksum that does not match. It checks `KOMANDO_INSTALL_DIR` before it
  downloads, and puts komando in place with a rename inside that folder,
  never by writing into a komando that is running. On Windows (Git Bash)
  it points to the `.zip` download; it no longer calls `komando` alone a
  menu.
- README: the Windows `.zip` is an install option, and `prompt` (now
  `status --short`) is no longer listed as a command.

- `key gen`, `key rm` and `rename` help said keys komando makes live in
  `~/.komando/keys`; they are kept in the sealed store, with no file, and
  `host ssh-command` hands them to ssh-agent. `key rm --delete-file`
  says it deletes the private key; servers.md and output.md (which listed
  the retired `KEY_FILE_EXISTS`) say the same.
- `group rm GROUP TARGET TARGET` (two or more targets) deleted the whole
  group instead of taking just those targets out of it. Now it takes out
  only the targets named; `group rm GROUP` alone still deletes the group
  (and asks first when it has more than 3 members).
- A Tailscale or Headscale VPN keeps its node state (the machine and node
  private keys) sealed in store.db, not in a plain `tailscaled.state` file
  under `~/.komando/vpn/`. `vpn rm` now also forgets that state
  and folder, so a VPN added again under the same name never joins as the
  old node.
- An AI agent's `download`, `cp`, `storage download` and `sync` never put
  the real text on this computer's disk: a text file is masked in memory
  before it is written. Before, the unmasked bytes sat in the temporary
  file until the download ended (and stayed there after a crash). A
  binary or larger file that holds a value from komando's vault now stops
  with SENSITIVE_FILE instead of being saved as is.
- `fs write`, `fs replace`, `fs restore` and `upload` with `--sudo`
  follow a link only when root made it and it leads into a folder root
  owns; any other link stops with IS_A_SYMLINK. Before, a link another
  user planted (an app's `.env` to `/etc/sudoers.d/x`) had root write a
  file of that user's choosing.
- `key revoke --user` edits that user's authorized_keys as the user, with
  a random temporary name. Before, root wrote a predictable temporary
  file in the user's `.ssh`, so a link the user planted there sent their
  own lines into a system file.
- `vpn up` for an AI agent hands the VPN password to openconnect only when
  openconnect and ocproxy sit in folders only root can change, or a
  person says yes (SECRET_DESTINATION). Before, an agent could put its
  own `openconnect` first in PATH and read the password it gets.
- `user add --key` writes the key as that user, not as root. Before, a
  user who linked `~/.ssh/authorized_keys` to a system file (such as
  /etc/shadow) got a line appended to it and its ownership, and so root.
- store.db zeroes the space a deleted record or an old key's copy leaves
  behind. Before, a removed secret's sealed bytes stayed in the file, and
  after `secret passphrase` they still opened with the old key.
- A plain runtime.json beside the sealed store is no longer trusted: it
  is read as empty. Before, a program that wrote one could point a server's held
  login at its own socket and see every command, password and file sent
  to that server.
- `fs write`, `fs replace`, `fs restore` and `upload` with `--sudo` no
  longer write into a folder that a user other than root and the SSH user
  can change (owned by that user, writable by a group other than root's,
  by everyone, or by a user or group its access list (ACL) names): that
  user could swap the file for a link while root
  writes. They stop with SHARED_FOLDER_CONFLICT, whose hint says how to
  write as that user instead. A link on the way to the file (not only the
  file itself) is followed only when root made it. `fs cat --sudo`, a
  `--sudo` download, `logs --file F --sudo` and the reads `fs replace
  --sudo` makes do not read through a link made by a user other than root
  and the SSH user (IS_A_SYMLINK), and `fs chmod --sudo` does not change
  the mode of what such a link names. `logs --file F --sudo --follow` keeps
  reading the file it opened, so after a log rotation run it again.
- The approval window for an AI agent's `exec --script FILE`,
  `job start --script FILE` and `exec --stdin-file FILE` shows the
  file's SHA-256 and every line of it, numbered, long lines wrapped and
  never cut. Before, it showed only the command line, so a person
  allowed a script they never saw. A file that is not valid text, holds
  bidi or zero-width characters, holds what looks like a password, key
  or token, or is too long to show whole (more than 40 lines as shown,
  or 16 KiB) gets no window, as for such a command line: masking
  `pass=x|sh</tmp/s` as `pass=[hidden]`, or leaving out line 11, would
  hide what runs. The agent is told to ask you to run it in your own
  terminal.
- On a Linux or BSD desktop the approval window needs the approval code
  (`komando config approval-code`): on X11 another program can click
  "Allow once" (xdotool), and on Wayland the agent, which sets komando's
  environment, can point `WAYLAND_DISPLAY` at a compositor of its own
  and click there. Without the code komando opens no window and the
  agent is told to ask you to turn it on or to run the command in your
  own terminal. macOS and Windows keep the plain window.
- settings.md says plainly what protects the vault from a program that
  runs as your own user and ignores komando's rules: only another OS
  user or the signed Mac app. Key file, keychain and passphrase modes do
  not.
- `upload` over a file that is there keeps that file's mode unless
  `--mode` is given. Before, it took the local file's mode, so a 0600
  `.env` on the server became 0644 (readable by every server user). A
  new file still gets the local file's mode.
- A job's folder on the server (`~/.komando/jobs/ID`) is made 0700, and
  its command, output and pid files 0600, whatever the server's umask.
  Before, other server users could read a job's output. The job itself
  still runs with the login's own umask.
- `download`, `cp` from a server, `storage download` and `sync` down keep
  the file's mode from the server but never make it writable by other
  users here: a 0777 file is saved 0755, a 0666 one 0644.
- `guide install`, `guide guard` and `guide uninstall` keep the old
  agent settings file as `.bak`, or `.bak.<UTC time>` when a `.bak` is
  there already, always 0600. Before, they wrote over your own
  `settings.json.bak` and kept its mode (often 0644, while settings can
  hold tokens).
- An AI agent's `db dump --run-on HOST` and `db restore --run-on HOST`
  need a person's yes (SECRET_DESTINATION) when HOST is not the conn's
  own `--via` server: the conn's password goes there. Before, an agent
  could send it to any server in the inventory.
- A password komando reads from `env:`, `file:`, `op://`, `bw://`,
  `kdbx:`, `vault:` or a cloud secret manager is hidden in its output as
  `[hidden]` from then on, like a value from komando's own vault (also
  its base64 and URL-encoded forms). Before, only values that looked like
  a password were masked.
- komando takes the password managers' unlock variables
  (`KOMANDO_BW_PASSWORD`, `KOMANDO_BW_CLIENT_SECRET`,
  `KOMANDO_KDBX_PASSWORD`, `KOMANDO_KDBX_KEYFILE`, `OP_CONNECT_TOKEN`,
  `VAULT_TOKEN`, `BAO_TOKEN`) out of its environment when it starts, as it
  already did with `KOMANDO_VAULT_PASS`. Before, every program it ran and
  every background tunnel, VPN session and login inherited them, where
  `ps eww` showed them for hours. Those background processes now get them
  on their input, and an `env:` reference to one (`--password-ref
  env:VAULT_TOKEN`) still works for a person.

## [0.12.0] - 2026-11-11

### Highlights

- **Upgrading: run `komando seal` once.** komando now keeps everything in
  one sealed file, `store.db`. A folder from an earlier komando must be
  moved first: until a person runs `komando seal` in their own terminal,
  every other command stops with `NEEDS_SEAL`, for AI agents too. It reads
  everything back before switching, keeps the old files in a sealed
  archive, and `komando seal --undo` puts them back.
- **Sealed local store:** servers, secrets, pinned host keys and the audit
  log are sealed record by record, so a record edited, swapped or removed
  outside komando is noticed. With the key in the OS keychain, an older
  copy of the folder put back stops commands with `STORE_OLD_COPY`.
- **Windows:** komando runs natively on Windows, with Credential Manager
  and its own "Allow once" window.
- **`ssh-command` keeps working with keys komando made:** the key goes to
  your running ssh-agent for an hour and is never written to a file.
- **Simpler and safer:** one command for each job (old names print what to
  use and go away in the next release), over 150 bugs fixed after a
  hands-on review of every command, and new stops against locking
  yourself out of a server.
- **Changed output:** `status --short` shows `vpn:N` (how many VPNs are
  up, not their names), a missing database privilege exits 5, and
  `job wait --wait-timeout` is gone (use `--timeout`).

### Added

- **Sealed local store** for every new komando folder: one file,
  `store.db`, keeps servers, conns, VPNs, keys, recipes, settings,
  secrets, remembered fingerprints and the audit log, each record sealed
  and bound to its ID, kind and version, so a record edited, swapped or
  removed outside komando is found. Its key is kept the three ways the
  vault key is: the OS keychain, a key file (`store.key`) or
  `KOMANDO_VAULT_PASS`. With a passphrase, every command needs it, reads
  included. A store made by a newer komando stops with `STORE_NEWER`.
  komando works only on the sealed store.
- **`komando seal`** moves a folder of an earlier komando into the sealed
  store, after reading everything back and comparing it; the old files are
  kept in a sealed archive and `komando seal --undo` puts them back. A
  person at a terminal only. A folder of before must be sealed before
  use: until then every other command (except `doctor`, `version`, `help`,
  `guide` and `schema`) stops with `NEEDS_SEAL`, for agents too.
- **Old copies are noticed:** with the store's key in the OS keychain, the
  keychain also remembers how many changes the store has had. An older
  copy put back stops commands with `STORE_OLD_COPY` (exit 6) until a
  person runs `komando doctor --accept-old-copy`. When the keychain does
  not answer in time, komando reads but changes nothing
  (`KEYCHAIN_SLOW`).
- **Windows:** komando builds and runs natively on Windows, with the vault
  key in Windows Credential Manager, a native "Allow once" window that
  counts only a real mouse or keyboard, and `.zip` releases.

### Removed

- OpenVPN OS mode (`vpn add --os-mode`), which ran the `openvpn` program
  with sudo and changed your computer's routes, is gone; komando's own
  OpenVPN client does the work without sudo. A VPN saved with it is never
  run another way: `komando vpn up` stops with `VPN_OS_MODE_REMOVED` until
  you add it again with `komando vpn add NAME openvpn --config FILE.ovpn
  --check HOST:PORT --overwrite`.
- `job wait --wait-timeout` is gone: use `--timeout` (still 10m when not
  given). The hidden `--target` flag of `komando list` and `host export` is
  gone too: give the target as the argument.
- `komando test` results no longer carry `name`: read `host`, as with
  `facts` and `exec`.
- A server saved with the 0.1.0 field `jump` is no longer moved to `via`
  on load.
- The files of before as a way of working: `state.json`, `vault.json`,
  `vault.key`, `known_hosts`, `audit.jsonl` and key files under `keys/` are
  only read, by `komando seal`. `key gen --overwrite` is no longer needed
  (keys komando makes live in the store) and does nothing.

### Security

- **Built with Go 1.27.4.** It fixes GO-2026-6859 in the standard
  `net/http` package. Building from source now needs Go 1.27.4 or newer.
- **No more ways to lock yourself out.** Stopping or disabling the SSH
  service is blocked on Debian and Ubuntu too (`ssh.service`, with any
  systemctl options), and `user lock`/`user rm` refuse root and the user
  komando logs in as.
- **`net http` takes only http:// and https:// URLs.** A URL that started
  with `-` reached curl as an option.
- **`tunnel start -R` on a protected server needs a person's yes,** like
  every other change there.
- **Every blocked attempt is in the audit log** (exit 6 stops, including
  safety settings and secrets sent somewhere), so `audit --failed` shows
  them. `guide install` is audited too.
- **An AI agent cannot run `secret keychain`;** it needs a person, as
  `secret passphrase` already did. It used to wait on the keychain prompt.

### Changed

- `komando host ssh-command` on a sealed folder gives OpenSSH a private
  copy of the pinned host keys (for a person only; an AI agent gets
  `NEEDS_PERSON`). A key komando made lives sealed in the store and is
  never written to a file: `host ssh-command` gives it to the running
  ssh-agent (`SSH_AUTH_SOCK`) for one hour and the line picks it by its
  public key; with no ssh-agent it stops with `SSH_AGENT_NEEDED`. Keys
  made by `komando key gen` have no file any more (`key show` names them
  `sealed:<id>`).
- On a sealed folder, `komando status --short` (the shell prompt line)
  counts what runs instead of naming it: `vpn:2 tun:1`, not
  `vpn:office,lab`. It reads only process numbers kept beside the sealed
  store, so no VPN name sits in a plain file and the prompt never opens
  the keychain on each Enter.
- Running VPN sessions, server logins, jobs and tunnels live in
  `runtime.json` (sealed), apart from the inventory in `store.db`; `config
  show` lists it. A background VPN marking itself used no longer rewrites
  the inventory.
- **One command for each job.** Shortcuts that stay now run the same code
  as the main command, with the same flags:
  - `cp`, `storage upload` and `storage download` are `upload` and
    `download`.
  - `svc logs` and `docker logs` are `logs --unit` and `logs --container`.
- **Old names for one release.** These still work, print
  `komando: use X now`, and go away in the next release:
  - `script TARGET FILE` is now `exec TARGET --script FILE`.
  - `host import` is `import ssh-config` or `import komando`, and
    `host export` is `export` (`export kind:host` for servers only).
  - `prompt` is `status --short`.
  - `db query --csv`/`--tsv` are `db query -o csv`/`-o tsv`. An export
    has every row; one larger than `--max-output` fails instead of being
    cut.
- **Removed:** the aliases `ops`, `snippet`, `snippets` and `diag` (use
  `recipe`), `inspect` for `facts`, `systemd` for `svc`, the hidden
  `policy allow` (use `policy rm`), and the built-in recipes that a
  command already does (`recipe run ports` now names `net ports`).
- **One error code, one exit code.** Codes that exited differently in
  different places now always use the exit in `komando schema`:
  `DB_AUTH`, `QUEUE_AUTH`, `STORAGE_AUTH` and `DB_CONNECT` exit 4;
  `DB_PRIVILEGE`, `PERMISSION_DENIED`, `QUEUE_ERROR`, `TOOL_FAILED` and
  `UNSAFE_PATH` exit 5; `NOT_A_FOLDER` exits 8. A vault that cannot be
  opened for a server's password gives `VAULT_LOCKED`/`VAULT_KEY`/
  `VAULT_DECRYPT` instead of `SECRET_UNRESOLVED`.
- **`list` and `ls` work for every list.** Each command that lists takes
  both words.
- **A list for a TARGET that picks nothing of its kind fails** with
  `NO_MATCHING_TARGETS` (exit 3) instead of an empty success
  (`vpn list web1`, `host list kind:db`).
- **`db add`, `cache add` and the other family adds refuse another
  family's URL** (`WRONG_KIND`), and `cluster add k8s://...` asks for the
  kubeconfig it needs.
- **The names aws, gcp and azure are kept for `komando login`;** a server
  cannot take them.
- **`policy` rule ids come from the pattern** (`custom-1a2b3c4d`), so
  removing one rule no longer renumbers the others.
- **`registry rm` needs a tag or digest;** it used to pick `:latest`.

### Known limits

- Any program of your user can read the store's key from the keychain
  (the macOS keychain, Windows Credential Manager, an unlocked Linux
  keychain), and on macOS can defeat the old-copy check. An agent running
  as your user is such a program. See Limits in docs/features/settings.md.
- On macOS a program with Accessibility permission can click "Allow once".
  Use the approval code, or keep that permission away from agent terminals.

### Fixed

- **Over 150 bugs found by a hands-on review of every command.** The main
  ones:
  - **Dry runs:** a previewed edit says "would change", not "changed";
    `sync --delete`, `guide uninstall` and `vpn up` say what the real run
    would need; `registry copy --dry-run` checks both registries; a
    `--write --dry-run` on a missing SQLite file no longer creates it;
    Windows servers show the Windows command.
  - **Errors:** "not found" names the right kind ("web1 is a server") and
    never suggests the name you typed; hints name your real server or
    service instead of `NAME`; an AI agent reading text output gets the
    same advice as in JSON; a stray argument says the command takes none.
  - **Files and commands:** `fs cat --tail` on a big file reads its end;
    `cp` and `sync` accept `tag:`, `label:` and `kind:` and keep the port
    of `user@addr:port`; `--env KEY=a,b` keeps the comma; a script whose
    `#!` line uses `env -S` runs the right interpreter; uploading a file
    that holds a `[hidden]` value is refused everywhere;
    `upload CONN DIR -r` puts the folder under its own name.
  - **Databases and caches:** memcached keys with a TTL over 30 days no
    longer expire at once; `PRAGMA journal_mode=DELETE` is not called a
    mass delete; statements that load code (`CREATE EXTENSION`, `LOAD`)
    count as destructive; `cache run "SET a 1"` in one argument works;
    `XREAD` is a read; `MONITOR`/`SUBSCRIBE` are refused instead of
    hanging.
  - **Clusters:** `--timeout` now bounds every cluster and registry call
    (an unreachable cluster no longer hangs for minutes); `import
    kubeconfig` reads `$KUBECONFIG`, resolves relative certificate paths
    from the kubeconfig's folder and no longer gives one context's name to
    another; `cluster status` checks StatefulSets and DaemonSets.
  - **Servers:** `docker logs --sudo` uses sudo; `reboot` refuses Windows
    servers before it starts; `cert check` no longer fails at random on
    servers that reject post-quantum key shares; `pkg update` refuses
    package names it would have ignored.
  - **VPNs and settings:** `vpn up` that fails is audited as failed;
    `vpn mv` moves the VPN's own secrets to the new name, and adding a VPN again after `vpn rm` reuses them; `vpn edit`
    can change `--portal`; `config show` JSON lists every setting;
    `doctor` notices an agent guard that points to a missing program;
    `guide uninstall` checks first, then removes, so a stop changes
    nothing.
  - **Menu and forms:** Add something > Database no longer crashes;
    `komando db add` alone opens the database form; "Protect or unprotect"
    can unprotect; the review shows exactly the command that runs; Check
    everything runs `doctor` even when a server fails; a group's tasks
    leave out one-server tasks; risky tasks (`fs rm`, `docker prune`,
    `user rm`) get the "cannot be undone" warning.

- **Running now is what runs on this computer.** It lists and counts
  VPNs, logins and port forwards only. Background jobs run on the servers
  and keep going without this computer, so they sit under "Background
  jobs" (the same list as on a server) and are not counted; its count
  leaves out jobs that ended: komando remembers a job ended whenever it checks it (`job status`,
  `wait`, `list --refresh`, `rm`) and leaves out jobs whose server left
  your list. "Check which jobs still run" asks every server.

## [0.11.0] - 2026-11-11

### Highlights

- **A simpler menu: pick a thing, then what to do with it.** `komando`
  now shows your servers, databases and services, and VPNs first, then
  Add something, Check everything, History and undo, and Settings and
  help. Picking a server shows plain tasks such as Read logs, Restart a
  service or Edit a file. "All features" is gone; every feature is still
  reachable, and a test keeps it that way.
- **Undo for file edits:** `komando fs restore HOST PATH` puts the backup
  back, and `fs replace`/`fs write --backup` print the undo line.
- **Errors for people:** text output starts with what happened and that
  nothing was changed, then the hint, then the code. JSON is unchanged.
- **Plain words:** `db add`, `cache add`, `queue add`, `storage add`,
  `cluster add` and `registry add` open the same form as `conn add`, and
  "conn" no longer appears in menus, forms or messages.

## [0.10.0] - 2026-11-10

### Highlights

- **GlobalProtect with a browser sign-in,** including Prisma Access with
  the Cloud Authentication Service: `vpn up` opens a browser window for
  the password and one-time code, then picks the best gateway from the
  portal's list.
- **GlobalProtect sessions last the whole login.** They no longer drop
  after about 18 minutes: the tunnel is kept alive and set up again by
  itself.
- **Old flag names are gone** (`--jump`, `--force`, `--param`, `--lines`,
  and others kept since 0.1 to 0.3). See Removed for the new names.

### Added

- **GlobalProtect with a browser sign-in.** `komando vpn up` now logs in to
  GlobalProtect portals that use a web sign-in (SAML, or Palo Alto's Cloud
  Authentication Service, as Prisma Access does): it opens a window of
  Chrome, Edge, Brave or Chromium with an empty temporary profile, you sign
  in there with your password and one-time code, and komando reads the
  result and connects. It also reads the portal's list of gateways and
  takes the best one for your region; before, the portal address had to be
  the gateway itself. Add such a VPN with only `--portal`. A gateway
  with a sign-in of its own is shown in the same window. Tried against a
  real Prisma Access gateway. Not built yet: gateways behind a load
  balancer (the error names the portal's other gateways) and the device
  report (HIP).

### Removed

- Old flag names kept as aliases since 0.1 to 0.3 are gone. Use the new
  names: `--via` (was `--jump`), `--overwrite` (was `--force`), `recipe run
  --var` (was `--param`), `logs -n`/`--limit` (was `--lines`), `fs cat
  --line-numbers` (was `--number`), `job logs --max-bytes` (was `--limit`),
  `--target` (was `--host`), `host mv` and `conn mv` (was `host edit
  --rename` and `conn edit --rename`). `recipe add --mutating` is gone too:
  a recipe counts as a change unless you save it with `--read-only`.

### Fixed

- A GlobalProtect VPN no longer drops after about 18 minutes. komando
  now sends the keepalive the gateway expects, sets the tunnel up again
  before the gateway's own tunnel timeout, and after a drop reconnects
  with the same login (for up to 5 minutes) instead of ending the session.
- `vpn add` no longer says a VPN needs `openconnect` and `ocproxy` when
  komando's own client is the one that will run it.
- A second `komando vpn up NAME` that waits for another one (which may be
  waiting for a sign-in) now says so instead of standing still.

## [0.9.0] - 2026-11-10

### Highlights

- **Every feature as plain questions:** type `komando`, pick Add or All
  features, and answer one question at a time. Add has a form for every
  kind of server, database, cache, queue, storage, cluster, registry and
  VPN, and the last screen shows the exact commands before anything runs.
- **Windows servers,** over OpenSSH or WinRM: `test`, `exec`, `script`,
  `facts`, files, services and `shell` run PowerShell there, with Windows
  forms of the destructive rules.
- **`komando queue`: message queues.** Kafka, RabbitMQ, NATS JetStream,
  Amazon SQS and Google Cloud Pub/Sub: look at topics, queues and lag, peek
  at messages without removing any, send, create, and delete only with
  `--allow-dangerous`.
- **Five more databases:** SQL Server, Oracle, ClickHouse, Snowflake and
  BigQuery work with `db query`, `schema`, `explain`, `info` and the rest,
  read-only unless you add `--write`.
- **Windows (SMB) shares as storage,** with komando's own SMB 2 and 3
  client.
- **Azure and Google logins in more places:** `azure-kv:` reads secrets
  from Azure Key Vault, and registry conns for Azure Container Registry,
  Google Artifact Registry and Container Registry log in with your cloud
  login.

### Added

- **Every feature as questions, for people at a terminal.** Type `komando`,
  pick Add or All features, and answer one plain question at a time (a
  name, an address, a user ...), each with an example, a default Enter
  takes, and a check before the next question. Add has a form for every
  kind: Linux and Windows servers (OpenSSH or WinRM), PostgreSQL, MySQL,
  SQL Server, Oracle (service name or SID), MongoDB, ClickHouse, Snowflake
  (key pair or token), BigQuery (your Google login), SQLite, Redis,
  Memcached, Kafka, RabbitMQ, NATS, Amazon SQS, Google Pub/Sub, S3 (AWS,
  MinIO, R2, Wasabi, Spaces, B2), SFTP, FTP, Google Cloud Storage, Azure
  Blob, WebDAV, Windows shares (SMB), Kubernetes, container registries
  (also Amazon ECR, Azure and Google with their own logins) and every VPN
  kind.
  All features lists every command by area and asks for what it needs,
  picking servers, databases and VPNs from your list. The last screen shows
  the exact command lines before anything runs, and offers **Try it first**
  (`--dry-run`) for a change. Forms never hold a password (the command asks
  for it hidden) and never add `--yes`, `--allow-dangerous` or `--reveal`.
  A password pasted with an address is taken out before it is shown.
- `komando host add`, `conn add` and `vpn add` typed alone at a terminal ask
  the same questions; with any argument or flag, or for an AI agent, they
  work as before.
- `vpn add --ask-password` and `--ask-psk`: type the VPN login password or
  the pre-shared key (l2tp, ipsec, ikev2) once, hidden, as with `host add`;
  they are stored as `secret:NAME-pass` and `secret:NAME-psk`. AI agents get
  `NEEDS_PERSON`.
- **Windows servers over OpenSSH:** `komando host add win1
  Administrator@10.0.0.9 --os windows` marks a Windows server. komando then
  runs PowerShell there: `test`, `exec`, `script`, `facts` (Windows version
  and support dates, updates, pending reboot, ports), `fs ls/stat/cat/write`,
  `upload`, `download`, `cp` (single files), `svc
  status/list/start/stop/restart/enable/disable` and `shell` work; other
  commands stop with `NOT_SUPPORTED` and a hint before anything runs. See
  docs/features/windows.md.
- **Windows servers over WinRM:** `komando host add win2
  winrm://Administrator@10.0.0.9 --ask-password` reaches a Windows server
  through WinRM (what Ansible uses) with komando's own client: HTTPS on
  port 5986 with the certificate checked (`?ca=secret:NAME` for a private
  CA, `?tls=skip-verify` only when asked), NTLM login (`?auth=basic` for
  local accounts), `--via` bastions and VPNs. The same Windows commands
  work as over OpenSSH.
- `os:windows` and `os:linux` target selectors.
- **Windows (SMB) shares as storage conns:** `smb://alice@fileserver/team/reports?domain=CORP`
  (or `cifs://`, or `CORP;alice@` for the domain) reaches a Windows file
  server, Samba, a NAS or Azure Files with the same `storage ls`, `cat`,
  `download`, `upload` and `rm` as the other kinds, also `--via` an SSH host
  or a VPN. komando speaks SMB 2 and 3 itself (no `smbclient` needed), logs
  in with the password from `--password-ref`, signs every message and
  encrypts when the server asks for it. A guest login is refused, a key
  cannot climb out of the conn's folder with `..` (between `/` or `\`), an upload
  replaces a file only once the new one is complete, and `storage link`
  answers `NOT_SUPPORTED`. `komando doctor` warns about SMB conns that cross
  the network, since their encryption depends on the server.
- `azure-kv:VAULT/NAME[#JSON_KEY]` reads a secret from Azure Key Vault,
  everywhere a `--password-ref` or another secret reference is taken
  (`azure-kv:shop-vault/db-password`, or `.../NAME/VERSION` for an older
  version). komando signs in to Azure itself, without the `az` program: with
  a service principal (`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`,
  `AZURE_CLIENT_SECRET`), a workload identity on AKS, a token the Azure CLI
  saved while it lasts, or the managed identity on Azure. The token goes
  only to Key Vault hosts, and komando keeps no token.
- A registry conn for Azure Container Registry
  (`registry://myregistry.azurecr.io`) without `--password-ref` logs in with
  your Azure login, as `az acr login` does: komando trades an Azure token for
  a fresh registry login each time, like it already does for Amazon ECR. It
  uses the same Azure logins as `azure-kv:`. Without one, the error is
  `AZURE_LOGIN_REQUIRED`. The Azure token is good for the whole
  subscription, so it goes only over https with the registry's certificate
  checked: a conn with `?tls=false` or `?tls=skip-verify` needs
  `--password-ref`.
- Registry conns for Google Artifact Registry (`REGION-docker.pkg.dev`) and
  Container Registry (`gcr.io`, `eu.gcr.io`, `us.gcr.io`, `asia.gcr.io`)
  without `--password-ref` log in with your Google login: komando gets a
  fresh access token each time and logs in as `oauth2accesstoken`, as
  `gcloud auth configure-docker` does, with the credentials it already uses
  for `gs://` storage and `gcp-sm:`. With no Google login at all, public
  images are read without one; an expired login, or a key file that is set
  but missing or broken, gives `GCP_LOGIN_REQUIRED`.
  The token goes only over https with the registry's certificate checked.
- **`komando queue`: message queues, starting with Apache Kafka** (and
  what speaks its protocol: Redpanda, Amazon MSK, Confluent Cloud). Add a
  cluster as a conn, `kafka://USER@BROKER1:9092,BROKER2:9092?tls=true&sasl=scram-sha-512`
  (SASL PLAIN or SCRAM with `--password-ref`, a private CA with
  `?ca=secret:NAME`, `--via` an SSH server or a VPN like any conn).
  `queue info`, `ls`, `describe`, `groups` and `lag` read the brokers,
  topics, partitions and consumer groups; `queue peek` reads the newest or
  oldest messages without joining a consumer group, so no application's
  position moves. `queue send` and `queue create` change; `queue rm` and
  `queue purge` delete messages and need `--allow-dangerous`. Every change
  has a real `--dry-run` (`create` asks the brokers to check the topic
  only). Design: docs/design/queue.md; guide: docs/features/queues.md.
- **RabbitMQ in `komando queue`:** add a server as a conn,
  `amqps://USER@HOST:5671/VHOST` (or `amqp://` --via an SSH server; the
  path is the vhost, `%2F` for `/`), with `?management=15671` to also use
  the management HTTP API. `queue info` and `describe` work over AMQP
  alone; `queue ls`, `queue peek`, the nodes and the cluster totals need
  the management API. `queue peek` takes the first messages of a queue and gives every
  one back, so nothing is removed (RabbitMQ marks them redelivered); on a
  quorum queue each peek counts as a delivery, so peek stops with
  `DELIVERY_LIMIT_NEAR` before a message gets close to its delivery limit.
  `queue send` publishes a persistent message and waits for the server's
  confirm; `queue create --type classic|quorum|stream` makes a durable
  queue (`--config x-max-length=1000` for its arguments); `rm` and `purge`
  need `--allow-dangerous`. `amqp://` straight over the network is refused
  like `redis://` unless `?insecure=1`. New error codes `QUEUE_NOT_FOUND`,
  `QUEUE_EXISTS` and `DELIVERY_LIMIT_NEAR`. Built on
  github.com/rabbitmq/amqp091-go (BSD-2).
- **NATS JetStream in `komando queue`:** add a server as a conn,
  `tls://USER@HOST:4222,HOST2:4222` (or `nats://` --via an SSH server),
  logging in with a user and `--password-ref`, a token (a password
  reference without a user), or a `.creds` file kept in the vault
  (`?creds=secret:NAME`); `?domain=` for a leaf node's JetStream.
  `queue ls` lists streams, `describe` shows a stream with its limits,
  cluster and consumers, `groups` and `lag` show consumers (pending, ack
  pending, waiting). `queue peek` reads messages by their sequence number,
  the newest or (`--oldest`) the first ones, with no consumer and no
  acknowledgement, so nothing is removed, also from a work-queue stream.
  `queue send` takes a subject, checks that a stream keeps it, and waits
  for the stream's acknowledgement; `queue create` makes a stream
  (`--config subjects='orders.>' --config max_age=7d`, `--replicas`);
  `rm` and `purge` need `--allow-dangerous`. `nats://` straight over the
  network is refused like `redis://` unless `?insecure=1`. New error codes
  `STREAM_NOT_FOUND`, `STREAM_EXISTS` and `CONSUMER_NOT_FOUND`. Built on
  github.com/nats-io/nats.go and github.com/nats-io/nkeys (Apache-2.0).
- **Amazon SQS in `komando queue`:** add a region as a conn,
  `sqs://eu-west-1`, logging in like komando's other AWS clients: the
  conn's `--option aws_profile=NAME` (SSO included, renewed with `komando
  login aws`), an access key ID in the URL (`sqs://AKIA...@eu-west-1`)
  with the secret key from `--password-ref`, or the usual AWS chain
  (variables, default profile, the server's role). `?endpoint=` for a VPC
  endpoint or an emulator (LocalStack, moto), `?account=` for queues
  another account shares. `queue ls` and `describe` show the waiting,
  in-flight and delayed messages, settings, dead-letter queue and tags.
  `queue peek` receives a sample with a visibility timeout of 0 and never
  deletes, so every message stays and stays visible; since each receive
  counts toward a dead-letter queue's `maxReceiveCount`, peek stops with
  `DELIVERY_LIMIT_NEAR` before a message runs out of receives. `queue
  send` sends text with `--header` values as message attributes (`--key`
  is a FIFO queue's message group); `queue create` makes a standard or
  (name.fifo) FIFO queue from SQS settings (`--config
  VisibilityTimeout=60`); `rm` and `purge` need `--allow-dangerous`. An
  `http://` endpoint straight over the network is refused unless
  `?insecure=1`. komando speaks the SQS API itself, signed with the AWS
  SDK's SigV4 signer it already had: no new dependency.
- **Google Cloud Pub/Sub in `komando queue`:** add a project as a conn,
  `pubsub://my-project`, logging in like gs:// storage: a service account
  key in `--password-ref`, or else gcloud's application default login; the
  emulator (`?endpoint=http://localhost:8085`) needs none, and a login is
  only ever sent over HTTPS. You send to a topic; `queue peek` and `purge`
  take a subscription, where the messages wait, and `queue groups` lists
  the subscriptions. `queue peek` pulls without acknowledging and gives
  every message straight back (ack deadline 0), so nothing is removed;
  with a dead-letter topic it stops with `DELIVERY_LIMIT_NEAR` before a
  message runs out of deliveries. `queue describe` shows a topic with its
  subscriptions, or one subscription; `queue create subscriptions/NAME
  --config topic=TOPIC` makes a subscription, with Pub/Sub's own setting
  names (`ackDeadlineSeconds=60`, `messageRetentionDuration=7d`);
  `purge` (a seek to now) and `rm` need `--allow-dangerous`, and `rm`
  deletes a subscription only when written `subscriptions/NAME`. Pub/Sub
  does not count messages, so the counts are -1 and the text says so. New
  error codes `SUBSCRIPTION_NOT_FOUND` and `SUBSCRIPTION_EXISTS`. komando
  speaks the Pub/Sub REST API itself: no new dependency.
- **SQL Server conns** (`sqlserver://app@db.internal:1433/sales?encrypt=true`,
  also `mssql://`): `db query`, `schema`, `explain` (SHOWPLAN; `--analyze`
  measures), `info`, `activity`, `locks`, `sizes`, `kill --session`, users
  and grants, `db shell` and `conn test`, through `--via` and VPNs, with
  `?ca=secret:NAME` and `tls=skip-verify`. New conns that cross the network
  get `encrypt=true`. SQL Server has no read-only transaction, so without
  `--write` komando rolls the SQL back and checks its own transaction after
  each statement; T-SQL gets stricter checks (a change anywhere in the text
  counts, a bare procedure name runs it, `BEGIN`/`COMMIT` are refused
  anywhere, and numbers are read as SQL Server reads them, so `1eDROP` is
  `1e DROP`). A URL option given twice (`encrypt=true&Encrypt=disable`) is
  refused. `db dump` and `restore` say `NOT_SUPPORTED` for now. Built in
  with go-mssqldb (BSD-3-Clause), pure Go.
- **Oracle conns** (`oracle://app@db.internal:1521/ORCLPDB1?tls=true`, the
  path is the service name; `?sid=` for old databases): `db query`,
  `schema`, `explain` (EXPLAIN PLAN and DBMS_XPLAN),
  `info`, `activity`, `locks`, `sizes`, `kill`, users and grants, `db shell`
  and `conn test`, through `--via` and VPNs, with TCPS (`tls=true`,
  `tls=skip-verify`) and `?ca=secret:NAME`. New conns that cross the network
  get `tls=true`. Without `--write` every run is `SET TRANSACTION READ ONLY`,
  checked after each statement. DDL commits on its own in Oracle, so it
  always needs `--write` and runs alone; PL/SQL blocks, calls to stored
  functions (which can commit on their own), database links and inline
  external tables need `--write` and `--allow-dangerous`; `COMMIT` and autonomous transactions are refused
  anywhere; `q'[...]'` quotes and `/` lines are read as Oracle does. `db
  dump` and `restore` say `NOT_SUPPORTED` (Data Pump runs on the server).
  Built in with go-ora (MIT), pure Go.
- **ClickHouse conns** (`clickhouse://app@ch.internal:8443/analytics?tls=true`)
  over ClickHouse's HTTP interface, with komando's own small client (no
  driver library): `db query` with `{p1:String}` placeholders, `schema`
  (engines, keys, skipping indexes), `explain` (`EXPLAIN indexes = 1`),
  `info`, `activity`, `sizes` (from `system.parts`), `kill` (by the `pid`
  `db activity` makes from the query id), users and grants, `db shell` and
  `conn test`, through `--via` and VPNs, with `tls=true`, `tls=skip-verify`
  and `?ca=secret:NAME`. New conns that cross the network get `tls=true`
  (port 8123 becomes 8443); the native ports 9000 and 9440 are refused with
  a hint. ClickHouse has no transactions: without `--write` every request
  carries the server's own `readonly=1` (also every query with rows), and a
  statement that is not a read needs `--write`, goes alone, and a dry run
  only reports it. Table functions and engines that reach other servers,
  files or programs (`url()`, `s3()`, `remote()`, `file()`,
  `executable()`, ...) need `--allow-dangerous`; `$$` heredocs and
  unquoted non-ASCII are refused. A user whose profile is read-only gets no
  settings it would refuse. `db user add` sends a salted SHA-256 hash
  komando computes, never the password. `db dump`, `restore` and `locks`
  say `NOT_SUPPORTED`.
- **Snowflake conns**
  (`snowflake://APP_RO@myorg-myaccount/ANALYTICS/PUBLIC?warehouse=W&role=R`,
  the account in place of a host) over Snowflake's SQL API, with komando's
  own small client (no driver library): `db query` with `?` placeholders,
  `schema`, `explain`, `info`, `activity` (running queries from
  `QUERY_HISTORY`), `sizes`, `kill` (`SYSTEM$CANCEL_QUERY`; `--session`
  ends the session), `db user ls` and `db grants` (read only), `db shell`
  and `conn test`, through `--via` and VPNs, always HTTPS with the
  certificate checked, and `?ca=secret:NAME` for a proxy's CA. Login is a
  private key from the vault (komando signs the key-pair token itself) or a
  programmatic access token; the SQL API takes no passwords, and browser
  SSO is not supported. Snowflake has no read-only mode, so komando's
  check is the guard: without `--write` only reads are sent, each request
  runs exactly one statement, and a statement that is not a read needs
  `--write`, goes alone, and a dry run only reports it; the docs give the
  SQL for a read-only role. `CREATE OR REPLACE`, `SYSTEM$` functions that
  change things, stage files, `CALL` and `EXECUTE IMMEDIATE` need
  `--allow-dangerous`; `//` comments, `$$` text and `\'` are read as
  Snowflake reads them. A run that times out cancels the statement on the
  server. `db dump`, `restore`, `locks`, `user add`/`passwd`/`rm` and
  `grant`/`revoke` say `NOT_SUPPORTED`. Not yet run against a real
  account: see docs/design/snowflake.md.
- **BigQuery conns** (`bigquery://my-project/analytics?location=EU`, the
  project jobs run in and a default dataset) over BigQuery's REST API, with
  komando's own small client (not the Google Cloud SDK): `db query` with `?`
  placeholders, `schema` (datasets, tables and columns from the API),
  `explain` (the dry run), `info`, `activity` (jobs that are not done, from
  `INFORMATION_SCHEMA.JOBS`), `sizes`, `kill` (`jobs.cancel`), `db shell`
  and `conn test`, through `--via` and VPNs, HTTPS with the certificate
  checked and `?ca=secret:NAME` for a proxy's CA. The login is the same as
  for `gs://` conns: gcloud's application default credentials (sent only to
  `*.googleapis.com`), or a service account key in `--password-ref`. Every
  statement goes to BigQuery as a dry run first: without `--write` only
  what BigQuery itself calls a `SELECT` runs, and a query that would read
  more than the new `--max-bytes` (default 10GB) stops with the new error
  `DB_BYTES_LIMIT`; each job also carries that cap (`maximumBytesBilled`),
  and each result says `bytes_processed`. `--dry-run` is BigQuery's own dry
  run, for reads too. A write needs `--write` and goes alone; `EXPORT DATA`,
  `EXTERNAL_QUERY`, remote functions, `CREATE OR REPLACE`, `LOAD DATA
  OVERWRITE`, row access policies, reservations, `CALL` and `EXECUTE
  IMMEDIATE` need `--allow-dangerous`. Scripts are refused; `#` comments,
  triple-quoted and raw strings and `` `names` `` are read as BigQuery reads
  them. A run that times out cancels its job. `db dump`, `restore`, `locks`,
  `db user` and `grant`/`revoke`/`grants` say `NOT_SUPPORTED`. Not yet run
  against a real project: see docs/design/bigquery.md.

### Changed

- The menu's Add asks one question at a time instead of one line
  (`web1 deploy@10.0.0.5`), and the main menu has **All features** in place
  of Audit (Audit is under All features, Safety and audit).
- Every JSON error now has an `error.hint`: an error without a hint of its
  own gets a general next step for its exit code.
- `komando schema` lists 16 more error codes (among them `CERT_PROBLEMS`,
  `NXDOMAIN` and `SECRET_DESTINATION`), and each code's example and hint now
  come from the same place in the code, so the hint fits the code.
- The `sql-remote` rule's reason names what it covers now (dblink, an
  Oracle database link, ClickHouse `url()` or `s3()`), not only dblink.

### Fixed

- The docs no longer claim more than the code does: secrets are hidden from
  agents komando recognises, and several design docs named flags, commands
  and error codes that do not exist.

### Security

- Windows forms of the destructive rules: a recursive delete of the system
  drive or a system folder, formatting disks, `Stop-Computer`,
  `Restart-Computer`, stopping SSH or WinRM, blocking all incoming traffic,
  deleting users, hidden (`-EncodedCommand`) or downloaded scripts,
  deleting shadow copies, and deleting a registry hive need
  `--allow-dangerous`. `exec --read-only` and `script --read-only` on
  Windows servers fail closed: they accept only a small subset of
  PowerShell that komando reads exactly (pipelines of listed read cmdlets
  with literal arguments and safe parameters, and simple `Where-Object`
  and `ForEach-Object` blocks) and refuse everything else, such as `$`,
  backticks, `@`, `&`, redirection, comments, .NET calls, keywords and
  characters outside ASCII. See docs/features/windows.md.
- A command komando cannot run on Windows is refused for every Windows
  server, so a sh script is never sent to PowerShell.
- WinRM refuses Basic login over plain HTTP (the password would travel
  unencrypted) and warns about `tls=off` and `tls=skip-verify`.

## [0.8.0] - 2026-11-09

### Highlights

- **SSH logins ask a person, as `ssh` does:** at a terminal, komando asks
  for a missing password and for the one-time code of a two-factor login,
  so `komando shell`, the menu and every other command reach two-factor
  servers. AI agents are never asked; they send the user to their own
  terminal.
- **New database and cache conns check TLS by default:** a conn that
  crosses the network gets `sslmode=verify-full` (Postgres) or `tls=true`
  (MySQL), and a plain `redis://` there is refused unless you say
  `?insecure=1`. Saved conns keep their URL.
- **Fewer ways for an AI agent to reach a secret:** `secret set` and
  `--ask-password` from an agent stop with `NEEDS_PERSON`, `vpn add` no
  longer overwrites another entry's secret, a VPN password or a new VPN
  address needs a person's yes, and `docker exec --read-only` and `cluster
  exec --read-only` are checked like `exec --read-only`.
- **Easier first steps:** `--ask-password` stores a password in one step,
  `host add`, `conn add` and `vpn add` say what to run next, the menu grows
  with your inventory, and more hints now name a whole command you can run.
- **Easier to move and to leave:** a whole `export` carries your deny rules
  and settings and names the keys it needs, `import` keeps servers whose
  key is not here yet, and `komando guide uninstall` takes komando out of
  your AI agents again.
- **For AI agents and their people:** `komando schema` lists every error
  code with its next step, `doctor` checks each agent's skill, and `audit
  --actor NAME` shows what one person or agent did.
- **A new vault keeps its key in the OS keychain**, so a backup or a synced
  copy of `~/.komando` no longer opens it. Vaults you have keep their key
  where it is; `komando secret keychain` moves it.
- **`komando ssh-gate` gives a phone's SSH key komando and nothing else:**
  no shell, one komando command at a time, run as for an AI agent, and
  read-only if you choose.
- **`komando login HOST` lets an AI agent reach a two-factor server:** a
  person answers the code once, and komando keeps that login for 8 hours.

### Added

- **`komando ssh-gate`: an SSH key that runs komando and nothing else.**
  For a phone (the Komando app) or another computer that reaches komando
  over SSH: `komando ssh-gate line --name phone KEY` prints the line for
  `~/.ssh/authorized_keys` (`restrict,command="/full/path/komando ssh-gate
  --name phone" ...`). For that key, sshd runs ssh-gate, which takes only
  one komando command: split into words like a shell, but with no shell and
  no expansion, so `;`, `|`, `$(...)` and other programs are refused
  (`SSH_GATE_SYNTAX`, `SSH_GATE_REFUSED`). komando then runs as for an AI
  agent, whatever the client says it is: secrets stay hidden, `--reveal`,
  `--allow-dangerous` and commands for a person at a terminal are refused,
  and `--yes` on a protected target needs a person on the komando computer.
  `--read-only` keys run only what `komando schema` counts as a read
  (`SSH_GATE_READ_ONLY`). No key writes on the komando computer: downloads,
  dumps and copies to a folder here, changes to komando's own setup, and
  every command on a target that is this computer (a sqlite conn,
  `localhost`, loopback) or not in the inventory (`u@HOST`) are refused;
  a change komando adds later is refused until it is known to act on
  servers only. Every command a key runs or is refused is in
  `komando audit`, with the key's name, the address it came from and why,
  even with the audit setting off; what the key sent is shown escaped.
  See [Safety](docs/features/safety.md#a-key-that-runs-komando-and-nothing-else).
- `KOMANDO_KEYCHAIN=off` keeps komando away from the keychain (CI runners,
  containers, test runs): a new vault then keeps its key in `vault.key`.
- `komando login HOST`: a person logs in to a server once, answering its
  password and two-factor code, and komando keeps that login in the
  background for the new `login_for` setting (8h). Every command to that
  server, an AI agent's too, uses it without a code; rules, approvals and
  audit stay the same. A login to a jump host serves every server behind
  it. `komando logout HOST` (or `--all`) ends it, and `komando status`
  lists kept logins. Making `login_for` longer needs a person's yes.
- `audit --actor NAME`: what one person, AI agent or computer account did
  (`komando audit --actor budi --since 30d`). A new page, [Rotate keys and
  passwords](docs/features/rotate.md), gives the steps in order for an SSH
  key, a server or database password, and for when someone leaves.
- `komando schema` lists every error code (`error_codes`, over 200): its
  exit code, an example message and the usual next step. It is made from the
  source, and a test keeps it in step. The troubleshooting table names the
  common codes that were missing (`HOSTKEY_UNKNOWN`, `DNS_ERROR`,
  `HOST_NOT_FOUND`, `VAULT_*`, `IMPORT_INCOMPLETE`).
- `komando guide uninstall` takes the skill and komando's guard entries out
  of Claude Code, Codex, Cursor and Gemini CLI, keeping everything else in
  those files (a changed file is kept as `.bak`). An AI agent needs a
  person's yes to remove its own guard.
- A whole `export` carries your own deny rules and settings. `import
  komando` adds the deny rules and lists the settings that differ with the
  `komando config set` command for each; it changes none.
- `doctor` checks AI agents: whether they have komando's skill, whether it
  is this version's (after an update, `komando guide install` again), and
  whether Claude Code runs with komando's guard.
- `--ask-password` on `host add`, `host edit`, `conn add` and `conn edit`: a
  person types the password once (hidden) and it is stored as
  `secret:NAME-pass` and used as the reference, in one step instead of
  three. It never replaces a secret something else uses, asks first on a
  protected entry, and takes back a new secret when the add fails. An AI
  agent gets `NEEDS_PERSON`.
- `host add`, `conn add` and `vpn add` end with `next:` (`komando test
  web1`, `komando vpn up office`). A `--password-ref secret:NAME` whose
  secret is not in the vault yet is a warning at once, with the command
  that stores it. `host rm`, `conn rm` and `vpn rm` name the secrets nothing
  uses any more (`secrets_unused`) with the `secret rm` command; komando
  does not remove them by itself.
- The installer says when another komando earlier in your PATH would run
  instead, tells an update to run `komando guide install` again, and shows
  how to turn on tab completion; README has a Tab completion section.
- **The menu grows with you.** Add stays once there is a server (after the
  actions) and also adds a conn from a name and a URL (`app-db
  postgres://...`). VPN connects or disconnects: an up VPN says `up (Enter
  disconnects)` and the header counts the VPNs that are up. Import shows
  while `~/.ssh/config` names servers komando does not know, and AI agent
  (`komando guide install`) while no agent has komando's skill, when the
  number keys still reach them (9 rows at most). `?` shows what komando
  does, by task, instead of `komando --help`.
- `db shell`: `\write` allows changes for the rest of the shell after a
  yes, and connects again read-write (`\write` again goes back); a
  destructive statement asks for the conn's name instead of refusing.
- **SSH logins ask a person, as `ssh` does.** At a terminal, komando asks
  for a server's password when none is stored, and for the one-time code
  of a two-factor login, with the server's name (`web1: Verification
  code:`), hidden unless the server lets the answer show; servers that log
  in at once ask one at a time, and Ctrl-C stops the login (`CANCELLED`).
  `komando shell`, the menu and every other command now reach two-factor
  servers. A stored password still goes out once, only to a hidden password
  question. AI agents, scripts and background processes are never asked:
  the `AUTH_FAILED` hint sends a person to run the command in their own
  terminal, no longer to `ssh`.
- `export` names the keychain keys its servers use (`keys_needed`) and
  their files (`key_files`), which an export file never holds.

### Changed

- **A new vault keeps its key in the OS keychain** (the macOS keychain, or
  the Secret Service through `secret-tool` on Linux), no longer in
  `vault.key` beside the vault, so a backup or a synced copy of
  `~/.komando` does not open it. komando makes the key at the first secret
  and counts on it only once it reads back. A key the keychain already
  holds for that folder (a vault moved aside) is used, never replaced.
  Where the keychain cannot keep it (no `secret-tool`, no desktop session,
  a locked keychain over SSH), the key goes into `vault.key` as before and
  `komando doctor` warns. Existing vaults keep their key where it is: move
  it with `komando secret keychain`.
- `AUTH_FAILED` and `NO_AUTH` for an AI agent or a script now name
  `komando login HOST` as the way a person lets it reach a two-factor
  server.
- Hints name whole commands: `komando fs ls TARGET FOLDER`, `komando
  cluster history CONN deployment/NAME`, `komando net check web1
  HOST:443` instead of a bare command that fails as typed. `DNS_ERROR`,
  `CONNECT_TIMEOUT`, `CONNECT_FAILED`, `WAIT_TIMEOUT` and `JOB_LOST` name
  the command to run next. A typo's hint never shows an example with
  `--yes`, `--allow-dangerous` or `--reveal`; SQLite `db restore` keeps its
  own hint.
- A vault that cannot be opened says why, with the step: `VAULT_LOCKED`
  (no passphrase given), `VAULT_KEY` (key file missing or broken),
  `VAULT_DECRYPT` (wrong passphrase), instead of `REMOTE_ERROR`. A server's
  unreadable password reference names the exact `secret set` (or what the
  reference needs). `test` on one target ends with that target's own hint.
- An import that refuses some servers still brings the rest in, but ends
  with `IMPORT_INCOMPLETE` (exit 1) instead of `ok`; names that exist
  already are still skipped quietly, so importing again is safe.
- Docs: one story for moving to another computer (export without
  passwords, or the whole folder once the vault has a passphrase), uninstall
  with `guide uninstall` and the keychain item, and "Undo a change" for files.
- For AI agents, the approval hint says "komando asks the user in a
  window" only where a flag opens one: not for `--write` or leaving out
  `--read-only` (komando does not ask; the agent asks the user first), and
  not for stops no flag lifts (komando's own folder, an unsafe backup line,
  an `.ovpn` script line). `READ_ONLY_VIOLATION` no longer says to add
  `--yes` on a server that is not protected.
- `VPN_DOWN` and `TUNNEL_TIMEOUT` put the last lines of the log in the
  message and name a command to try, instead of sending an agent to a file
  in `~/.komando` it may not read.
- Text for people says what happened first: `stored app-db-pass`, `added
  the deny rule "rm -rf /srv" (2 custom rules now)`, `removed app-db`,
  `saved 2 servers, 1 conn to FILE (no passwords)`; `false` fields after
  such a headline are left out. JSON is unchanged (fields were only added).
- `komando list` on an empty inventory also shows how to add a database,
  and `SECRET_NOT_FOUND` for a conn names the secret to set.
- A person at a terminal confirms `fs rm --recursive`, removing a top-level
  path, `sync --delete` and removing an essential package by typing the
  target's name, as `exec` and `db query` already ask, instead of being
  sent back to add `--allow-dangerous`. One typed name covers the same
  targets for the rest of the command, so a step two checks catch is asked
  once.
- An approval window nobody answers closes after 2 minutes and the agent is
  told nobody answered, no longer that the user clicked Deny.
- An AI agent that runs `secret set NAME` with no value gets `NEEDS_PERSON`:
  ask the user to run `komando secret set NAME` in their own terminal. It
  used to get a `USAGE` error whose hint was the same command. `komando
  guide` and the skill say never to ask for a password in the chat.
- `import komando` adds a server whose keychain key is not on this computer,
  leaves the key out and says how to bring it (`key add`, then `host edit
  --key`), as it does for an identity file. It used to leave the server out.
- `rename --prefix --notes` replaces only what clearly means an entry:
  server, conn, VPN and secret names, `@group`, and a pattern such as
  `shop-db-*` that matches the same entries afterwards (before, it did not
  follow). The old prefix without its `-`, group names without `@`, key
  names, and names that are also the user, host, bucket or database in a
  conn URL stay, and are listed under `kept` with the reason. Before, `db
  shop` and `bucket shop-dev` became `acme-shop…` too.
- `rename --prefix` lists every label value that names an old entry (such
  as a conn's `host=` label, which `doctor` reads), and `--labels` replaces
  them by the same rules. Without `--notes`, a warning counts the notes
  that still name old entries.

### Fixed

- Last gaps from the user-journey review: the features index no longer
  says SQLite restores; the tunnel page says how a person copies the
  database password; README says Codex asks once in `/hooks` and what
  `secret keychain` needs on Linux; `komando schema` describes every `meta`
  field; the proxy-command and credential-plugin stops name
  `--allow-dangerous`; `KEYCHAIN_FAILED` says a person unlocks the keychain.
- A flag a group gives all its sub-commands (`cron --user`, `cron --sudo`,
  `docker --sudo`, `pkg --no-sudo`) now shows in the sub-command's `--help`
  and in `komando schema <command>`, where agents look before using one.
- Docs: examples that broke the rules or skipped a step (`psql` and
  `pg_dump` over `exec`, a `policy check` example that is not blocked,
  `secret:` references with no `secret set`, conn names an import does not
  make, a key file from the cloud provider); the `tunnel start` usage line
  (`-L/-R/-D` are optional for a conn); "keychain" now means only the
  system keychain (komando's SSH keys are its key list); the env variable
  table, ID examples and the Go version.
- AI agents read komando's hints whole again. The secret masker hid the
  command after words such as "password:" (`save its password: [hidden]
  secret set web1-pass`) in `NO_AUTH`, `KEY_PASSPHRASE_REQUIRED`, `komando
  guide` itself and `guide install --help`. A value that starts with a
  `` `komando `` command is now kept, and a test runs the masker over every
  hint that names one, the guide and the skill. Kebab-case flags such as
  `--host-key-policy=strict` are no longer hidden, and a few messages (a
  locked vault, a missing `secret-tool`, a registry CA reference, a failing
  credential helper) were reworded so they arrive whole.
- `db dump` and `db restore` of an archive failed for a conn with a
  private CA (`?ca=secret:NAME`) when `pg_dump` or `pg_restore` ran on a
  server (`--on HOST` or `--via`): libpq refused the `ca` option. The tools
  now get the CA in a file on that server, removed when they end, and
  check the certificate fully against it, as komando does: libpq with
  `sslrootcert=` and `sslmode=verify-full`, `mysqldump` with `--ssl-ca`.

### Security

- With `host_key_policy strict`, an AI agent's first pin (`host trust`)
  needs a person's yes; the window shows each fingerprint to compare.
  `HOSTKEY_UNKNOWN` now says which fingerprint the server shows.
- **New conns check TLS by default.** `conn add` and `conn edit --url` of a
  conn that crosses the network on its own (no `--via`, not this computer)
  add `sslmode=verify-full` (Postgres) or `tls=true` (MySQL) when the URL
  says nothing, and say so in `warnings`. A plain `redis://` or
  `memcached://` there is refused (`INSECURE_PROTOCOL`) unless the URL
  has `?insecure=1`, which an AI agent needs a person's yes for. Saved
  conns keep their URL. `pg_dump` and `pg_restore` 16 or newer get
  `sslrootcert=system` for such a URL, so `db dump --on` checks the
  certificate against the system's CAs as komando does; an older one
  needs the CA in `~/.postgresql/root.crt` and stops with a hint
  (`DB_CONNECT`).
- An AI agent that adds a VPN with a password or pre-shared key reference,
  or points a VPN at another server or address, needs `--yes` and a
  person's yes (`SECRET_DESTINATION`); the window names the references and
  the server (for OpenVPN, its profile's `remote` lines). `vpn add` now
  takes `--legacy-crypto` and `--allow-pap` (a person's yes, as on
  `vpn edit`) and shows an OpenVPN profile's warnings.
- `vpn up` hands `KOMANDO_VAULT_PASS` to its background `vpn serve` on
  stdin instead of in its environment, as `tunnel start` does.
- `docker exec --read-only` and `cluster exec --read-only` are checked as
  `exec --read-only` is: a command that clearly changes something is
  refused (`READ_ONLY_VIOLATION`), and on a protected target only commands
  komando knows read skip `--yes`. Before, the flag alone skipped it.
- JSON answers list the SSH host keys a command trusted for the first time
  in `meta.host_keys_pinned`, so an agent can show the fingerprints.
- `vpn add NAME wireguard` and `vpn add NAME openvpn` no longer replace a
  vault secret named `NAME-key`, `NAME-psk` or `NAME-config` that is not
  that VPN's own (`SECRET_EXISTS`, nothing saved). Before, `vpn add prod
  ...` silently overwrote a secret `prod-key` that a server used, and an
  AI agent could put a value it chose there. `--overwrite` still reuses
  the secrets of the VPN it replaces when nothing else uses them.

## [0.7.0] - 2026-11-09

### Highlights

- **Rename a whole project in one step:** `komando rename --prefix shop-
  acme-shop-` renames every server, conn, VPN, secret, key and group that
  starts with `shop-`, and every reference follows. It needs one `--yes`
  (one approval window) for all the protected ones, and it changes
  everything or nothing.
- **`komando update` updates komando itself:** it installs the newest
  release (`sudo komando update` for /usr/local/bin), checked like the
  install line; `komando update --dry-run` says whether there is one.
- **An encrypted key in ssh-agent logs in, as with `ssh`:** a server whose
  `--identity` (from `import ssh-config`) or `--key` is encrypted now uses
  the agent's copy of that key, so a usual macOS setup works with
  `komando test` as it does with `ssh`.
- **The stored password is never sent as a two-factor code.** Before, every
  question the server asked got the password, and each try could count as
  a failed login and lock the account.
- **A person decides where an AI agent sends a secret:** `{{secret:NAME}}`,
  `--env K=secret:NAME` and a password on a new or moved server or conn
  need `--yes` and a yes in komando's window, which names the secret and
  the place (`SECRET_DESTINATION`). Agents that use `fs replace ...
  {{secret:NAME}}` now ask first.
- **Safer connections by default:** vault values for `-e` stay off the
  remote command line, the first trusted SSH host key is shown with its
  fingerprint, IKEv1 no longer offers 3DES or small DH groups, L2TP never
  sends the password with PAP, and `komando doctor` prints the fix for
  every database or cache without checked TLS.
- **Customer data stays out of the AI model:** on protected servers and
  conns, an AI agent sees email addresses, phone numbers, card numbers and
  IBANs as `[hidden: email]` and so on, and columns you name as
  `[hidden: column]`.
- **More places to reach:** MongoDB, Redis Cluster and Sentinel, databases
  and caches with a private CA (`?ca=secret:NAME`), and Google Cloud
  Storage, Azure Blob and WebDAV storage, all also through `--via`.
- **Many clusters at once, Helm without helm:** `cluster status`, `ls`,
  `events` and `helm ls` read every cluster a selector picks, and
  `cluster helm` reads Helm releases straight from Kubernetes.
- **Company proxies:** kube, registry and SSL VPN traffic follows
  `HTTPS_PROXY`, and an HTTP proxy can be a `--via` path (VPN kind
  `proxy`).

### Added

- **`komando secret passphrase`** re-encrypts every secret under a new
  passphrase, so `KOMANDO_VAULT_PASS` can change without losing the vault.
  It also gives a passphrase to a vault whose key is in `vault.key` or the
  keychain (the old key is removed once the new vault is saved and read
  back), and `--off --yes` goes back to a random key in `vault.key`. Every
  secret is decrypted first; when one cannot be, nothing changes. A person
  at a terminal only (`NEEDS_PERSON` for AI agents and scripts).
  `komando doctor` now fails when `KOMANDO_VAULT_PASS` does not open the
  vault and warns about a leftover `vault.key`.
- **`komando rename --prefix OLD NEW`** renames every server, conn, VPN,
  secret, key and group whose name starts with OLD. When OLD ends in `-`,
  the name without it is renamed too (group `shop` for `--prefix shop-`).
  Every reference follows: `--via` paths (also a server in the middle of
  one), password, sudo, key, preshared key and passphrase references,
  `secret:NAME` options in conn URLs, the key a server uses, group
  membership, jobs and tunnels. A key komando made moves its files. The
  protected mark, labels, notes and creation time stay, and names inside
  URLs (a bucket, a database user) do not change. The inventory and the
  vault are each written once; a name that is taken, or two old names with
  one new name, stops it before anything changes (`NAME_TAKEN` lists every
  clash). Protected servers and conns need `--yes` once, and an AI agent's
  window says how many it covers. `--dry-run` shows the old and new names
  per kind and every reference that would change. `--kind` renames only
  some kinds, and `--notes` also replaces the old names in notes, as whole
  words. When the new prefix starts with the old one, a second run changes
  nothing.
- **`komando key mv OLD NEW`** renames a key; the servers that use it follow,
  and a key komando made moves its private and `.pub` files in
  `~/.komando/keys`.
- **`komando group mv OLD NEW`** renames a group on every server, conn and
  VPN in it; with a protected member it needs `--yes` once. A name that is
  another group already is refused (`GROUP_EXISTS`).
- `komando audit --since` and `--until` pick a time window: how long ago
  (`2h`, `7d`), `today`, `yesterday`, or a time (`2026-11-07`,
  `'2026-11-07 14:30'`, `2026-11-07T14:30:00Z`; without a zone, this
  computer's). With either, every match is shown, not only the newest 50,
  unless `-n` is given. They work with `--target`, `--command` and
  `--failed`.
- A company HTTP proxy is a VPN of kind `proxy`
  (`komando vpn add office proxy --address proxy.corp:3128`, its login with
  `--user` and `--password-ref`): `--via office` tunnels servers (SSH),
  databases, caches and file servers through it (CONNECT), as `socks` VPNs
  do for SOCKS proxies. `host ssh-command` gives OpenSSH the same path.
- Personal data is hidden from AI agents in what they read from protected
  servers and conns: `[hidden: email]`, `[hidden: phone]` (international
  form), `[hidden: card]` (card network prefix, length and check digit) and
  `[hidden: iban]` (check digits). It covers `db query`, `cache get` and
  `run`, `storage cat` and `ls`, `fs cat`, `exec`, `logs` and the other
  commands that show data from a target; komando's own inventory is never
  hidden. `komando config set mask_personal all` hides it everywhere, `off`
  nowhere (showing more needs `--yes`). A conn can ask for it with
  `--option mask_personal=on`, and a database conn hides whole columns with
  `--option 'mask_columns=name address'`. `--reveal`, which a person
  allows, shows the values. A `db query --write`, `cache set` or
  `cache run --write` that still holds a hidden value stops with
  `HIDDEN_VALUE`, as file writes already did.

- `komando cluster status`, `cluster ls`, `cluster events` and
  `cluster helm ls` read every cluster a selector picks (`@prod`,
  `kind:k8s`, `all`) at the same time: one row per cluster in
  `data.results` with `data.summary`, and a cluster that cannot be read
  fails alone (`PARTIAL_FAILURE`). One cluster gives the same output as
  before; commands that change a cluster stay on one.
- `komando cluster helm ls|status|history|values` read the Helm releases
  stored in a Kubernetes cluster, without the `helm` program: name,
  revision, status, chart and app version, the notes, every stored
  revision, and the values (`--all` with the chart's defaults,
  `--revision N` for an older one). It only reads; install and upgrade
  stay with helm.
- Storage conns for **Google Cloud Storage** (`gs://bucket/folder`, logged
  in like gcloud or with a service account key), **Azure Blob Storage**
  (`azblob://ACCOUNT@container/folder`, with the account key or a SAS
  token) and **WebDAV** (`webdavs://user@host/path`: Nextcloud, ownCloud, a
  NAS). `storage ls`, `cat`, `upload`, `download`, `rm`, `sync` and
  `conn test` work on them as on S3, also through `--via`. `storage link`
  makes a signed link for Google Cloud (with a service account key) and
  Azure (with the account key). Big Azure uploads go up in blocks, with no
  temporary file; WebDAV makes missing folders. Emulators take
  `?endpoint=URL`.
- **MongoDB** conns (`mongodb://`, `mongodb+srv://`, replica sets, Atlas):
  `db query` takes a command document in JSON (`{"find": ...}`,
  `{"aggregate": ...}`, `{"update": ...}`), rated before it is sent like
  SQL, so changes need `--write`, and an empty-filter delete, `drop`, user
  changes and `shutdown` need `--allow-dangerous`. `db schema` lists
  collections, or the fields of a sample with their types; `db info` gives
  version, role and sizes; `conn test` logs in. Every member is reached
  through `--via`, and `?ca=` checks a private CA.
- Redis Cluster and Sentinel: a `redis://` or `rediss://` conn with
  `?cluster=1` works on the whole cluster from one node's address
  (`cache keys` scans every master, `cache info` adds them up with the
  cluster's state), and one with `?sentinel=MASTER` reaches the master the
  Sentinels name (more Sentinels with `sentinels=`, their login with
  `sentinel_auth=same`). Valkey, ElastiCache and MemoryDB clusters work
  the same way.
- Databases and caches whose certificate comes from a private CA (a
  company CA, Amazon RDS, Azure, ElastiCache) are checked against it:
  `?ca=secret:NAME` on a `postgres://`, `mysql://`, `rediss://` or
  `memcacheds://` conn names the vault secret that holds the CA (PEM), as
  registries already allowed. The check is a full one (signed by that CA,
  naming the server), also with `sslmode=require`, and a Postgres conn then
  never goes on without TLS.
- `komando` alone opens a menu for a person at a terminal: choose Shell,
  Test, Facts, Database, VPN, List, Audit or Doctor with the arrow keys and
  Enter (`?` for help), then a server, conn or VPN from a list you can
  filter by typing. Only what has something to act on is shown; with no
  server yet, Add (and Import, when there is a `~/.ssh/config`) comes
  first. It runs the same command you could type and shows it first. AI
  agents, scripts and `komando` with any flag still get the first steps
  (or, when piped, a `USAGE` error).
- **`komando update`** replaces komando with the newest release, checked
  against the release's `checksums.txt` like the install line, and tried
  once before it takes the old program's place. `komando update --dry-run`
  says whether there is a newer version; `komando update v0.6.0` installs
  that version (going back needs a person's yes, since an older komando may
  lack safety checks; without a VERSION it never goes back). In a folder
  only root may change it stops with `NOT_WRITABLE` and gives the `sudo`
  command to run. Run as you, the update goes into the audit log; as root
  it writes nothing in `~/.komando`, so no file there ends up belonging to
  root. It tries again when GitHub answers 5xx. A komando built from source
  is not replaced (`SOURCE_BUILD`).

### Changed

- `komando import` says `nothing to import from FILE` first when it adds
  nothing, and a note about a server it did add (such as a missing
  identity file) no longer reads `not imported:`. `import ssh-config` on a
  computer with no `~/.ssh/config` says so and shows how to add a server.
- The README, Settings, Safety and SECURITY.md now agree on how to protect
  the vault: `komando secret keychain` is the recommended setup (before or
  after the first secret), and `KOMANDO_VAULT_PASS` is optional. A new
  vault takes the passphrase at its first secret; setting the variable later
  does nothing to an existing vault (`komando secret passphrase` does), which
  the docs did not say.

### Fixed

- Behind a company proxy, Kubernetes clusters, registries and the
  AnyConnect, Fortinet, GlobalProtect, F5 and Pulse VPNs could not be
  reached: they ignored `HTTPS_PROXY`, while `kubectl` and `docker` use
  it. They now go through `HTTPS_PROXY` (`HTTP_PROXY` for `http://`)
  except what `NO_PROXY` names, like storage and the secret stores already
  did. That includes `cluster exec`, `cluster forward` and `cluster shell`,
  and a kubeconfig's `proxy-url` wins for its cluster. A target reached
  with `--via` still goes out through its path. See "Behind a company
  proxy" in [Private servers and tunnels](docs/features/tunnels.md).
- `komando db query --csv` and `--tsv` printed values an AI agent should
  not see: unlike the JSON and text output, they skipped the masking of
  secrets and vault values. They are masked the same way now.
- A `rediss://` conn reached through `--via` could not connect: the Redis
  client leaves TLS out when it is given its own dialer, so it spoke plain
  Redis to the TLS port. komando's dialer now adds TLS itself, checking
  each server's own name.
- `komando host import --overwrite` deleted an existing server when the
  imported copy with the same name was refused (for example, its `--via`
  host does not exist). The server it would have replaced now stays.
- `komando import dbeaver` told you to set a password with the conn's
  name from DBeaver, even when that name was taken and the conn was added
  as `shop-2`: following it pointed your existing `shop` conn at the new
  password. The note now names the conn as it was added, and only a
  connection that was added gets one.
- An encrypted `--identity` or `--key` with no passphrase ref failed with
  `KEY_PASSPHRASE_REQUIRED` even when ssh-agent (or the macOS Keychain)
  held it. komando now finds the agent's copy by its public key (from the
  key file, `PATH.pub` or the keychain) and offers it first, as OpenSSH
  does. The error stays (`KEY_PASSPHRASE_REQUIRED`, exit 2) when the agent
  does not hold the key, and its hint names commands that work:
  `ssh-add PATH`, or `komando secret set`, `komando key add ... --passphrase-ref`,
  then `komando host edit HOST --key NAME --unset identity` (for a `--key`
  key, `komando key edit` with its real name). Before, it named
  `komando key edit <name>`, which fails for an identity file.
- The stored password goes out at most once per login, and only to a
  hidden question that asks for a password. A question about a one-time
  code, token, OTP, passcode or verification, a shown question, or the
  password asked a second time gets no answer: the login stops with
  `AUTH_FAILED` (exit 4), and the message quotes the server's question,
  cleaned, for example `web1 asks "Verification code:" (two-factor login)`.
  The hint says to log in once at a terminal with the command
  `komando host ssh-command web1` prints. `komando shell` uses the same
  login.
- Clearer login hints; codes, exit codes and JSON fields are unchanged.
  `NO_AUTH` says `ssh-add ~/.ssh/id_ed25519` when that key is encrypted and
  the agent is empty, `ssh-add` when the agent is empty, and otherwise how
  to save a password (`komando secret set web1-pass`, then
  `komando host edit web1 --password-ref secret:web1-pass`); it says
  "start ssh-agent" only when `SSH_AUTH_SOCK` is not set. `AUTH_FAILED`
  no longer suggests `komando key deploy`, which logs in the same way and
  fails too; a password-only server is told how to store a changed
  password. The sudo hint names the server instead of a literal `<host>`.
- `HOSTKEY_MISMATCH` shows the full SHA256 fingerprint the server offers
  now, next to the pinned one. A person at a terminal gets a hint worded
  for them: if you rebuilt the server, compare the fingerprint with the one
  on its console, then run `komando host trust NAME --reset`. AI agents
  and scripts keep the hint that tells them to report it.
- Ctrl-C at a question ends it. Before, a `[y/N]` question or a hidden
  prompt went on waiting and Ctrl-C showed nothing. Now Ctrl-C at a
  `[y/N]` question or a typed name is a no (`cancelled: ...`, `nothing was
  changed`, exit 6), and at a hidden prompt (`secret set`, `secret check`,
  a VPN password) the command stops with `CANCELLED`, exit 1, with echo on
  again. Later questions in the same command are not asked. Ctrl-D at a
  `[y/N]` question is a no and ends the line.
- A paste of more than one line at a hidden prompt stores nothing. Before,
  only the first line was read and the shell ran the others as commands
  once komando ended, showing the secret and saving it in the shell's
  history. Now the other lines are thrown away and komando stops with a
  `USAGE` error (exit 2) that points to `komando secret set NAME < FILE`.
- VPN logins with komando's own clients (AnyConnect, Fortinet,
  GlobalProtect, F5, Pulse, OpenVPN, IPsec) ask the same way: Ctrl-C
  works, a paste of more than one line is refused, and the prompt text a
  VPN server sends keeps its lines but loses control characters. A Pulse
  realm or region choice shows numbered lines, takes the number or the
  name, and asks again after a typo (up to 3 times) instead of ending the
  login. The Pulse sign-in notice asks `Accept the sign-in notice? [y/N]`
  and takes y or yes in any case.

### Security

- **`--read-only` on a protected server or conn is now an allowlist, not a
  denylist.** Before, a protected target let any command komando did not
  recognise skip `--yes`, so an unknown program that changes things could
  pass. Now `--read-only` skips the confirmation only for commands komando
  knows read (`cat`, `ls`, `tail`, `df`, `ps`, `grep`, `journalctl` and
  `systemctl status`, `docker ps`/`logs`, `kubectl get`/`describe`, `find`
  without `-delete`/`-exec`, and the like); anything else takes the normal
  `--yes` path with a person's approval. Unprotected targets are unchanged.
  Affects `exec`, `script`, `job start` and read-only recipes.
- **An `--os-mode` OpenVPN profile is now rewritten into a canonical form
  and handed to `openvpn` on its input, never written to a file.** komando
  parses the `.ovpn`, refuses anything its checker and OpenVPN could read
  differently (backslash escapes, stray quotes, over-long lines, odd inline
  tags, control characters), and passes `openvpn` only the directives it
  checked, with `--script-security 1` on the command line so the root
  process runs no user programs. A profile komando accepted before may now
  be refused if it relies on one of those tricks.
- **`komando update` follows release redirects only while they stay on
  HTTPS**, so the download can never be pulled over plain HTTP.
- An AI agent that sends a secret somewhere needs `--yes`, and komando's
  window names the secret and the place (`SECRET_DESTINATION`, exit 6):
  `{{secret:NAME}}` in `fs write` and `fs replace`, `exec --env
  K=secret:NAME` and `job start --env`, `db user add` and `db user passwd`,
  and a password reference (`secret:`, `env:`, `file:`, ...) that `host
  add`, `host edit`, `conn add`, `conn edit`, `import csv` or another import
  attaches to a server or conn, or a server or conn with one that moves to
  another address, port, `--via` path or proxy command. Before, an agent
  could put a vault value on a server it controls, where it can come back
  in a form masking does not know. People and scripts are not asked. An
  agent's dry run reads no secret: it keeps `{{secret:NAME}}` as written.
- No password reference and no `{{secret:NAME}}` reads the approval code's
  key (`RESERVED_SECRET`), for anyone. Before, only the `secret` commands
  refused it.
- An AI agent that adds a conn whose URL turns its network protection down
  (`sslmode=disable`, `allow` or `prefer`; MySQL `tls=false`, `preferred`
  or `skip-verify`; `tls=false` or `tls=skip-verify` for a registry or
  FTPS; FTP `insecure=1`), or edits a conn so that it does (also
  `rediss://` to `redis://`), needs `--yes` and a person's yes
  (`SAFETY_SETTING`).
- An AI agent's command with a `KOMANDO_HOME` other than `~/.komando`
  needs `--yes` and a person's yes, every time (`SAFETY_SETTING`): in a new
  folder komando knew none of the protected servers, deny rules or host
  keys, and wrote the audit log elsewhere. A link to `~/.komando` counts as
  the usual folder. The guard (`komando guide install`) now also stops
  shell lines that set, export or unset `KOMANDO_HOME`.
- The vault key in the OS keychain is read with the system's own tool on
  macOS and with `secret-tool` from `/usr/bin`, `/bin` or `/usr/local/bin`
  on Linux, never through `PATH`, as the approval window's tools already
  were.
- `tunnel start` hands `KOMANDO_VAULT_PASS` to its background process on
  stdin instead of in its environment, where any program of the user could
  read it for as long as the tunnel runs.
- For an AI agent, audit records add `os_user` (the computer account, read
  from the system) and `actor_claimed: true` when the name comes from
  `KOMANDO_ACTOR`, which the agent's environment can set to anything.
  `komando audit -o text` shows such a line as `Claude Code (as NAME)`.
- `fs replace --regex` with `{{secret:NAME}}` writes a `$` in the secret
  as it is; before, `$1` in a password was read as a group.
- A vault value given to a remote command (`-e DB_PASS=secret:NAME`, or a
  server's `--env` with `secret:`) reaches the command on its input, not
  on its command line. Before, every user of the server could read it in
  `ps` while the command ran, and with `--sudo` it was written to sudo's
  log. Other values are unchanged. A vault value longer than 4000
  characters cannot go through `--pty` and is refused there. `job start`
  now writes the job's environment file from its input too; before, the
  values were on the command line while the job was set up.
- The first time komando trusts a server's SSH host key
  (`host_key_policy accept-new`, the default), it says so on stderr with
  the SHA256 fingerprint and how to compare it with the server's own, and
  writes it to the audit log (`host.key-pinned`). The servers page shows
  how to check keys before the first connection.
- IKEv1 (`l2tp`, `ipsec`) offers only AES with SHA-256 or SHA-1 and DH
  groups 14 and 19, and the server may only choose what was offered.
  Before, komando also offered 3DES and DH groups 2 and 5, and accepted a
  suite it had not offered. A server that only speaks those old ciphers
  now stops with an error whose hint names
  `komando vpn edit NAME --legacy-crypto`, which allows them for that VPN
  again (after the strong ones) and needs a person's yes. Cisco-style
  IPsec with a group name (aggressive mode) gets a warning in the session
  log and in `komando doctor`: anyone who sees that login can guess the
  group password offline.
- L2TP no longer sends your password with PAP when the server asks for
  it: komando asks for MS-CHAPv2 instead, and a server that insists on
  PAP stops with an error that says why.
  `komando vpn edit NAME --allow-pap` allows PAP for that VPN; it needs a
  person's yes.
  `komando doctor` lists VPNs with either setting on.
- komando's OpenVPN client wants the server's certificate to be marked for
  a server (serverAuth, or nsCertType server) even when the profile has no
  `remote-cert-tls server`, so another user's certificate from the same CA
  cannot pretend to be the server. A profile can name the server with
  `verify-x509-name` instead; the error shows the line to add. A profile
  without either check gets a warning in the session log.
- `komando doctor` explains why each database or cache conn without
  checked TLS is at risk (for example, the MySQL 8 login over a plain
  connection can be tricked into giving away the password) and prints the
  `komando conn edit NAME --url ...` line that adds `sslmode=verify-full`,
  `tls=true`, `rediss://` or `memcacheds://`. Saved conns keep working as
  they are. When TLS stops a connection, the hint names what to do and
  the weaker setting with its cost.

## [0.6.0] - 2026-11-08

### Highlights

- **Lists are sorted by name, as one list:** servers, conns and VPNs share
  one A-Z order in `list` and `test`, and lists a server sends (`fs ls`,
  `docker ps`, `registry ls` and more) are sorted too. Scripts that relied
  on servers coming first see a new order.

### Changed

- Lists are sorted by name, as one list. `list` (and `host`, `conn` and
  `vpn list`) and `test` put servers, conns and VPNs in one A-Z order
  instead of all servers first; the KIND column tells them apart.
  `recipe list` puts your saved recipes among the built-in ones (the
  category still says `saved`), `group list` shows groups and tags
  together, and `policy list` sorts the rules of each kind by ID. Lists a
  server sends in its own order are sorted too: `fs ls`, `storage ls` on
  SFTP and FTP, `user list`, `svc list`, `docker ps`, `docker stats`,
  `docker images` (docker puts the newest first) and `registry ls`. Lists
  without names keep their order: `job list` and `tunnel list` by start
  time, `cron list` as in the crontab.

## [0.5.0] - 2026-11-08

### Highlights

- **`?resolve=IP` for registry and S3 conns**, like `curl --resolve`: reach
  a registry whose public DNS is wrong or missing straight from your
  computer, without `--via` a server that has the right `/etc/hosts`.
- **Secrets named in a conn URL count as used** (`?ca=secret:NAME`):
  `secret rm` no longer deletes them, and `secret mv` and `export` follow.
- **`doctor` finds untidy conns:** a shared protected password, duplicate
  conns, and an unprotected conn of a protected server.
- **`sudo sh install.sh` installs komando owned by root.**

### Added

- Registry and S3 conns take `?resolve=IP` (or `IP:PORT`), like
  `curl --resolve`: komando connects to that address instead of the one DNS
  gives for the name. TLS keeps using the name in the URL, so
  `?ca=secret:NAME` and `?tls=skip-verify` work as they do without it. This
  helps when a registry's public DNS is wrong or missing: before, the only
  way was `--via` a server whose `/etc/hosts` had the right address. With
  `--via`, the last server connects to the IP. `komando test` and `tunnel`
  use it too, and so does `cert check` for an S3 conn. A value that is not
  an IP address is refused with `USAGE`.

### Changed

- `doctor` warns about conns worth a look: an unprotected conn that shares
  its password secret with a protected server or conn, two conns with the
  same kind, URL and `--via`, and an unprotected conn with the label
  `host=SERVER` of a protected server. Each warning says the command that
  fixes it.
- `host show @group` (or another selector where one name is expected) says
  that the command takes one name and points at `komando list @group` and
  `komando export @group`, instead of a bare "not found".

### Fixed

- A secret that only a conn URL names, such as a registry's
  `?ca=secret:NAME`, counts as used: `secret list` shows the conn under
  `used_by`, `secret rm` refuses it (`SECRET_IN_USE`), `secret mv` changes
  the URL too, `export` lists it in `secrets_needed`, and `doctor` warns
  when it is not in the vault. Before, `secret rm` deleted it and broke the
  conn, and `secret mv` left the URL on the old name.
- A database that times out in the checks right after connecting (a slow
  VPN) said `connecting to  timed out`, without the address. The message
  names the address, and the `--via` path when there is one:
  `connecting to 10.0.0.5:5432 via office-vpn timed out`.
- `sudo sh install.sh` installed komando owned by uid 1001, the user that
  built the release, instead of root. It now extracts with
  `--no-same-owner`. If you installed with sudo, fix the owner once:
  `sudo chown root:wheel /usr/local/bin/komando` (Linux: `root:root`).

## [0.4.0] - 2026-11-07

### Highlights

- **Clearer for people at a terminal:** `komando` alone shows three first
  steps instead of the full help, typos get "did you mean", and results
  of a change say what happened ("added web2") instead of a list of fields.
- **FTP and FTPS keep going** when the server drops a connection in the
  middle of a command: komando logs in again once and repeats it.
- **For scripts and agents:** piped `komando` alone, or a group such as
  `komando db` without its sub-command, now fails with `USAGE` (exit 2),
  and `komando test` on one target gives that target's own error code.
- **BREAKING exit codes:** `NO_AUTH` exits 4 (was 2) and
  `SECRET_UNRESOLVED` exits 3 everywhere; scripts that check them must be
  updated.

### Added

- Release archives include `THIRD_PARTY_LICENSES`: the license texts and
  NOTICE files of the Go modules and the Go standard library built into
  komando (`make licenses` writes it alone).
- `install.sh` installs one version with `KOMANDO_VERSION=vX.Y.Z`.
- The README has Update, Uninstall and "Something wrong?" sections, and
  says how to protect the vault key (`komando secret keychain`).
- The docs say how to get the AI agent seatbelts (secrets hidden in output,
  a person allows `--yes`) for agents komando does not know by name: set
  `KOMANDO_AGENT=1` in the agent's environment.

### Changed

- **BREAKING: exit codes.** Scripts and agents that check komando's exit
  codes must be updated. `NO_AUTH` (a server with no key, identity or password) now
  exits 4 like `AUTH_FAILED`, not 2. `SECRET_UNRESOLVED` (a password
  reference that cannot be read) exits 3 everywhere; it was 2 for servers
  and 1 for conns and registry CAs. The agent guide's error table now says
  `PARTIAL_FAILURE` exits with the worst code among the failed servers.
- `komando` with no arguments prints the first steps; `komando --help`
  still lists every command.
- A mistyped command or flag says what was meant, on one line:
  `unknown command "exce"; did you mean exec?`,
  `unknown flag: --tiemout; did you mean --timeout?`. The hint points at
  the help of the command meant.
- A usage error without its own hint now shows the command's example and
  its `--help`, instead of the same hint for every command.
- Text output of a change starts with what happened (`added web2`,
  `changed web2`, `web2: nothing to change`, `would add web2 (dry run)`),
  then the record without its timestamps. Records show `name` first, and
  times in local time with the zone instead of UTC RFC3339. JSON is
  unchanged.
- Counts read as words: "1 server", "3 servers", "both failed",
  "all 5 failed", instead of "server(s)" and "2 of 2 failed".
- `komando test` on one target fails with that target's own error code
  (for example `CONNECTION_REFUSED`), as `exec` already did, instead of
  `PARTIAL_FAILURE`.
- `komando list` shows `yes` or `-` under PROTECTED instead of
  `true`/`false`.
- Every command has at least one example in `--help`; a test checks that
  each example uses commands and flags that exist.
- `komando --help` fits 80 columns: shorter one-line descriptions (the
  full sentence stays in the command's own `--help`) and shorter global
  flag texts.
- A sub-command's `--help` lists the four global flags that matter
  (`--dry-run`, `-o`, `--timeout`, `--yes`) instead of all eleven;
  `komando --help` still lists every one.
- `config set` says what changed: `parallel: 10 → 5`, or
  `parallel: already 5`. JSON is unchanged.
- `policy list -o text` is a table of what each rule stops, with the note
  that the rules are guardrails, not a security boundary; the regular
  expressions stay in `-o json`.
- Piped (JSON) output for `komando` alone, or a group such as `komando db`
  without its sub-command, is a `USAGE` envelope (exit 2) that names the
  sub-commands, instead of help text. In a terminal nothing changed.
- Hints that were questions now say what to do: a refused SSH connection
  suggests checking sshd and `komando host show NAME`.

### Fixed

- `komando export -o text` showed `secrets_needed: [hidden]` for an empty
  list: names of secrets and `-` are not secret values.
- FTP and FTPS (`storage`, `upload`, `download`, `sync` on an `ftp://` or
  `ftps://` conn): when the server drops a connection in the middle of a
  command (EOF, reset), komando logs in again once and repeats the command,
  instead of stopping with `STORAGE_CONNECT`. It never repeats after an FTP
  error reply, a TLS error or a timeout, nor a download that already wrote
  bytes, nor an upload from a source that cannot start over (a pipe). A
  `rm` whose repeat finds the file gone counts as done.
- `install.sh` no longer installs into `~/.local/bin` when
  `KOMANDO_INSTALL_DIR` is set but cannot be written: it creates the
  folder, or stops with a message.

### Security

- Downloads by an AI agent (`download`, `sync`, `storage download`, also
  to stdout) save text files the way `fs cat` shows them, with secret
  values as `[hidden]`. Before, they gave the agent the real file.
- `upload` and `sync` refuse a file that still holds `[hidden]` or
  `[secret:NAME]`, as `fs write` does, so a masked copy never replaces the
  real values.
- `fs cat` and `fs replace` now hide Redis passwords (`requirepass`,
  `masterauth`, ACL rules) as other output does. Before, `fs replace`
  could confirm a guessed password and `fs cat` returned the file's hash.
- `exec --read-only` checks the SQL in `psql -c`, `mysql -e` and SQL fed in
  with `--stdin-file` (the same rules as `db query`), and the commands in
  `redis-cli`, `valkey-cli` and `keydb-cli` (the same as `cache run`). It
  also catches `sort -o`, `uniq IN OUT`, `split`, `openssl -out`, `date -s`,
  `hostname NAME`, `dmesg -C` and `less +CMD`.
- The danger check now stops `bash --rcfile FILE -c ...`, `ufw --force
  reset`, `iptables -P INPUT DROP`, `cp`, `mv`, `tee`, `truncate` or `dd`
  onto `/etc/passwd`, `/etc/shadow` or `/etc/sudoers`, `echo '...' | sh`
  (the text is checked like `sh -c`) and `base64 -d | sh`.
- `secret set` checks that `KOMANDO_VAULT_PASS` opens the secrets already
  stored; a mistyped passphrase no longer saves a secret under a second key.
  A missing `vault.key` is no longer replaced by a new one while secrets
  need it: komando asks you to restore it.

## [0.3.1] - 2026-11-07

### Highlights

- **Rebuilt a group of servers?** `komando host trust @group --reset --yes`
  accepts all their new keys after one yes, instead of one per server.
- **New servers that are still starting:** `komando test @new --wait 5m`
  waits until they answer, instead of a sleep loop.
- **AI agents read output more simply:** the guide tells them to use `-o
  text` when they only want to read what a command printed.

### Added

- `komando host trust TARGET` takes many servers (`@group`, `tag:`,
  `'web*'`, `a,b`): after a rebuild of a whole group, `--reset` replaces
  every changed key after ONE yes that names each server with its new
  fingerprint, instead of one yes per server. `data.results` has each
  server's `fingerprint` and `old_fingerprints`. A changed key is still
  refused without `--reset`; `host trust NAME` answers as before.

- `komando test TARGET --wait 5m` waits for new servers: it tests again
  every few seconds until every target passes or the time is up (right
  after creating or rebuilding cloud servers, instead of a sleep loop).
  It does not wait out a changed host key or a refused login: those fail at
  once. `data.waited_ms` says how long it waited.

### Changed

- `komando host rm` says which servers' pinned host keys it keeps
  (`host_keys_kept`, `note`): a server added again at the same address must
  show the same key, so `rm` plus `add` is no way around
  `HOSTKEY_MISMATCH`.

- The agent guide (`komando guide`), the skill and the output docs say
  when to use `-o text`: to read a command's output, instead of pulling
  `stdout` out of the JSON. JSON stays the default for branching on each
  server's exit code or error.

### Fixed

- `--help` examples for `cluster` commands now use `--namespace`; `-n` is
  `--limit` in komando, so the old examples failed when copied. `import
  --help` no longer shows "(default -)", and `komando --help` and `conn
  --help` now say that clusters and registries are conns too.

## [0.3.0] - 2026-11-07

### Highlights

- **New license.** komando is now under the AGPL-3.0, with a commercial
  license for closed-source use. It stays free to use for any purpose.
- **More VPNs built in.** L2TP/IPsec, Cisco-style IPsec (XAUTH) and IKEv2
  work without strongSwan, OS VPN settings or admin rights.
- **Patch rounds.** `pkg security` installs only security updates, one
  server at a time, and checks each server before and after. `cert check`
  shows when certificates expire, `docker prune` previews what it would
  delete, and `reboot` restarts servers one at a time and waits for them.
- **Safer for AI agents.** A full security review brought fixes for SQL,
  database restores, Redis passwords, clusters and `--read-only`.
- **Easier inventory.** Rename servers, conns, VPNs and secrets (`mv`),
  import servers from a spreadsheet (`import csv`) and edit many at once.

### Changed

- **License: komando is now under the GNU Affero General Public License
  v3.0 (AGPL-3.0)** instead of MIT. You can still use it for free, for any
  purpose. If you change komando and give it to others, or let them use it
  over a network, you must share your version's source code under the same
  license. A [commercial license](COMMERCIAL_LICENSE.md) is available for
  closed-source use. Contributors now sign a short
  [Contributor License Agreement](CLA.md) once. v0.1.0 and v0.2.0 stay
  under MIT.

- The built-in recipes `cert-expiry`, `certbot-certs` and `docker-prune`
  are gone: `komando cert check` and `komando docker prune` do the same
  better (`docker-prune` skipped the preview and the `--allow-dangerous`
  question). Running one of those names says which command to use; a
  saved recipe of the same name still works.

- `komando facts` and `komando pkg security` read the server's state with
  the same check, so they agree: `facts` now also sees a newer kernel that
  needrestart reports (`reboot_required`, `reboot_packages: ["kernel"]`)
  and, on dnf/yum servers, the services that need a restart (from
  `needs-restarting -s`). `pkg security` now has `os_support` and warns on
  an OS past end of life, where an empty list does not mean the server is
  safe.

- `komando vpn status`: `last_end` now says when the session ended and how
  long it ran. When an L2TP server ends the session, it also says how long
  the link had no traffic (a server idle timeout?), and the log shows the
  server's own reason (StopCCN/CDN result, LCP Terminate text).

- Servers behind the same jump hosts share one connection to them within a
  command: `exec -P 10` through a bastion logs in to it once (OpenSSH's
  ControlMaster), staying under its `MaxStartups`. A broken shared path is
  opened again once.

- A protected server stays protected under another name: before any
  change, komando also compares the IP addresses names resolve to on this
  computer, so `db.internal` is the protected `10.0.0.5` (hosts and conns,
  same port). Names only a jump host knows are compared as text.

- A person is asked about a safety change (for example a recipe replaced by
  a read-only one) before komando locks its state file, so other komando
  commands do not wait for the answer.

- `cache run` text output shows map entries as `name: value` (was `name =>
  value`). For agents, a RESP2 `HGETALL` reply is shown as a map, so
  secret-named fields are hidden as over RESP3.

- When a script command times out, the hint no longer says to raise
  `--timeout`; it says the script may still be running and names `SCRIPT
  KILL` or `FUNCTION KILL`.

- Approval window: line breaks, tabs, control characters, long runs of
  spaces, blank-drawing letters (U+3164 ...) and combining marks show as
  $'...' escapes, so multi-line `fs replace` edits on protected hosts can be
  approved; bidi and zero-width characters are still refused.

- Error and hint lines show colour/conceal escapes and carriage returns as
  \e and \r.

- A saved read-only recipe that no longer passes the read-only check runs as
  a change (protected servers ask for --yes) instead of being blocked.

- `--backup` copies add up next to the file; clean them up with `fs rm`.

- An SSH connection that stops answering (for example a VPN that dropped
  silently) is closed after about a minute without an answer, so commands
  report the loss instead of waiting until `--timeout`.

- `host edit --rename` and `conn edit --rename` are deprecated in favour of
  `host mv` / `conn mv`.

- The approval window for protected changes says which protected entries the
  command touches.

- Imports refuse a server whose `key` is not in komando's keychain.

- The hidden `secret set` prompt drops text typed or pasted before it
  appeared, and says so; it strips bracketed-paste marks.

- `komando facts` reports values it cannot read as `null` instead of
  `0`/`false`: `reboot_required` is `null` where it cannot be checked, and
  an unsupported OS shows `updates.security: null` with a warning.

### Added

- `komando schema` says what each command does: `kind` is `read`,
  `change` or `depends`, and `kind_note` says on what for `depends`
  (`exec` changes things unless `--read-only`, `db query` only reads
  unless `--write`). Agents can see it before they run a command.

- `make e2e` also runs `facts`, `pkg security` (with a real `--apply`) and
  `pkg` against Rocky Linux 9 (dnf) and Amazon Linux 2 (yum) servers, and
  compares every answer with the native `dnf`/`yum`/`rpm` on the same
  server (`test/e2e/rhel`, `test/e2e/checks/rhel.sh`).

- Registry conns (`registry://`, `oci://`) take TLS options:
  `?ca=secret:NAME` trusts a private CA (PEM in the vault), or pins the
  registry's own certificate when the CA is not at hand, and keeps the
  certificate check on; `?tls=skip-verify` uses HTTPS without the check
  (like Docker's `insecure-registries`; `komando doctor` warns about it,
  also with `--via`). A refused certificate is now `REGISTRY_TLS` (not
  `REGISTRY_UNREACHABLE`), with a hint that names `ca=` first. Unknown
  registry URL options and `tls=` values are refused instead of ignored.
  With `--via`, the last server looks the registry's name up (its
  `/etc/hosts` applies); the certificate check and `Host` stay on the name.

- L2TP/IPsec (`l2tp`), Cisco-style IPsec with a group name and XAUTH login
  (`ipsec`, also `cisco`) and IKEv2 (`ikev2`, pre-shared key or EAP-MSCHAPv2
  login with the server's certificate checked) are built into komando:
  komando's own IKEv1, IKEv2, ESP-in-UDP, L2TP and PPP, so they need no
  strongSwan, no OS VPN settings and no admin rights, and the computer's
  network stays as it is. New `vpn add`/`vpn edit` flags: `--server`,
  `--psk-ref`, `--id`, `--remote-id`, `--ca`. Tested against strongSwan 5.9
  and xl2tpd, rekeys included (`make e2e-ipsec`). Before, these kinds were
  only a name for `system`.

- `komando vpn status` shows why a VPN's last session ended (`last_end`),
  and for `l2tp`, `ipsec` and `ikev2` the last lines of its log
  (`last_log`), so an agent can tell why without reading `~/.komando`.

- `db dump --on HOST` runs pg_dump or mysqldump on a server you choose,
  whatever the conn's own path (for example a conn through a VPN), so
  `--format custom` works there too. It runs at low priority (nice, ionice),
  keeps the password in the tool's environment and streams the backup back
  over SSH; `runs_on` and `low_priority` in the answer and the audit say
  where and how. `db restore --on HOST` loads a PostgreSQL archive with
  pg_restore there, behind the same `--allow-dangerous` gate.

- New errors with hints: `TOOL_TOO_OLD` (pg_dump older than the database
  server, or pg_restore older than the archive) and `CONN_UNREACHABLE` (the
  tool cannot reach the database from that server, with how to add a
  127.0.0.1 conn through it).

- `komando reboot TARGET`: reboots servers one at a time, waits for each to
  answer again and checks it really started anew (boot id). A server that
  does not come back stops the rest. Destructive: needs `--allow-dangerous`.

- `komando registry prune CONN REPO --keep N [--older-than 30d] [--match RE]`:
  deletes old images, never one a kept tag points at (`latest` always
  stays). `registry inspect` now gives a multi-platform image's build date.

- `komando import aws`: one S3 storage conn per bucket of each profile in
  `~/.aws/config` (and the credentials file). The conns use the profile, so
  no key is copied and SSO or roles keep working.

- memcached conns (`memcached://`, `memcacheds://` for TLS, the text
  protocol's login): `cache get`, `set`, `rm`, `keys`, `info` and `run` work
  like they do for Redis, with the same safety rules (`flush_all` needs
  `--allow-dangerous`). komando speaks the protocol itself.

- `komando db user ls|add|passwd|rm`, `db grant`, `db revoke` and `db grants`
  for PostgreSQL and MySQL/MariaDB. Passwords come from a secret reference
  and are never shown or audited; PostgreSQL gets a SCRAM-SHA-256 verifier
  computed by komando, so the password never reaches the server.

- `komando config set audit_syslog tls://HOST:6514` (or `udp://`, `tcp://`):
  each audit record also goes to a log server or SIEM, as RFC 5424 syslog.
  Changing it needs `--yes`.

- `komando secret keychain`: the vault key moves from `vault.key` into the
  OS keychain (macOS keychain, Linux Secret Service), so a backup of
  `~/.komando` no longer opens the vault. `--off --yes` moves it back.
  `doctor` names it.

- `komando config approval-code`: komando's "Allow once" window then also
  asks for the 6-digit code from your authenticator app (TOTP), a second
  factor for an AI agent's `--yes`, `--allow-dangerous` and `--reveal`. Only a
  person at a terminal can turn it on; turning it off needs that code too.

- The guard that keeps AI agents away from secret files on this computer now
  also works for Cursor, Gemini CLI and Codex: `komando guide install` adds
  it to `.cursor/hooks.json`, `.gemini/settings.json` and `.codex/hooks.json`
  when those folders exist (Codex asks you to approve it once in `/hooks`).

- `komando svc daemon-reload TARGET`: reloads unit files after you write
  one, and names units that still need a reload.

- `komando job wait` takes several job IDs and waits for all of them, with
  one result per job and a summary; the exit code is the worst one.

- `komando job start --sudo` works on servers whose sudo needs a password
  (`--sudo-ref`). The password is sent as input, never on a command line,
  and the job deletes it as soon as it starts.

- `komando host mv OLD NEW`, `conn mv` and `vpn mv` rename an entry and
  update every reference to it (`--via` paths, jobs, tunnels) in one step;
  renaming a protected entry needs `--yes`.

- `komando host edit` takes several names and targets (`host edit @ubuntu
  --sudo-ref secret:ubuntu-sudo`); one `--yes` and one approval window,
  which lists every server and which are protected, cover the whole command.

- `komando import csv FILE` adds servers from a spreadsheet; every row is
  checked before anything is written.

- `komando secret mv OLD NEW` renames a secret and every server, conn, key
  and VPN reference to it, without showing the value. `secret cp OLD NEW`
  copies one inside the vault.

- `komando secret check NAME`: a person compares a value with the stored one
  without seeing either; refused for AI agents (`NEEDS_PERSON`).

- `secret set` and `secret get` warn when a value starts or ends with a
  space or tab, ends with a line break, or holds control characters.

- `komando facts` reports whether the OS still gets security updates
  (`os_support`: supported, extended through Ubuntu Pro ESM or Debian LTS,
  unsupported, unknown), pending and security updates with the package index
  age, reboot-required packages, services needing a restart, passwordless
  sudo, Docker version, Swarm role and running containers, PM2 daemons and
  apps, listening ports with their programs, hand-made systemd units, and
  `warnings`. It also has a short text view.

- `komando pkg security TARGET` lists pending security updates with each
  server's state (running containers, failed units, pending updates, reboot
  required, services needing a restart). `--apply` installs only security
  updates, one server at a time, compares each server before and after and
  stops the round on an unexpected change (`UNEXPECTED_CHANGE`;
  `--keep-going` to continue). It never reboots.

- `komando cert check TARGET...` shows when TLS certificates expire: on
  servers (certbot, nginx, haproxy, apache, `--path`; only the certificate
  part of a file is read) and for websites and TLS conns (directly or
  through `--via`, with a trust check), plus certbot renewal state. `--warn`
  (default 30d) flags certificates expiring soon; problems exit 1 with
  `CERT_PROBLEMS`.

- `komando docker prune TARGET` with `--older-than`, `--all` and
  `--volumes`. `--dry-run` lists the stopped containers, images, volumes and
  build cache that would be removed, with sizes and a total. The real run
  needs `--allow-dangerous`.

- komando's own restore of plain SQL skips pg_dump 17's `SET
  transaction_timeout` on PostgreSQL servers older than 17, so such backups
  restore there.

### Security

- Updated `github.com/klauspost/compress` to v1.20.2 (GO-2026-6865: a
  crafted compressed frame could crash komando during a VPN session).

Fixes from the full security review of 2026-11-04.

- komando db refuses SET NAMES, SET CHARACTER SET, client_encoding and
  character_set_client changes (SQL_STRING_RULES), and refuses a connection
  whose client character set can hide a backslash (SJIS, GBK, BIG5, GB18030,
  UHC, JOHAB, cp932).

- MySQL `--` before 0x7f is read as a comment the way the server reads it;
  `--` before a non-ASCII byte is refused (SQL_HIDDEN_CODE).

- In MySQL only known transactional statements (SELECT, INSERT, UPDATE,
  DELETE, REPLACE, WITH, VALUES, TABLE, SHOW, DESCRIBE, EXPLAIN, HELP, USE,
  DO, HANDLER, SET) run inside komando's transaction; everything else,
  including CHECK TABLE, CACHE INDEX, replication START/STOP/CHANGE, IMPORT
  TABLE, CLONE, BACKUP STAGE and XA, must be sent alone, needs --write, and
  a dry run reports it without running it.

- A dry run no longer executes statements a rollback does not undo (ending
  sessions, COPY ... PROGRAM, server files, dblink, server config,
  set_config with a computed name, DO, CALL, EXECUTE, setval); they are
  reported as skipped.

- `db query --write --dry-run` runs nothing when the real run would be
  blocked (destructive SQL without --allow-dangerous, or a protected conn
  without --yes); it shows the plan and meta.would_be_blocked.

- Postgres COMMIT AND CHAIN hidden from the classifier is now caught
  (SQL_TX_CONTROL) before the next statement runs.

- `db dump --table` refuses values that start with `-`; mysqldump read them
  as options on the --via server (e.g. --result-file could overwrite files).

- `db restore` names SQL that runs programs, touches server files, changes
  server config or privileges, or cannot be inspected (sql-program,
  sql-server-file, sql-server-config, sql-privileges, sql-opaque,
  sql-remote, sql-kill) next to db-restore in the approval and
  POLICY_BLOCKED, with the line where each first appears.

- `cache run` now needs `--write --allow-dangerous` for read-only scripts
  (`EVAL_RO`, `EVALSHA_RO`, `FCALL_RO`) and for module code (`TFCALL`,
  `TFCALLASYNC`, `RG.PYEXECUTE`, `RG.TRIGGER`, `RG.TRIGGERONKEY`), because
  each can block the server or run code komando cannot inspect.

- `FUNCTION LOAD REPLACE`, `TFUNCTION LOAD REPLACE`, `TFUNCTION DELETE` and
  `RG.UNREGISTER` count as `redis-scripts` (destructive).

- AI agents no longer see Redis passwords: `CONFIG GET` and `SENTINEL CONFIG
  GET` values of requirepass, masterauth, primaryauth, tls-*-pass and
  sentinel-pass, and the password hashes in `ACL LIST` and `ACL GETUSER`,
  show as `[hidden]`, also when the password is a word like `yes`.

- Output masking now also hides Redis passwords written the Redis way
  (`requirepass pw`, `sentinel auth-pass mymaster pw`, ACL `>pw` and
  `#hash`), as seen through `fs read` of redis.conf or users.acl, grep, or
  redis-cli `CONFIG GET` over `exec`.

- Cluster run: an AI agent's `get secret -o yaml|json` is a read, since the
  values show as hidden; it no longer asks the person for --allow-dangerous.

- Cluster run / cluster apply: a file that still holds a value komando hid
  ([hidden], (hidden)) is refused with HIDDEN_VALUE before anything is sent,
  so a get-edit-apply round trip cannot overwrite a password with the
  marker.

- Cluster run: an AI agent cannot send komando's own folder, or files that
  are secrets by name (unless --reveal), to the cluster through -f,
  --from-file or cp (SENSITIVE_FILE).

- Cluster run: an empty object name (delete pod/, delete pod "",
  metadata.name: "") is refused instead of deleting the whole collection.

- Cluster run cp: never writes into a .git folder; copied files keep their
  exec bit like kubectl cp, never setuid, setgid or world-write.

- Swarm: --mount read as CSV, host-folder volumes (volume-opt device, volume
  create --opt device=), --volumes-from, --network/--net host, --cgroupns
  host, --pid container:, --device-cgroup-rule, credential folders even
  read-only (/root, /home/USER, .ssh, /etc/kubernetes, /var/lib/kubelet,
  shadow, etcd, rancher), /opt and /var/spool, and plugin create|enable|set
  now need --allow-dangerous.

- Kubeconfig login programs: a kubeconfig a person imported (or allowed) is
  trusted for its program and server, so agents no longer get a window on
  every read; a change in the vault asks again.

- Approval window: names the program a kubeconfig login runs, and a yes
  given for something else does not cover it.

- Cluster exec/shell/forward --dry-run report the login-program stop the
  real run would meet.

- komando counts an AI agent's variable as present even when it is empty,
  and the agent guard now also stops env flag clusters, GNU long-option
  prefixes and env -S, exec -c, read/printf -v/mapfile/for loops that set
  the variables, brace/glob/$-computed names, statements that start with a
  keyword, more wrappers (timeout, setsid, stdbuf, chrt, busybox, ...),
  `sudo komando` without -E, `bash -lc`/`sh -ec` scripts and quoted heredocs
  fed to a shell.

- An AI agent's local reads, file: references and the guard catch
  ~/.KOMANDO-style case variants on macOS and Windows, hard links to
  komando's data or private keys, and any /proc/.../environ path (refused
  even with --reveal).

- `komando sync` of a folder checks each file for an AI agent, as `cp -r`
  does; komando's own data is never uploaded, even with --reveal.

- The agent guard stops recursive reads and archives of a folder that holds
  komando's data (grep -r ~, rg, tar -C ~, zip -r, cp -r, find -exec, the
  Grep tool in the home folder), follows tar/git -C, sees through $(echo
  ...) substitutions and expands ~user.

- `--read-only` now reads shell scripts the way bash does: options after
  `-c` (`bash -c -- '...'`), arguments a script gets (`sh -c '...' "$0"`),
  comments, here-documents, `case` inside `$( )` and brace expansion
  (`{rm,-rf,/x}`). A command it cannot read (an unclosed quote) is refused.

- Under `--read-only`, an argument that is only known when the command runs
  (`find /data $X`, `xargs find`) is refused for commands whose arguments
  decide what they do. `-e` values are filled in first.

- Under `--read-only`, setting a variable that runs code (BASH_ENV, PS4,
  PROMPT_COMMAND, LD_PRELOAD, PAGER, GIT_SSH_COMMAND, BASH_FUNC_*) is
  refused, whether inline, through env or sudo, through export, or with -e.

- `--read-only` now catches more commands that write or run commands: git
  -c, sed e/w, gawk --source and @f(), tar --checkpoint-action and extract,
  psql \! and \o, mysql system and tee, vim, script, sg, hash -p,
  gzip/xz/unzip/patch on files, curl -o/-O/-d/-X POST, wget saving a file,
  sqlite3, crontab FILE, docker/kubectl exec, and git branch/tag/config
  changes. Subcommands are now found after global options (`kubectl -n prod
  delete`, `iptables -t nat -A`). New wrappers: chrt, taskset, numactl,
  prlimit, fakeroot, faketime.

- `pkg rm` now treats openssh-server.x86_64, sudo.noarch and other name.arch
  spellings (also after a version) as essential, and apt patterns such as
  `openssh.server` that would pick an essential package. All need
  --allow-dangerous.

- Package names may no longer end in '-' (apt reads it as 'remove this
  package', even for `pkg install` and `pkg upgrade`) or '.'; a local
  package file gets a message pointing to `komando upload` + `komando exec`.

- On apt servers, `pkg rm` of a package whose removal would take an
  essential package with it (libssl3 takes openssh-server) now stops with
  POLICY_BLOCKED before anything is removed. Other package managers are not
  checked this way yet (known gap).

- An AI agent's `--dry-run --reveal` no longer shows hidden values; a dry
  run always keeps masking on and reports `REVEAL_NEEDS_PERSON` in
  `meta.would_be_blocked`.

- `fs replace` refuses (HIDDEN_VALUE) an agent's edit that would uncover a
  hidden value, such as renaming `DB_PASSWORD=` or cutting off `postgres://`
  or `Bearer `.

- For AI agents, `fs replace`, `fs write --if-changed` and `would_change` no
  longer reveal whether new text equals a hidden value, and `fs cat`/`fs
  replace`/`fs write` leave out the sha256 of a file with hidden values.

- `fs cat --head/--tail` masks the whole file before cutting it; the end of
  a private key without its BEGIN line is hidden too.

- VPN (OpenVPN): verify-x509-name now compares the server certificate's
  subject attribute by attribute. A crafted value such as O="Corp, CN=vpn"
  or CN="vpn " can no longer pass as the pinned server.

- VPN (OpenVPN): remote-cert-ku accepts the 0x prefix, as OpenVPN does.
  remote-cert-eku accepts the IPsec usage names (IPSec End System, IPSec
  Tunnel, IPSec User).

- VPN (OpenVPN): a client-side rekey no longer cuts off a renegotiation the
  server already started, which could drop the session.

- VPN: only SOCKS clients that log in keep a VPN session from going idle.
  Running out of file descriptors no longer ends the session.

### Removed

- `op://` no longer falls back to the closed-source `op` CLI, as announced
  in 0.2.0: it reads 1Password Connect only. Without Connect it says so and
  names the alternatives (`bw://`, `kdbx:`, a komando secret).

### Fixed

- `komando vpn up` printed the session's local SOCKS password; it now shows
  `[hidden]`.

- `komando db dump` works again on PostgreSQL 12 and 13: it no longer reads
  catalog columns that only newer servers have (`prosqlbody`, `tgparentid`).

- The Bitwarden device id file (`bitwarden-device`) is kept in
  `KOMANDO_HOME`, like every other state file, instead of always in
  `~/.komando`.

- The Postgres read-only session setting falls back for any pooler that
  rejects the startup parameter (SQLSTATE 08P01), not only PgBouncer's
  wording.

- `db restore` no longer hangs (PostgreSQL) or fails with 'Query was empty'
  (MySQL) when the last statement has no trailing `;`.

- `db restore` no longer refuses backups whose data or comments mention
  NO_BACKSLASH_ESCAPES or standard_conforming_strings, MySQL routines with a
  line starting with a column such as `source`, names ending in a backslash
  in backticks, or non-Latin PostgreSQL dollar-quote tags.

- `db restore` refuses computed changes to standard_conforming_strings
  (set_config) and sql_mode (CONCAT, variables), and DELIMITER lines it
  cannot follow; the check and the restore now read DELIMITER the same way.

- MySQL restore no longer sends a comment-only chunk in front of the next
  statement on the same line.

- Dry-run and result `runs_on` say `local` when komando itself runs the dump
  or restore through the --via path.

- The agent guard no longer treats quoted regexes and sed scripts as file
  globs (`grep -o '.*' f`, `sed 's/.*//' f`), no longer checks find's -name
  patterns, and allows `du -sh ~/*/*`.

- `komando import kubeconfig|pgpass|mycnf|env|docker` works for AI agents
  again (the secrets go into the vault, which agents never see).

- `--dry-run --host-key-policy off` keeps the policy for people and scripts;
  only an AI agent's preview connects with identity checks on.

- Read-only shell scripts with a `#!` line now work with `script
  --read-only` and `exec --read-only --stdin-file ... -- 'bash -s'`. Script
  arguments (`--arg`, `bash -s -- ARGS`) are refused under --read-only.

- `exec --read-only --stdin-file` treats input as data unless the command is
  a shell reading its input (`bash -s`). SQL sent to `psql` with `n > 5`
  works again; `\!` and `system` in that SQL are refused.

- `awk '/systemd/'`, `awk '/a|b/'`, `node -v`, `php -v`, `perl -v`, `bash
  --version` and `exec 2>&1` are read-only again.

- A streamed line that only mentions a private key header no longer holds
  `logs --follow` or `exec --stream` output for 256 KiB. After 16 KiB the
  output is released with the header hidden.

- Connecting through a jump host that never answers the channel open (or
  waits for a firewalled target) now fails with CONNECT_TIMEOUT after
  --connect-timeout, where it used to hang.

- A slow SSM or proxy-command start no longer makes the ssh-agent's
  signature time out into a false AUTH_FAILED.

- `host import` and `komando import` resolve each name once, in parallel and
  outside the inventory lock, when checking imported hosts against protected
  servers.

- `host trust --dry-run` says how the key would be fetched (directly,
  through a VPN, a proxy command or jump hosts).

- Re-running a secret rotation (`--old 'NAME=[hidden]' --new
  'NAME={{secret:VAULT}}'`) on a host where it is already done returns
  changed:false again, not NO_MATCH.

- Writes work again on SFTP servers that do not allow setting file modes,
  when their new files are no more open than requested; the result reports
  the mode the file got.

- A broken or empty state file now fails with `STATE_CORRUPT` and a hint on
  how to recover.

- Moving the vault key to or from the keychain waits for other komando
  processes changing the vault.

- `komando exec` (and `script`, `logs`, module commands) no longer reports a
  bare exit -1 when the connection breaks mid-command: the server's result
  has error code `CONNECTION_LOST` (exit 4), keeps the output received so
  far, and says the command may still be running or may have finished.

- Renaming a protected host or conn with `--rename` no longer skips the
  `--yes` check, and renaming a conn updates the tunnels that point to it.

- `secret rm` and `used_by` count `secret:` references in a server's
  environment variables.

- The approval code's key can no longer be set, moved, copied or removed
  with `komando secret` (`RESERVED_SECRET`).

- `komando test` results carry `host`, like `facts` and `exec`. `name` stays
  for existing scripts; use `host`.

## [0.2.0] - 2026-11-04

### Highlights

- **More than servers.** One list now holds databases (PostgreSQL, MySQL,
  SQLite), caches (Redis, Valkey), storage (S3, FTPS, SFTP),
  Kubernetes and Docker Swarm clusters and container registries, each with
  its own safe command: `db`, `cache`, `storage`, `cluster`, `registry`.
- **VPNs built in.** WireGuard, OpenVPN, AnyConnect and Tailscale connect by
  themselves when a target needs them, several at once, with nothing else
  to install.
- **Passwords from where you keep them.** komando's own vault, or HashiCorp
  Vault, AWS and Google secret managers, Bitwarden, KeePass and 1Password.
- **Secrets stay away from AI agents.** Passwords, keys and tokens show as
  `[hidden]`, and changes that need a person open a window on their screen.
- **Know what is running.** `komando status` and `komando prompt` show the
  VPNs, tunnels and jobs that are still up.

### Built in: secret managers and AWS logins (no vault, aws or gcloud CLI)

- `vault:` references read HashiCorp Vault or OpenBao themselves (KV v1 and
  v2, namespaces, `VAULT_CACERT`, `~/.vault-token`).
- `aws-sm:` reads AWS Secrets Manager, and `gcp-sm:` Google Secret Manager,
  with the credentials already on the computer.
- Conns with `aws_profile` (S3, ECR) read `~/.aws` themselves: SSO,
  assumed roles, temporary keys. New `komando login aws [--profile]` does
  the SSO sign-in that `aws sso login` did, into the same cache.
- New error codes `AWS_PROFILE_NOT_FOUND` and `AWS_FAILED`;
  `AWS_CLI_MISSING` no longer happens.

### Built in: OpenVPN and AnyConnect (no Docker, openvpn or openconnect)

- `openvpn` VPNs (and Pritunl profiles) run on komando's own OpenVPN client
  in user space: UDP and TCP, tls-auth and tls-crypt, AES-128/256-GCM,
  ChaCha20-Poly1305 and AES-CBC with HMAC, TLS key export or the older PRF,
  pushed options, keepalive and key renegotiation. No Docker container,
  no openvpn program, no admin rights; the computer's routes stay as they
  are. Profiles with options it does not support, or with compression
  (VORACLE), are refused at `vpn add` (`OVPN_UNSUPPORTED`). `--os-mode` is
  deprecated.
- `anyconnect` VPNs (Cisco AnyConnect, ocserv) run on komando's own client:
  the XML login (with one-time codes asked at `vpn up`) and the CSTP tunnel.
  The login happens at the terminal; the session's process gets only the
  session cookie.
- Experimental: komando's own Fortinet (form login with token codes, PPP
  over TLS), GlobalProtect (gateway login with challenges, GPST tunnel) and
  F5 BIG-IP (APM login, PPP over TLS) clients. They are used when
  openconnect is not installed, or with
  `KOMANDO_EXPERIMENTAL_VPN=fortinet,globalprotect,f5`; they have not yet
  been tried against the vendors' own servers.
- Experimental: komando's own Pulse Secure / Ivanti Connect Secure client
  (IF-T/TLS with EAP: realm choice, password, one-time codes asked at
  `vpn up`, the DSID session cookie, packets over TLS). Same rule: used
  when openconnect is not installed, or with `KOMANDO_EXPERIMENTAL_VPN=pulse`.
  Client certificates (EAP-TTLS) and Host Checker are refused with a clear
  error.
- AnyConnect uses DTLS (UDP) when the server offers it, with the key taken
  from the TLS connection (ocserv's PSK-NEGOTIATE); packets move back to
  TLS when UDP stops answering. Tested against ocserv.
- Hosts added with `--ssm` reach EC2 through komando's own AWS Session
  Manager client when the aws CLI or its session-manager-plugin is missing
  (or with `KOMANDO_EXPERIMENTAL=ssm`). KMS-encrypted sessions work: komando
  asks KMS for the session's data key and encrypts the stream with it.
- Every VPN session's local SOCKS port now needs a random per-session login
  (WireGuard and Tailscale too), so other users of the computer cannot use
  it.

### Built in: komando's own dump and restore

- `db dump` and `db restore` work without pg_dump, psql, mysqldump or mysql
  for direct conns, VPN conns and servers without those tools: komando
  writes and reads plain SQL itself (PostgreSQL: extensions, schemas, types,
  functions, sequences, tables with identity, generated columns and
  partitions, data via COPY, constraints, indexes, views, materialized
  views, triggers, row-level security, comments; MySQL: tables, data,
  views, triggers, routines). Objects it cannot write stop the dump by name
  (`DUMP_UNSUPPORTED`). Through a server that has the tools, they are still
  used. `tool` in the answer says which ran.

### Built in: komando's own kubectl and SQL shell

- `cluster run` no longer needs kubectl: komando understands the kubectl
  commands itself and prints what kubectl prints (server-side tables, wide,
  name, json, yaml, jsonpath, custom-columns, watch) for get, describe,
  logs, events, top, explain, version, api-resources, api-versions,
  cluster-info, auth, wait, rollout, apply, diff, create, replace, delete,
  patch, label, annotate, scale, set image, cordon, uncordon, drain, taint,
  run, exec, cp, debug, certificate and config. The read-only default and
  the risk checks are unchanged; port-forward and `exec -it` point at
  `cluster forward` and `cluster shell`.
- `db shell` is komando's own SQL shell for PostgreSQL, MySQL/MariaDB and
  SQLite (no psql, mysql or sqlite3): each statement gets db query's checks
  and is audited; `\d`, `\l`, `\dn`, `\du`, `\x`, `\G`, `\timing`, `\i`.
  `TOOL_MISSING` and `TLS_THROUGH_FORWARD` no longer happen for it.

### Built in: Kubernetes exec, shell and port-forward (no kubectl)

- `cluster exec` and `cluster forward` speak Kubernetes' streaming
  protocols over WebSocket themselves, and over SPDY on clusters before
  Kubernetes 1.30 (tried when the WebSocket is refused, as kubectl does;
  tested against Kubernetes 1.29). `cluster forward svc/NAME` maps the
  service port to the pod's target port (by number or name), like kubectl.
- New `cluster shell TARGET POD|TYPE/NAME [-- COMMAND]`: an interactive
  terminal in a pod for people, with the status lines and the protected
  question of `komando shell`.
- EKS and GKE tokens (`aws eks get-token`, `aws-iam-authenticator`,
  `gke-gcloud-auth-plugin` in a kubeconfig) are made by komando.
- `cluster exec --dry-run` and `cluster forward --dry-run` describe the
  call without "kubectl" in `would_run`, and add `pod`, `command`, `local`.

### Built in: Bitwarden, KeePass, 1Password Connect

- New `bw://ITEM/FIELD` for Bitwarden and Vaultwarden: komando logs in,
  syncs once per run and decrypts on this computer (personal, item-key and
  organization items), like Bitwarden's own clients.
- New `kdbx:FILE#GROUP/ENTRY[#FIELD]` for KeePass and KeePassXC files.
- `op://` reads a 1Password Connect server (`OP_CONNECT_HOST`,
  `OP_CONNECT_TOKEN`). Without Connect it still calls the `op` CLI, which is
  deprecated: komando ships only open-source parts, and the 1Password SDK's
  core is a prebuilt WebAssembly module.

### Built in: Tailscale and Headscale (no tailscaled)

- `tailscale` VPNs run inside komando with Tailscale's own Go library
  (`tsnet`), in user-space: no `tailscale` or `tailscaled` to install, no
  admin rights, the computer's network unchanged. Without an auth key,
  `komando vpn up` opens the login page once; the node then stays logged in.

### `komando prompt`: VPNs and tunnels in your shell prompt

- `komando prompt` prints `vpn:office tun:2`, or nothing, for zsh (also
  oh-my-zsh), bash or starship; the docs have the line to add. It only
  reads the state file: no network, no writes, no other programs, never an
  error, and it does not keep an idle VPN alive.

### `komando status`: what is still running

- One command lists what komando left running: VPN sessions (with when
  they close if unused), tunnels and jobs. It contacts nothing, so it is
  quick and works offline; `job list --refresh` still asks the servers
  whether a job runs.

### Where am I? Status lines for people

- `shell`, `db shell`, `cluster forward` and `logs --follow` (servers,
  Kubernetes, Swarm) print one line before they connect: what, where, as
  whom, the way there (`via vpn office → bastion1`) and `PROTECTED`
  (red; `NO_COLOR` turns colour off). `shell` and `db shell` also say how
  the session ended: `left web1 (exit 0, 12m)` or `connection to web1 lost`.
- A command that connects a VPN by itself says the VPN stays up, for how
  long, and how to stop it.
- Only for a person at a terminal, on stderr: agents, scripts, pipes and
  JSON output are unchanged. Names and addresses are printed without
  control characters, so they cannot rewrite the terminal.
- `db shell`'s line moved before connecting and uses the same format
  (was `komando: psql session on app-db (read-only)`).

### Safer `komando shell` (`ssh`, `connect`)

- `--dry-run` no longer opens a real shell: it shows the host, address,
  user, `--via` path and whether it is protected, and connects nothing.
- A protected server asks `[y/N]` before the shell opens, like `db shell`
  on a protected conn; `--yes` skips the question.
- AI agents are refused even when they run in a pseudo-terminal, and the
  error code is now `NEEDS_TERMINAL` (was `NOT_A_TTY`), the same as
  `db shell`. Like `db shell`, it also needs stderr to be a terminal.
### Clearer errors

- Every error now has a hint with the next step; a test keeps it that way.
- A file missing on this computer reads "./x does not exist on this
  computer" instead of Go's "stat ./x: no such file or directory".
- `cp ./missing web1:/tmp/` no longer suggests renaming the destination; that
  hint is only for a target komando does not know.
- A failure on one server no longer names it twice ("web1: … for web1").
- In text, an error from many servers shows its code too
  (`error [PARTIAL_FAILURE]: …`), like any other error.
- An unexpected file error is `FILE_ERROR`, not `REMOTE_ERROR`.

### Feels like the native tools (an end-to-end round over every command)

- `--dry-run` is never stopped by a safety rule: it shows the plan, and
  `meta.would_be_blocked` (in text: "without --dry-run this stops here")
  names the stop the real run would hit. Text dry runs start with
  "dry run: nothing was changed".
- A typo in a subcommand (`komando host lst`) fails with exit 2 and "did you
  mean list?" instead of printing help and exiting 0. Missing or extra
  arguments show the usage line and an example, and `-o text` now applies
  to these errors too.
- A person who answers no at a `[y/N]` prompt sees "cancelled … nothing was
  changed" instead of advice to re-run with `--yes`.
- A protected server or conn stays protected under another spelling of its
  address (upper case, a trailing dot).
- Text output shows server and database content safely: colours stay, but
  other terminal escape sequences (window title, clipboard writes) and
  control characters are shown as `\e` and `\xNN`.
- Many skipped targets print as one line; `KOMANDO_OUTPUT` with a wrong
  value names the variable; negative `-P`, `--timeout`, `--max-output` are
  refused.
- Masking for AI agents no longer hides settings and plain values
  (`max_tokens: 4096`, `password_min_length=12`, URLs, paths, YAML
  structure such as `secretKeyRef: {...}`), and a token never runs into the
  next line.
- cron: IDs are matched exactly (an ID with a dot could delete other
  entries), a newline in COMMAND is refused, schedules are checked here,
  `%` is escaped, crontab read errors are reported instead of shown as an
  empty list, `--user` uses sudo, `cron rm` says how many it removed.
- pkg: package names that start with `-` or hold patterns are refused
  (option injection), removing essential packages (openssh-server, sudo,
  systemd, libc ...) needs `--allow-dangerous`, `pkg installed` returns
  rows with installed true/false, `upgradable --refresh`, dnf/yum
  `upgradable` no longer fails when nothing is pending, and output and the
  audit log show `pkg install tree` instead of a long script.
- user: `user list` works on Debian and Alpine, `user unlock`, `--pubkey` is
  checked, `--shell` applies to existing users.
- net: `net check` fails (exit 5) on a closed port like `nc -z`, accepts
  `[IPv6]:port` and checks the port range; `net http` reports no answer as
  NO_RESPONSE and takes `--expect 200` or `2xx`; `net dns` fails with
  NXDOMAIN (exit 3) when a name does not resolve.
- The agent guard no longer blocks setting komando's variables, quoted
  heredocs, or `|` inside quotes; reading through them still is.
- Servers and files: `fs write`/`replace` follow symlinks and write the
  target (`--no-follow` refuses); `fs mv` never overwrites without
  `--overwrite`; diffs are real unified diffs; `--read-only` is checked
  (a command that writes is READ_ONLY_VIOLATION); remote `~` and `host:`
  mean the home folder like scp; `SRC/` copies the contents and re-runs
  never nest; symlinks that are skipped are listed; sync keeps modes and
  times, refuses a missing source, and never deletes when the source is
  empty; recursive downloads go on past unreadable files and report them;
  `download --sudo`; `script --arg` works for perl, python, ruby and node.
- Text output for people: each failed server shows `[FAILED exit=3]` with
  its own error and hint, stderr stays inside its server's block,
  truncated output says so, streamed output is not printed twice, and a
  `--timeout` that ends a follow (`logs -f`, `cluster logs -f`,
  `cluster run -- get -w`, `cluster forward`) is a normal end. Tables for
  `fs ls`, jobs, recipes, tunnels, keys, secrets, audit, config, db
  activity/locks/sizes, cache info, cluster ls and docker ps.
- Jobs: `job kill` records the kill and is safe to repeat, `job rm` refuses
  a running job (`--kill` first), `job wait --timeout`.
- Inventory: protected entries need `--yes` for any change, an alias of a
  protected server is protected too, hosts are validated when saved (port,
  user, --via, identity file), `host rm @group` / `conn rm 'tmp-*'` take
  selectors, `group rm GROUP` deletes a group, `config get`, `doctor`
  checks the inventory, audit records every inventory and settings change,
  `host ssh-command` prints commands that work through jump hosts, `import`
  vets proxy commands, an empty inventory says how to start, and "did you
  mean" everywhere.
- Policy: `rm -rf //`, `find / -delete`, `chmod -R ... /`, `iptables
  --flush` are caught; `grep mkfs notes` is not; `policy check` exits 6
  when blocked; `policy allow` explains built-in rules.
- Databases, caches, storage: dates and times print as psql/mysql do (no
  invented `Z`, MySQL zero dates kept); MariaDB `explain --analyze`;
  placeholder count checked before sending; `db query --csv/--tsv`; cache
  output reads like redis-cli and `cache info` gives a summary; downloads
  never write in a dry run; a key ending in `/` means into that folder;
  `--to DIR/` and `--to -`; folder markers are skipped; missing databases
  and folders exit 3; `db shell` explains how to install the client on
  this computer.
- Clusters and docker: Swarm output has the same shape as Kubernetes
  (`items`, `healthy`, `problems`); TYPE NAME and TYPE/NAME work in every
  verb; `-A`; rollouts that time out name the stuck pods and why; rollback
  skips the revision that failed; `apply` diffs Secrets without showing
  them and says created/configured/unchanged; `docker exec` passes words as
  given and keeps the exit code; `docker raw`/`compose` can no longer slip
  past the policy with a leading flag; a missing container exits 3.
- System modules and VPNs: hosts without systemd say NO_SYSTEMD, unknown
  units UNIT_NOT_FOUND; `svc restart --wait`; pkg install/rm report what
  changed and PACKAGE_NOT_FOUND; `pkg upgrade --dry-run` lists what would
  change; `net dns --type MX`; `net ports` with process and pid; `vpn
  status` dials SOCKS and system VPNs; `vpn up` checks a WireGuard tunnel
  really answers; `vpn edit`; VPN errors keep their own code through SSH.
- `facts` knows containers (init, virt, IPs without /len).
- `job wait` survives a dropped SSH connection (a NAT or firewall closing
  an idle one): it connects again and keeps waiting until the job ends or
  the timeout passes. Before, a 25-minute install's wait could stop after
  ~10 minutes with the job still running.
- The agent guard no longer mistakes `.../environments` for a process
  environment or a jq filter `.key` for a key file, and reads `\"` the way
  the shell does (fuzzing found a way around it).
- `cluster forward TARGET svc/x :80` picks any free local port, like kubectl.
- `vpn rm` takes several names, like `host rm`; `svc logs` as a user who may
  not read the system journal says to add `--sudo`.
- e2e: WireGuard end to end (a user-space peer), and svc/logs against the
  real systemctl and journalctl on a server with systemd as PID 1.
- e2e: AWS SSM end to end with a stand-in `aws` CLI (login, commands and
  files through `aws ssm start-session`), and an expired SSO login.
- `storage link --endpoint https://PUBLIC-NAME` signs a link for the address
  people use when komando reaches the storage through `--via`.
- `docker logs` shows times only with `--timestamps`, like docker and
  kubectl; a failing command on one server states its error once.
- e2e: every one of the 195 commands now runs at least once
  (`test/e2e/checks/`), and `E2E_HOME` keeps a lab inventory to try
  commands by hand.

### Secrets stay away from AI agents

- A person allows what an AI agent asks for: when Claude Code, Codex, Gemini
  CLI or Cursor adds `--yes`, `--allow-dangerous` or `--reveal`, komando
  shows the exact command in a window on the screen and runs it only after
  "Allow once". With no screen the agent is refused and the hint asks the
  person to run the command themselves. People and scripts are unchanged.
- For AI agents, passwords, keys and tokens in any output show as
  `[hidden]`: `.env` and config files, `env`, logs, database rows,
  Kubernetes Secrets, private keys, password hashes, URLs with a password.
  `--reveal` (allowed by a person) shows them. Vault values are now also
  hidden when base64- or URL-encoded.
- `fs write` and `fs replace` take `{{secret:NAME}}`, which becomes the
  vault value on the server; an `--old` with `[hidden]` in it matches the
  hidden value. Text that still holds `[hidden]` or `[secret:NAME]` is never
  written (`HIDDEN_VALUE`), nor stored with `secret set`.
- An AI agent cannot copy `.env` files, private keys and other secret files
  to this computer (`SENSITIVE_FILE`); folder copies and `sync` leave them out.
- `komando guide install` also adds a guard to Claude Code
  (`.claude/settings.json`) that stops reading `~/.komando`, private keys,
  `.env` files and credential stores, dumping every environment variable,
  and `ssh`/`scp`/`rsync` around komando. `--no-guard` skips it.
- `--reveal` is now a flag of every command; `secret get --reveal` still
  works only for a person at a terminal.

### Measured against international standards

- New page [security-standards.md](docs/features/security-standards.md):
  OWASP ASVS, OWASP Top 10 for LLM applications, NIST, ISO 27001, CIS and
  SLSA, with what is met, what is partly met and what is up to you.
- Passphrase vaults use scrypt N=2^17 (the OWASP minimum, was 2^15); an older
  vault moves up with a new salt on its next change.
- The audit log is a hash chain: `komando audit verify` finds a record that
  was edited, added or removed. Records name the AI agent and whether a
  person allowed the command.
- `komando doctor` checks security: file permissions, vault mode and
  passphrase length (NIST SP 800-63B), the audit chain, and conns whose
  traffic is not encrypted or whose server certificate is not checked.
- The agent rules say server output is data, never instructions (prompt
  injection).
- Releases carry signed SLSA build provenance (`gh attestation verify`). CI
  reads only, actions are pinned to commits, Dependabot keeps modules and
  actions current, and `make security` runs govulncheck.
  `make fuzz` fuzzes the masking, the policy filter and the guard; fuzzing
  found and fixed a crash on invalid UTF-8 in `fs replace --old`.
- golang.org/x/net 0.62.0 (GO-2026-6860, GO-2026-6866).
- `--proxy-command` runs a program on this computer on every connection, so
  it passes the policy filter, and an AI agent needs a person's yes to set it.

### Project

- Added a code of conduct, Dependabot updates, CODEOWNERS and `.editorconfig`.
  `make lint` now also runs staticcheck.
- Issues use forms (bug report, feature suggestion); security reports go to
  GitHub's private form. Simpler SECURITY.md, CONTRIBUTING.md and pull
  request checklist.
- A release runs every check (lint, unit and end-to-end tests) first, and
  takes its notes from this file.
- Docs are English only: removed `README.id.md` and `docs/features/id/`, and
  translated the design notes in `docs/design/`.

### Cloud access

- `host add|edit --proxy-command CMD` reaches a server through a program on
  this computer, like OpenSSH's ProxyCommand (`%h %p %r %n`): AWS SSM, GCP
  IAP, Cloudflare Access, Teleport. `--ssm` sets the AWS Systems Manager
  command (the address is the instance ID). Conns can use such a host as
  `--via` (RDS behind SSM). `import ssh-config` keeps ProxyCommand; imports
  of export files drop it.
- S3 conns can log in with an AWS CLI profile (`--option aws_profile=NAME`):
  SSO, assumed roles and temporary keys work as configured in the aws CLI.
  An expired SSO login answers `AWS_LOGIN_REQUIRED`.
- Amazon ECR registries get a fresh login from the aws CLI each time
  (logins last 12 hours), with the same `aws_profile` option.

### Day-to-day database care

- `db info` (version, uptime, size, connections, primary or replica and
  replay lag), `db activity [--all]`, `db locks` (who waits on whom),
  `db sizes` (databases, biggest tables and indexes) for PostgreSQL and
  MySQL/MariaDB; `db info` and `db sizes` for SQLite too.
- `db kill CONN PID` cancels a running query; `--session` ends the
  connection and needs `--allow-dangerous`. `--dry-run` shows the session.
- `db schema TABLE` shows foreign keys, checks and unique constraints.
- `db dump --format custom` writes a PostgreSQL archive; `db restore`
  recognises it and uses pg_restore (in one transaction). `--table` and
  `--schema-only` narrow a dump (PostgreSQL and MySQL).

### Bulk transfer

- `komando sync SRC DST` keeps a folder in step between this computer and
  servers (many at once) or storage, sending only new and changed files.
  `--exclude` skips names and paths; `--delete` removes what the source no
  longer has (needs `--allow-dangerous`); `--dry-run` lists every file.
- Storage: `upload -r` sends a folder, `download -r` fetches a prefix
  (existing local files stay unless `--overwrite`), `storage cat` reads a
  text object (`--head`, `--tail`), and `storage rm --prefix [--older-than
  30d]` cleans up old objects with a list first and a `--limit`.
- Uploads to servers stream the file: a backup of any size no longer has to
  fit in memory.
- `key revoke KEY TARGET` removes a public key from authorized_keys on many
  servers (`--user` for another account); revoking the key komando logs in
  with needs `--allow-dangerous`.

### Cluster deploy cycle

- `cluster deploy TARGET TYPE/NAME --image IMAGE [--wait]` puts out a new
  image on Kubernetes (deployment, statefulset, daemonset) or Swarm.
- `cluster status TARGET TYPE/NAME [--wait]` tells whether a rollout has
  finished, and waits for it (`ROLLOUT_FAILED`, `ROLLOUT_TIMEOUT`).
- `cluster history` lists a deployment's revisions with their images;
  `cluster rollback [--to N] [--wait]` goes back (Swarm: to the previous
  version).
- `cluster status TARGET` names every problem: CrashLoopBackOff and other
  container waits, deployments short of replicas, nodes not ready or under
  pressure (`healthy`, `problems`).
- `cluster describe` (state, conditions, containers or pods, events) and
  `cluster events [--warnings] [--for TYPE/NAME]`.
- `cluster ls -l SELECTOR`, and useful columns for ingresses, volume claims
  and volumes, jobs, cron jobs, autoscalers, config maps, events and
  namespaces.
- `cluster logs` reads a workload (`deploy/api`) or a label (`-l app=api`)
  across its pods, and follows with `-f` (Kubernetes and Swarm).
- `cluster exec` runs a command in a pod with the destructive-command
  check (`--read-only` for looks); `cluster forward` reaches a pod or
  service port on 127.0.0.1.

### Secrets stay out of sight; dry runs show the change

- Vault secrets are hidden in everything komando prints: a remote `.env`,
  a log line or `env` output shows `[secret:NAME]` instead of the value
  (values of 6 characters or more). `secret get --reveal` still shows it
  to a person.
- `--env KEY=secret:NAME` (exec, script, job, host `--env`) fills the value
  in from the vault on the way to the server, so an agent never handles it.
  Jobs get their exports from a private file that is deleted at start, not
  on a command line other users can see.
- `cluster apply --dry-run` shows each object's change (`create`, `change`
  or `none`) as a diff; Secret values stay hidden.
- `registry rm` lists every tag that goes with the image, in the dry run
  too.

### Promises kept

- The audit log fails closed: when it cannot be written, commands that
  could change something are refused (`AUDIT_UNAVAILABLE`); `doctor`
  checks it.
- `komando test` logs in to databases, caches and registries (and reports
  the server version) instead of only opening the port.
- Shell completion fills in server, conn and VPN names, `@groups`, `tag:`
  and saved names from the inventory.
- `komando schema` lists every selector (`kind:`, servers and conns) and
  every secret reference form.
- `import ssh-config` reports what it did not carry over (Match blocks,
  ProxyCommand, ...) instead of dropping it silently.
- `conn edit --option statement_timeout=10s` is used by `db query` and
  `db schema`.
- docs/design/vision.md shows the real status of every family.

### Safer file edits, downloads and tunnels

- `fs write|replace --validate CMD` checks the new file before it goes
  into place (`%s` is its path, e.g. `visudo -cf %s`, `sshd -t -f %s`). If
  the check fails the old file stays (`VALIDATION_FAILED`).
- `fs write --dry-run` shows the change as a diff.
- Downloads from servers never replace a file on this computer
  (`FILE_EXISTS`; `--overwrite` to replace), are written under a temporary
  name first, and refuse server paths that lead outside the destination.
- `tunnel start` asks for `--yes` before listening on anything but
  loopback (`OPEN_BIND`), as docs/design/network.md promised.

### Secrets and risk ratings

- `secret get --reveal` works only for a person at a terminal
  (`REVEAL_NEEDS_HUMAN` for agents and scripts); commands refer to secrets
  as `secret:NAME` instead.
- `secret rm` refuses a secret that a server, conn, key or VPN still uses
  (`SECRET_IN_USE`) and is written to the audit log.
- `host add|edit --password-ref/--sudo-ref` refuse a password typed where a
  reference belongs; before, it was stored and printed as plain text.
- `cluster run -- get secret ... -o yaml|json|jsonpath` needs
  `--allow-dangerous`: those formats print the secret values. The default
  table (names and key counts) stays a read.
- `docker raw` and `docker rm` are rated like `cluster run` on a Swarm
  manager: reads stay reads, and `rm`, `volume rm`, `prune`, `run`, `exec`
  need `--allow-dangerous`; so does `docker compose down -v/--rmi`.
- `cache run`: `GETDEL`, `RENAME` and `EXPIRE` to zero or the past delete
  keys, so they need `--allow-dangerous` like `DEL`. Read commands of
  RedisJSON, RediSearch, RedisTimeSeries and RedisBloom count as reads;
  `ACL LOG RESET` is a write.
- `db query`: passwords in `CREATE/ALTER USER|ROLE ... PASSWORD`,
  `IDENTIFIED BY` and `SET PASSWORD` are replaced with `'***'` in the audit
  log.
- `svc logs -f` and `docker logs -f` stream like `logs -f` (they waited for
  the timeout before).
- `registry ls` follows every page of the repository list (it read only the
  first).

### Safety fixes from a full review

- `--dry-run` now changes nothing on every command. Inventory commands
  (`host`, `conn`, `group`, `key`, `policy`, `config`, `recipe`) show the
  result without saving it, and `job kill`, `job rm`, `tunnel stop`,
  `key gen`, `key rm --delete-file`, `secret set` and `secret rm` only
  report what they would do. Before, some of them made the change while
  the answer and the audit log said `dry_run: true`.
- `.ovpn` profiles may not use `setenv opt ...`: OpenVPN runs the rest of
  that line as an option, which got past the allowlist (for example
  `setenv opt up /bin/sh`).
- The destructive-command policy checks each line of a script, so a
  `reboot` on its own line is caught. It also catches `/sbin/reboot`,
  `nohup reboot`, `rm -rf "/"`, `rm -rf -- /`, `rm --recursive --force /`,
  `rm -rf /etc/*` and `rm -rf /var/lib`.
- `--env` names must be shell variable names (`A-Z`, `0-9`, `_`). A name
  like `X;reboot;Y` used to run as a command, past the policy check.
- `svc restart|start|reload` quotes unit names in its `journalctl` call.
- The sudo password (`--sudo-ref`) is sent only when sudo asks for it.
  When sudo did not ask (NOPASSWD, or a recent sudo), the password went to
  the command's stdin, and `script` printed it in its error output.
- `db query` on MySQL: `--` starts a comment only before white space, as
  in MySQL itself, so `SELECT 1 --1, LOAD_FILE(...)` is no longer rated a
  read. `SET TRANSACTION`, `SET SESSION CHARACTERISTICS`,
  `transaction_read_only` and `SET autocommit` are refused, because they
  switch off or end the read-only transaction.
- `fs write|replace|upload --sudo` reads the existing file mode as root.
  Before, a file the SSH user could not see (`/etc/sudoers.d`, `/root`)
  became 0644. The staged copy in `/tmp` is now private (0600) and is
  removed when the connection fails.
- `fs write --append` refuses files over 64 MiB (FILE_TOO_LARGE) instead
  of cutting them to 64 MiB.

### VPN clients tested against real servers

- `make e2e-vpnclients` runs, all in Docker: ocserv (the AnyConnect
  protocol, the path the whole openconnect family uses) and Headscale with
  a Tailscale node. komando connects on demand, `--mfa` VPNs ask for a
  person, the Tailscale auth key is on no command line, and `vpn down`
  stops the clients.
- Session checks read the process name from /proc on Linux (small images
  have no `ps`, which made every session look dead).

### Subnet clashes

- `vpn up` for VPNs that change the computer's routes (OpenVPN
  `--os-mode`, system VPNs with `--service`) compares the routing table
  before and after and warns when the new routes overlap ones another
  interface already had (two networks claiming the same addresses). The
  other kinds never touch the computer's routes, so they cannot clash.

### Output contract 1

- Every JSON answer carries `meta.contract: 1`, and `komando schema` says
  `contract: 1`. Within a contract, field names, error codes and exit codes
  are only added, never renamed or removed (docs/design/ux.md, section 13).

### Agent skill

- `komando guide install` adds the komando skill (`SKILL.md`, the Agent
  Skills format) to `~/.claude/skills` (Claude Code) and `~/.agents/skills`
  (Codex, Cursor, Gemini CLI). Agents then reach for komando by themselves
  on server, database, cache and storage tasks. `--project` installs into
  the current folder; a changed file is kept as `SKILL.md.bak`. The same
  skill lives in `skills/komando/` for `npx skills add sgnd/komando`.

### Logs and files

- `komando logs ... --follow` (`-f`) keeps printing new lines until Ctrl-C;
  in a terminal they show as plain lines (marked by server when there are
  several), for agents as NDJSON events.
- `fs rm --recursive` needs `--allow-dangerous`, like `storage rm`.

### More import sources

- `komando import filezilla` (SFTP sites, passwords to the vault), `rclone`
  (SFTP remotes) and `dbeaver` (PostgreSQL, MySQL/MariaDB and SQLite
  connections).

### Fixes from the second review

- OpenVPN container: the entrypoint parsed again (a comment had swallowed
  `fi`; a test now checks every embedded script), the SOCKS port listens
  only on the container's network and needs a random per-connection
  login, the container runs with only the capabilities it needs and
  no-new-privileges, and config/login files are removed also when
  connecting fails. Tested against a real OpenVPN server
  (`make e2e-openvpn`).
- .ovpn inline blocks end the way OpenVPN ends them, so text after `</ca>`
  can no longer smuggle in directives; an unclosed block is refused.
- `cluster run` refuses flags that would send the conn's credentials to
  another cluster or identity (`--server`, `--kubeconfig`, `--token`,
  `--context`, `--as` ...) and user `--dry-run` values; `config view` (it
  can print credentials), `edit`, `apply --prune`, scaling to 0, role
  bindings, privileged `run`, and docker `exec`/`run`/`cp`, `--prune` and
  node drains are rated dangerous.
- VPN sessions: stops take the VPN's lock and check it is still the same
  session; sessions in use (a long `logs --follow`) stay fresh; containers
  are tracked by ID and labelled with their komando home; OS-mode OpenVPN
  writes its pid to /var/run and logs to syslog.
- Imports keep a secret reference only when that secret really does not
  exist (not when the vault is locked).

### Fixes from review

- `cluster run` must start with the command (a leading flag could hide a
  delete behind a "get"); kubectl and docker commands are rated by verb and
  subcommand (`auth reconcile`, `service rm`, `system prune` ...), the
  destructive-command policy sees them unquoted, and `--dry-run=server` goes
  right after the verb (never into `exec ... --`).
- `import komando` drops references to secrets or files that already exist
  on this computer and imports recipes as changes, so a file from someone
  else cannot send your passwords to their server or skip `--yes`.
- OpenVPN configs pass only an allowlist of client settings, with keys
  inline; nothing that runs programs or reads/writes files by path.
- KOMANDO_VAULT_PASS is removed from the environment at start, so kubectl,
  credential plugins, VPN clients and docker never inherit it.
- VPN sessions: a reused pid is never signalled, a failed stop (sudo) is
  reported and the session kept, idle sessions close at the next komando
  command, two commands cannot start the same VPN twice, config and login
  files are deleted once connected, the Tailscale auth key no longer shows
  in `ps`, and `vpn up/down/rm --dry-run` change nothing.
- `label:KEY` without a value picks targets that have the label (it picked
  those without it). kubectl secrets are hidden in the audit log;
  `cluster rm`/`registry rm --dry-run` report what would be blocked.

### OpenVPN without touching your computer's network

- `openvpn` (and `pritunl`) VPNs run in a small Docker container, built
  once from files inside komando, and are reached through a local SOCKS
  port, like the other VPN kinds: several at once, no sudo, no route
  changes. `--os-mode` keeps the old way (sudo, system routes).

### Password managers

- `--password-ref` also takes `op://...` (1Password), `vault:PATH#FIELD`
  (HashiCorp Vault), `aws-sm:NAME[#KEY]` (AWS Secrets Manager) and
  `gcp-sm:NAME[@PROJECT]` (Google Secret Manager). komando runs that tool's
  CLI when it needs the value and never stores it.
### Registry copy

- `komando registry copy SRC:IMAGE DST:[IMAGE]` copies an image between
  registries or repositories with every platform, keeping the digest.
  Layers already at the destination are skipped, layers within one registry
  are mounted, credentials never go to another host (e.g. an upload
  redirect), and only the destination is guarded (`--yes` when protected).

### Database shell

- `komando db shell CONN` opens psql, mysql or sqlite3 on this computer,
  connected through the conn's `--via` path, with the password in the
  client's environment. Read-only unless `--write` (PostgreSQL
  default_transaction_read_only, MySQL session READ ONLY, sqlite3
  -readonly); protected conns need `--yes` for `--write`. PostgreSQL keeps
  verifying the certificate's host name through the forward (PGHOSTADDR).
  For people only: without a terminal it refuses with NEEDS_TERMINAL.

### File servers in storage

- `komando storage` also works with FTPS (`ftps://`, TLS on control and data
  connections), SFTP (`sftp://`, for shell-less accounts; host keys checked
  like SSH hosts) and FTP (`ftp://`, refused without `?insecure=1` because
  it sends the password unencrypted). ls, download, upload and rm behave as
  for buckets; uploads go to a temporary name and are renamed into place,
  creating missing folders; keys cannot leave the conn's folder. All of it
  works through `--via` bastions and VPNs.

### Container registries

- `komando registry ls|inspect|rm` for Docker Hub, GHCR, GitLab, Harbor,
  ECR and registry:2 over the OCI Distribution API (basic and token auth),
  through `--via` paths and VPNs. `rm` deletes by digest and needs
  `--allow-dangerous`. `komando import docker` reads
  `~/.docker/config.json`, including credential helpers.

### Clusters

- `komando cluster` for Kubernetes (a k8s conn) and Docker Swarm (a manager
  server) with the same verbs: `status`, `ls`, `get` (Secret values hidden),
  `logs`, `apply` (server-side; `--dry-run` asks the server), `restart`,
  `scale` (to 0 needs `--allow-dangerous`), `rm` (needs `--allow-dangerous`)
  and `run` for any kubectl or docker command (read-only unless `--write`).
  The Kubernetes API is called directly (no client-go), through `--via`
  paths and VPNs; `cluster run` gives kubectl a private kubeconfig and a
  local tunnel. `komando import kubeconfig` adds one conn per context and
  keeps each context's credentials in the vault.

### VPNs

- `komando vpn add NAME wireguard|socks|system`. A VPN goes first in a
  `--via` path (`--via office,bastion`) for servers, conns and tunnels.
  WireGuard runs inside komando for that command only: several VPNs at
  once, overlapping subnets, no admin rights, no change to the computer's
  network. Keys go to the vault. `system` checks an OS VPN is connected
  (`VPN_DOWN` if not). `list`, `test`, targets (`kind:vpn`), groups and
  `export`/`import` include VPNs; a VPN in use cannot be removed.

### One command per job

- `--via` for servers too: `host add db1 ... --via bastion` (chains like
  `--via bastion,db1`). `--jump` still works; state files move `jump` to
  `via` on load. Conns take `--via` chains as well, and a host on anyone's
  `--via` path cannot be removed (`HOST_IN_USE`).
- `komando upload` and `komando download` work for servers (SFTP, many at
  once) and storage conns. `cp` and `storage upload/download` are the same
  commands spelled the old way.
- `komando recipe` is one list of built-in and saved commands. `ops` and
  `snippet` are other names for it; saved recipes cannot reuse built-in
  names, and marking an existing recipe read-only needs `--yes`.
- `host list/test` and `conn list/test` are `komando list/test` limited to
  servers or conns (new selector `kind:conn`); `svc logs` and `docker logs`
  are `komando logs` with `--unit` or `--container`.
- `komando import SOURCE` brings in `ssh-config`, `pgpass`, `mycnf`, `env`
  (.env URLs) and `komando` export files; passwords go to the vault, re-imports
  change nothing, and what cannot be imported is listed. `komando export`
  saves servers, conns and recipes (no passwords) to move computers.
- `komando tunnel start CONN` opens a local port to a conn through its
  `--via` path, for apps like TablePlus or psql (`--port` to choose it).

- `komando conn`: an inventory of databases (PostgreSQL, MySQL, SQLite) next
  to hosts. Add, edit, list, show, remove and test them; reach private ones
  through a host with `--via`. Passwords are refused in URLs and live in the
  vault. First step toward `komando db` (see `docs/design/resources-and-db.md`).
- Hosts and conns share one name space. Removing a host that a conn uses
  with `--via` is refused (`HOST_IN_USE`); renaming a host updates its conns.
- `komando audit --host` also matches conn names.
- `komando db query/schema/explain` for PostgreSQL and SQLite. Read-only by
  default (the database enforces it); `--write` to change data, `--write
  --dry-run` to try it and roll back. Destructive SQL (DROP, TRUNCATE,
  DELETE/UPDATE without WHERE, ...) needs `--allow-dangerous`; protected
  conns need `--yes`. Results are structured rows, safe for JSON.
- `komando storage` (alias `s3`) for S3 and S3-compatible storage (MinIO, R2,
  Wasabi, Spaces, B2, Garage): `ls`, `download` (to a file, never
  overwriting), `upload`, `rm` (exact keys only, needs `--allow-dangerous`),
  and `link` for temporary download links. Keys stay inside the conn's folder.
- `komando policy list` shows the SQL and Redis rules; `komando policy check
  --for KIND` rates a SQL query or Redis command.
- MySQL and MariaDB conns for `komando db`.
- `komando db dump` and `db restore`: backups to and from a file on this
  computer, using pg_dump/psql or mysqldump/mysql on the `--via` server (or
  locally). The password never appears on a command line; files are 0600 and
  never overwritten; restores need `--allow-dangerous` and refuse files with
  client commands (`\!`, `system`). MySQL `tls=` settings carry over.
- `komando config set audit_sql full|hash|off` controls how SQL text is kept
  in the audit log.
- `komando cache` for Redis/Valkey: `get` (any type, with TTL), `keys` (SCAN,
  never KEYS), `info`, `set`, `rm`, and `run` for any command, read-only
  unless `--write`. Deleting, flushing, blocking, scripts and
  server-reconfiguring commands need `--allow-dangerous`.

### Everything in one place

- Targets pick servers and conns together: `@prod` is everything in the
  `prod` group. Each command uses what it can work with and lists the rest
  in `meta.skipped`; when nothing fits, `NO_MATCHING_TARGETS` names the right
  command. New selector `kind:` (`kind:host`, `kind:db`, `kind:postgres`, ...).
  Typos get a "did you mean" hint. Unknown names now report
  `TARGET_NOT_FOUND` from commands that take both kinds.
- `komando list [TARGET]` and `komando test TARGET` show and check servers
  and conns together. `group add/rm` and `group list` include conns.

### Safety

- Snippets count as changes, so protected servers need `--yes`, unless saved
  with `--read-only`. Snippets saved before this release are treated as
  changes too. `snippet add --mutating` is no longer needed.
- `komando secret set NAME VALUE` is refused (`SECRET_IN_ARGS`): a value on
  the command line lands in shell history. Type it, pipe it, or use
  `--from-env`.
- Removing, replacing (`add --overwrite`) or unprotecting a protected server
  or conn needs `--yes`.
- Protection follows the address: an ad-hoc `user@address`, a second host
  name for the same address and port, or a second conn to the same database
  server, file or bucket counts as protected too.
- Turning off the audit log or `audit_sql`, loosening host key checks
  (setting, or `--host-key-policy off`), and removing a deny rule need `--yes`
  (`SAFETY_SETTING`). `config set audit` accepts only on/off values.
- A person typing in a terminal is asked instead of getting an error: `[y/N]`
  for protected targets, and typing the target's name for dangerous
  commands. Agents and scripts still need `--yes` / `--allow-dangerous`.
- Names ignore upper and lower case (`Web1` and `web1` cannot both exist),
  and `all` cannot be a name. `host import` skips invalid names.

### One way to say each thing

Old names keep working for one release and print a note.

- `rm` everywhere: `group remove`, `pkg remove` and `user delete` are now
  `rm`; every `rm` also accepts `remove`, `delete` and `del`.
- `--overwrite` replaces `--force` (`host add`, `conn add`, `snippet add`).
- `--var` replaces `--param` (`ops run`).
- `--target` replaces `--host` (`audit`, `job list`) and takes any target.
- `-n, --limit` replaces `--lines` (`logs`, `svc logs`, `docker logs`).
  `fs cat -n` (line numbers) is now `--line-numbers`; `job logs --limit`
  (bytes) is now `--max-bytes`.
- `-r` is the only short flag for `--recursive` (`fs ls` used `-R`).
- `logs --file` and `--grep` lose their short flags: `-g` now means only
  `--group`, and `-f` in `logs` is kept free for a future `--follow`.
- `pkg` and `user` accept `--no-sudo`.
- Usage lines say `TARGET` everywhere (was `HOST` in `fs`, `shell`, `tunnel`).

## [0.1.0] - 2026-11-02

First release.

- Server list with groups, tags, labels, jump hosts and `~/.ssh/config` import
- SSH keys and an encrypted password vault
- Run commands and scripts on many servers in parallel; long-running jobs
- Safe file reading and editing, upload and download
- Background tunnels (local, remote, SOCKS)
- Health checks and 39 ready-made recipes; services, logs, Docker, packages, network, users, cron
- Safety: dangerous-command filter, protected servers, dry run, server identity check, audit log
- Readable text in a terminal, JSON for AI agents

[Unreleased]: https://github.com/sgnd/komando/compare/v0.35.1...HEAD
[0.35.1]: https://github.com/sgnd/komando/compare/v0.35.0...v0.35.1
[0.35.0]: https://github.com/sgnd/komando/compare/v0.34.0...v0.35.0
[0.34.0]: https://github.com/sgnd/komando/compare/v0.33.1...v0.34.0
[0.33.1]: https://github.com/sgnd/komando/compare/v0.33.0...v0.33.1
[0.33.0]: https://github.com/sgnd/komando/compare/v0.32.0...v0.33.0
[0.32.0]: https://github.com/sgnd/komando/compare/v0.31.0...v0.32.0
[0.31.0]: https://github.com/sgnd/komando/compare/v0.30.2...v0.31.0
[0.30.2]: https://github.com/sgnd/komando/compare/v0.30.1...v0.30.2
[0.30.1]: https://github.com/sgnd/komando/compare/v0.30.0...v0.30.1
[0.30.0]: https://github.com/sgnd/komando/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/sgnd/komando/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/sgnd/komando/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/sgnd/komando/compare/v0.26.2...v0.27.0
[0.26.2]: https://github.com/sgnd/komando/compare/v0.26.1...v0.26.2
[0.26.1]: https://github.com/sgnd/komando/compare/v0.26.0...v0.26.1
[0.26.0]: https://github.com/sgnd/komando/compare/v0.25.1...v0.26.0
[0.25.1]: https://github.com/sgnd/komando/compare/v0.25.0...v0.25.1
[0.25.0]: https://github.com/sgnd/komando/compare/v0.24.1...v0.25.0
[0.24.1]: https://github.com/sgnd/komando/compare/v0.24.0...v0.24.1
[0.24.0]: https://github.com/sgnd/komando/compare/v0.23.1...v0.24.0
[0.23.1]: https://github.com/sgnd/komando/compare/v0.23.0...v0.23.1
[0.23.0]: https://github.com/sgnd/komando/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/sgnd/komando/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/sgnd/komando/compare/v0.20.1...v0.21.0
[0.20.1]: https://github.com/sgnd/komando/compare/v0.20.0...v0.20.1
[0.20.0]: https://github.com/sgnd/komando/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/sgnd/komando/compare/v0.18.2...v0.19.0
[0.18.2]: https://github.com/sgnd/komando/compare/v0.18.1...v0.18.2
[0.18.1]: https://github.com/sgnd/komando/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/sgnd/komando/compare/v0.17.5...v0.18.0
[0.17.5]: https://github.com/sgnd/komando/compare/v0.17.4...v0.17.5
[0.17.4]: https://github.com/sgnd/komando/compare/v0.17.3...v0.17.4
[0.17.3]: https://github.com/sgnd/komando/compare/v0.17.2...v0.17.3
[0.17.2]: https://github.com/sgnd/komando/compare/v0.17.1...v0.17.2
[0.17.1]: https://github.com/sgnd/komando/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/sgnd/komando/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/sgnd/komando/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/sgnd/komando/compare/v0.14.1...v0.15.0
[0.14.1]: https://github.com/sgnd/komando/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/sgnd/komando/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/sgnd/komando/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/sgnd/komando/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/sgnd/komando/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/sgnd/komando/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/sgnd/komando/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/sgnd/komando/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/sgnd/komando/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/sgnd/komando/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/sgnd/komando/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/sgnd/komando/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/sgnd/komando/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/sgnd/komando/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/sgnd/komando/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/sgnd/komando/releases/tag/v0.1.0
