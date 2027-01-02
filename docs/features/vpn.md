# VPNs

Reach servers and databases that sit behind a VPN, even several VPNs at the
same time, without switching between them. [All docs](README.md)

The word after `vpn` is the kind (`wireguard`, `openvpn`, `globalprotect`,
`fortinet`, `anyconnect`, `pulse`, `f5`, `l2tp`, `ipsec`, `ikev2`,
`tailscale`, `system`, `socks`, `proxy`): `komando vpn KIND add|edit|list|
show|rename|remove|test|start|stop|status`. A VPN is run only with the kind
it was saved with; another kind is `WRONG_KIND` and the hint names the path
that fits.

## Reach a server through a VPN

```bash
komando vpn wireguard add office --config ~/Downloads/office.conf --check 10.0.0.5:22
komando host ssh add db1 admin@10.0.0.5 --via office    # a server inside the VPN
komando host ssh exec db1 -- uptime                          # connects the VPN by itself
komando test kind:vpn                               # do all VPNs work?
komando vpn wireguard status                                  # which VPNs are up, and what uses them
```

At a terminal, `komando vpn KIND add` typed alone asks step by step.

```text
$ komando vpn globalprotect status
NAME     KIND           UP    SINCE   USED BY   DETAIL
corp     globalprotect  yes   2h      web1      session running
office   wireguard      -     -       db1       connects for each command
```

## Supported VPNs

| Kind | What it is | Runs | Changes your computer's network? |
|------|------------|------|----------------------------------|
| `wireguard` | WireGuard | inside komando | no |
| `openvpn` | OpenVPN and Pritunl profiles | inside komando | no |
| `anyconnect` | Cisco AnyConnect and ocserv | inside komando | no |
| `tailscale` | Tailscale, or your own Headscale server (`--server URL`; use Headscale 0.29.8 or newer) | inside komando | no |
| `fortinet` | Fortinet SSL VPN (FortiClient) | `openconnect` and `ocproxy` when installed, else inside komando (experimental, see below) | no |
| `globalprotect` | Palo Alto GlobalProtect | inside komando without `--user` (the browser sign-in); with `--user`, `openconnect` and `ocproxy` when installed; tried on Prisma Access (see below) | no |
| `f5` | F5 BIG-IP SSL VPN | `openconnect` and `ocproxy` when installed, else inside komando (experimental) | no |
| `pulse` | Pulse Secure / Ivanti Connect Secure | `openconnect` and `ocproxy` when installed, else inside komando (experimental) | no |
| `l2tp` | L2TP/IPsec with a pre-shared key (Windows Server, MikroTik, strongSwan + xl2tpd, many routers) | inside komando | no |
| `ipsec` | Cisco-style IPsec: group name and password, then your login (XAUTH): Cisco ASA/IOS, MikroTik, strongSwan; the "IPSec" type of macOS and iOS | inside komando | no |
| `ikev2` | IKEv2/IPsec, with a pre-shared key or a user login (EAP-MSCHAPv2) checked against the server's certificate | inside komando | no |
| `socks` | a SOCKS5 proxy that is already running (`komando host ssh tunnel start bastion -D 1080`, a company proxy); with a login: `--user` and `--credential` | already running | no |
| `proxy` | an HTTP proxy that tunnels connections (CONNECT), such as a company proxy: `--proxy-address proxy.corp:3128` or `https://proxy.corp`, its login with `--user` and `--credential` | already running | no |
| `system` | a VPN set up in your computer's own settings | by your computer | yes |

`komando vpn KIND add --help` shows the flags of that kind;
`komando schema vpn KIND add` lists them for a program
(see [Reference: komando schema](output.md#reference-komando-schema)).

"Inside komando" means: no extra program, no Docker, no admin rights.
Your computer's routes and DNS stay the same, so two VPNs that use the
same addresses (both `10.0.0.0/8`) do not get in each other's way. Names
inside the VPN (`db.internal`) are looked up with the DNS servers the
VPN's own configuration gives.

## Add a VPN

A VPN that logs in with a password, pre-shared key or auth key reads it
from the vault: store it first with `komando credential password add NAME` (it asks for
it, hidden), then name it in `--credential` or `--psk-credential`. Or type it
when you add the VPN: `--ask-password` stores it as `credential:NAME-pass`, and
`--ask-psk` stores a pre-shared key as `credential:NAME-psk`.

Pick the line for your kind of VPN:

```bash
komando vpn wireguard add office --config ~/Downloads/office.conf --check 10.0.0.5:22
komando vpn openvpn add office --config office.ovpn --user alice --credential office-pass --check 10.8.0.1:22
komando vpn globalprotect add office --portal vpn.example.com --user alice --credential office-pass --mfa
komando vpn globalprotect add office --portal vpn.example.com     # signs in through a browser window at `vpn KIND start`
komando vpn tailscale add office --credential ts-authkey
komando vpn l2tp add office --server vpn.example.com --psk-credential office-psk --user alice --credential office-pass --check 10.1.0.5:22
komando vpn ipsec add office --server asa.example.com --id staff --psk-credential office-group --user alice --credential office-pass
komando vpn ikev2 add office --server vpn.example.com --user alice --credential office-pass --check 10.2.0.5:22
komando vpn system add office --service "Corp VPN" --check 10.20.0.1:443
komando vpn socks add office --proxy-address 127.0.0.1:1080
komando vpn proxy add office --proxy-address proxy.corp.example:3128
```

- `--check host:port` is an address that answers only through the VPN.
  `komando test` and `komando vpn KIND start` connect to it to prove the VPN works.
  Always add one; `system` and `openvpn` VPNs need it. Without one, a SOCKS
  or HTTP proxy VPN is checked by connecting to the proxy itself.
- `--config` takes the WireGuard `.conf` or OpenVPN `.ovpn` file. komando
  stores it in the vault, together with its keys. The original file
  still holds the private key: delete it yourself if you no longer need
  it. komando's guard keeps an AI agent away from a file of keys, so an
  agent that added the VPN asks you to delete the file by hand.
  The vault secrets are named after the VPN: `NAME-key` and `NAME-psk`
  (WireGuard) or `NAME-config` (OpenVPN). If a secret of that name exists
  already, `vpn KIND add` stops with `SECRET_EXISTS` and saves nothing, so it
  never replaces a secret that a server or a file uses. Pick another VPN
  name, or move the secret away first (`komando credential password rename`, or `komando
  credential password remove` if an earlier VPN of that name left it). `--overwrite` may
  reuse the secrets of the VPN it replaces, when nothing else uses them,
  and a secret that nothing uses and that holds the same key already (the
  same file added again after `vpn KIND remove`) is reused too.
- WireGuard's key exchange (X25519) is not post-quantum. A `PresharedKey`
  in the `[Peer]` section adds a symmetric key to it, which a quantum
  computer cannot break later from recorded traffic. komando keeps it in
  the vault as `NAME-psk` and uses it on every connection. Make it on the
  server with `wg genpsk` (256 random bits) and put the same line in the
  server's `[Peer]` for you and in your `.conf` before `vpn wireguard add`;
  never type it on a command line. komando supports one preshared key per
  VPN.
- `--credential` and `--psk-credential` take the name of a secret saved
  with `komando credential password add NAME` (see [Secrets](secrets.md)); another store
  (`env:VAR`, `op://...`) is refused. For Tailscale it is an auth key. The VPN sends
  it (and `--psk-credential`) to its server each time it connects, so when an AI
  agent adds a VPN with one, or points a VPN at another server or address,
  a person allows it: `--yes` and a click in komando's window, which names
  the references and the server (`SECRET_DESTINATION`).
- `--portal` is the VPN server for `anyconnect`, `fortinet`,
  `globalprotect`, `f5` and `pulse`.
- `--auth-group` (`anyconnect` only) is the group to sign in to when the
  server offers more than one. See
  [AnyConnect and the other SSL VPNs](#anyconnect-and-the-other-ssl-vpns).
- `--server` is the VPN server for `l2tp`, `ipsec` and `ikev2`, and
  `--psk-credential` its pre-shared key ("shared secret"; for `ipsec` the group
  password), as a reference like `--credential`. See
  [L2TP/IPsec, IPsec and IKEv2 details](#l2tpipsec-ipsec-and-ikev2-details).
- `--service` (`system` only) is the VPN's name in your computer's
  settings. With it, `komando vpn KIND start` connects the VPN for you (macOS:
  `scutil`; Linux: NetworkManager). Without it, connect the VPN yourself;
  komando checks it with `--check`.
- `vpn KIND add` takes `--label` and `--protected` too.

## Use a VPN

Put the VPN first in `--via`. A command that needs it connects it by itself:

```bash
komando host ssh add db1 admin@10.0.0.5 --via office                        # a server inside the VPN
komando database postgres add prod-db postgres://app@10.0.0.9/app --via office,bastion # VPN, then a bastion
komando host ssh exec db1 -- uptime
komando host ssh tunnel start prod-db                                            # open it in TablePlus, psql, ...
komando host ssh tunnel start office -D 1080                                     # a SOCKS proxy on port 1080 that goes through the VPN
```

A path uses one VPN, and it comes first: a VPN after another step stops with
`VIA_ORDER`. To reach a network that needs a second VPN:

- **A server that is already in the second network** goes after the VPN:
  `--via office,bastion`, where `bastion` itself is connected to the second
  network. komando needs no second VPN.
- **Without such a server**, connect one of the two VPNs on this computer
  with its own app, and put only the other one in `--via`. komando opens it
  over the connection this computer has, so through the first one. Connect
  the one that the other VPN's server is behind.

When the VPN is down and the first server behind it has a public IP address,
the `VPN_DOWN` hint says so and names the edit that takes the VPN off the
path. Use it only when that server also answers without the VPN.

How long a VPN stays up depends on its kind:

- **Session VPNs** (OpenVPN, AnyConnect and the other SSL VPNs, L2TP,
  IPsec, IKEv2, Tailscale) run in the background once connected, and
  later commands reuse the session. When a command connects one by
  itself, it says so on one line:

  ```text
  komando: vpn corp connected; it stays up until unused for 30m (`komando vpn globalprotect stop corp` stops it)
  ```

- **WireGuard** connects for each command, so nothing stays running.
  After `komando vpn wireguard start office`, a WireGuard VPN is kept up and reused
  like a session, which saves a handshake on every command.
  One WireGuard key runs in one session at a time on this computer, for
  every komando home of your user. A second `vpn KIND start` with the same key
  reuses the running session when it belongs to the same home and
  answers (`shared_with` names the VPN it shares); otherwise it stops with
  `VPN_KEY_IN_USE`, which names the other process and its home. Two
  `vpn KIND start` at the same moment: the second waits up to 5 seconds for the
  first session of the same home to come up, then reuses it. A lock
  whose process has ended is taken over. The lock folder must be a real
  folder of your user: a symlink or another user's folder is refused,
  and a wider mode is set to 0700. `vpn KIND stop` on one of them
  removes only its own entry: the session keeps running for the others,
  and the last one's `vpn KIND stop` stops it. The answer and its `--dry-run`
  say which.
- **SOCKS, HTTP proxy and `system`** VPNs are already running; komando
  only uses them.

A session that is unused for 30 minutes is closed. Use means a
connection through it: one that stays open (a `shell`, a
tunnel) counts for as long as it is open. To change that:
`komando config set vpn_idle 1h` (`0` keeps it up until you stop it).

## VPNs that need a person (MFA, SSO)

Add `--mfa` when the login needs a person: a one-time code, a push
notification, a browser sign-in. komando sets this by itself for an SSL
VPN (`anyconnect`, `globalprotect`, `fortinet`, `f5`, `pulse`) without
`--credential`, a Tailscale VPN without an auth key, and an `openvpn`,
`l2tp`, `ipsec` or `ikev2` VPN with `--user` but no `--credential`.
Then a person connects it once:

```bash
komando vpn globalprotect start corp           # log in here, MFA included
komando host ssh exec web1 -- uptime   # later commands (and agents) reuse the session
komando vpn globalprotect stop corp
```

Typed alone at a terminal, `komando vpn KIND start` asks which VPN, with a list
of yours to pick from.

An AI agent never logs in. Without a session it gets `VPN_LOGIN_REQUIRED`
(exit 4); the hint names `komando vpn globalprotect start corp` for the person.
`komando vpn globalprotect start corp --dry-run` shows `would_connect: false` and
`meta.would_be_blocked`. komando never answers MFA by itself.

Tailscale without an auth key works the same way: `komando vpn wireguard start office`
shows the login page once, and the node stays logged in after that.

`vpn KIND stop` says what the disconnect does to the servers and conns that use
the VPN:

```text
disconnected corp
  web1 stop answering until a person runs `komando vpn globalprotect start corp`
```

A VPN without a person's login is connected again by the next command that
needs it (`--dry-run` shows the same list first; in JSON it is `affects`).

## Manage VPNs

```bash
komando vpn wireguard list                              # all VPNs
komando vpn wireguard test office                       # does it connect? (same as komando test office)
komando vpn wireguard show office                       # its settings and what uses it
komando vpn wireguard edit office --check 10.0.0.6:22   # change a setting (see the list below)
komando vpn wireguard status                            # which are up, since when, what uses them
komando vpn wireguard rename office office-jkt          # rename; every --via path follows
komando vpn wireguard remove office                         # remove (several names or a selector allowed)
komando vpn socks edit tag:prod --protected        # mark VPNs protected (like host ssh edit)
```

- `vpn wireguard status`: a session VPN is up while its session runs; a SOCKS or
  HTTP proxy VPN when its address answers; a `system` VPN when its
  `--check` address answers. WireGuard connects for each command, unless
  you ran `komando vpn KIND start` for it: then it stays up like a session, and
  `vpn wireguard status` shows how long ago its last WireGuard handshake was
  (`last_handshake_at`, `handshake_age_seconds`) and the tunnel's state
  (`tunnel_state`): `up`; `idle` when there was no handshake for 3
  minutes but nothing was sent either (WireGuard does not handshake on an
  unused tunnel); `dead` (also `tunnel_dead: true`) when there was no
  handshake for 3 minutes although something was sent or a
  `PersistentKeepalive` is set. Check a dead one with
  `komando vpn KIND test NAME`. Each VPN also says `needs_login`: whether
  connecting it needs a person to log in (MFA or a browser sign-in, or a
  user with no saved password). While such a VPN is down, a command behind
  it stops with `VPN_LOGIN_REQUIRED`. `needs_login` is what komando can know
  from what is saved: it cannot know that a server will ask a question the
  VPN's settings do not show. An SSL VPN saved with a password, or an
  OpenVPN profile with a challenge, says `needs_login: false` and still ends a
  script's connect with `VPN_LOGIN_REQUIRED` when the server asks for a code:
  the stop says which kind of question it was (`details.reason` is `prompt`,
  `details.asks` is `code`, `password`, `text`, `choice` or `notice`, or
  `browser` for a browser sign-in), never the server's words. A person then connects it once with
  `komando vpn KIND start NAME`.
- `vpn KIND remove` refuses a VPN that is still on a `--via` path (`VPN_IN_USE`, also
  with `--dry-run`). Change those `--via` paths first. Its answer lists the
  VPNs it removed (`removed`, always a list); `--dry-run` lists them as
  `would_remove`. Its keys stay in the vault until `komando credential password remove`; a
  new WireGuard or OpenVPN VPN of the same name needs them gone first,
  unless it is added from the same file.
- `vpn KIND edit` changes `--check`, `--proxy-address`, `--user`, `--credential`,
  `--portal`, `--server`, `--psk-credential`, `--id`, `--remote-id`, `--ca`,
  `--service`, `--mfa`, `--legacy-crypto`, `--allow-pap`, `--notes`,
  `--label KEY=VALUE` (an empty value removes it), `--protected`, and
  groups and tags: `--add-group` and `--add-tag` add one, `--rm-group` and
  `--rm-tag` take one away. `--unset` clears `user`, `credential`,
  `psk-credential`, `id`, `remote-id`, `ca`, `check` or `notes`; it does not take
  `mfa` or `protected`. An AI agent that swaps or clears a VPN's `--ca`
  needs a person's yes (`SAFETY_SETTING`): another CA lets another server
  get the VPN's login.
- `vpn KIND edit` and `vpn KIND remove` take several names or a selector (`@office`,
  `tag:lab`), as `host ssh edit` and `host ssh remove` do.
- A protected VPN (`--protected`) needs a person's yes before it is
  changed, replaced or removed (`PROTECTED_TARGET`). At your terminal
  komando asks you first; an AI agent or a script adds `--yes` after a
  person agrees. Turning its protection off (`--protected=false`) or
  turning `--mfa` off weakens a check, so it needs that yes too
  (`SAFETY_SETTING`). See [Safety](safety.md#what-needs-a-yes).
- To give a WireGuard or OpenVPN VPN a new config file, add it again with
  `--overwrite`.
- `vpn KIND rename` refuses a VPN that is up: run `komando vpn KIND stop NAME` first.
  The vault secrets `vpn KIND add` made under its name (`OLD-key`, `OLD-psk`,
  `OLD-config`, `OLD-pass`) move to the new name when only this VPN uses
  them, so a new VPN can take the old name.

## OpenVPN details

komando has its own OpenVPN client. It supports UDP and TCP, `tls-auth` and
`tls-crypt`, AES-GCM, ChaCha20-Poly1305 and AES-CBC, and logging in with
a user name and password, with a client certificate, or both. The
certificate and its key must be inline in the profile and the key must have
no passphrase: an encrypted key, `pkcs12` and smart cards are refused.

- The profile is checked when you add it. An option the client does not
  understand is refused by name (`OVPN_UNSUPPORTED`), and what a person
  should know about it (no check of the server's certificate, below) is in
  the answer's `warnings`.
- The server's certificate must come from the profile's `<ca>`. The client
  also checks what the profile asks for, the way OpenVPN does:
  `remote-cert-tls server` (the certificate must say serverAuth),
  `ns-cert-type server`, `remote-cert-eku`, `remote-cert-ku`, and
  `verify-x509-name` (by default the whole subject must match exactly,
  attribute by attribute and in order, such as
  `"C=US, O=Corp, CN=vpn.corp.com"`).
- A profile that asks for none of these still gets one check: the server's
  certificate must be marked for a server (serverAuth, or the older
  nsCertType server). Otherwise another user's certificate from the same
  CA could pretend to be the server; OpenVPN itself only warns there. If
  your server's certificate is marked for neither, the error shows the
  name in it. Check that name with the VPN's admin, then add
  `verify-x509-name NAME name` to the profile (or have the certificate
  issued again with serverAuth).
- When the server pushes an `auth-token`, komando logs in with it when the
  keys are renewed, so a one-time code is not asked for again. The token is
  never logged.
- Compression (`comp-lzo yes`, `compress lz4`) is refused too: compressing
  before encrypting leaks data (the VORACLE attack). `comp-lzo no` and
  `compress stub-v2` are fine.
- With `auth-user-pass` in the profile, give `--user` and either
  `--credential`, or no `--credential`: komando then sets `--mfa` itself, and
  a person types the password (with a PIN or one-time code, for Pritunl) at
  `komando vpn KIND start`. `--mfa` with `--credential` only marks the VPN as
  one a person must connect: the saved password is sent, and nothing is
  asked unless the server asks. Plain OpenVPN profiles exported from Pritunl
  work.
- A server that asks for a code after the user name and password is answered
  by a person at `komando vpn KIND start`, in the two ways OpenVPN has:
  - a profile with `static-challenge "question" 0` (or `1`, the answer is
    shown as it is typed) asks the question first, and the answer goes to
    the server with the password;
  - a server that refuses the login with a challenge (`CRV1`) is asked again
    on a new connection: the question is shown, and the answer goes back
    with the user name the server named, without the password. At most 8
    questions are asked in one login; a challenge that asks for no answer is
    a refused login.

  The server's words are shown as the server's, and what you type is never
  printed, logged, audited or kept. A script, an agent or an app that meets
  such a question stops with `VPN_LOGIN_REQUIRED`, which says the server asks
  for a code (`details.asks` is `code`). A profile with `static-challenge` but
  no `auth-user-pass` ignores it and says so in `warnings`.
- A push approval (Duo, Okta, an authenticator app) that the server holds
  its answer for works as long as the server answers within about 60
  seconds of the connection: komando's client gives each connection 60
  seconds to finish its login (the `connect_timeout` setting, when it is
  longer), which is also OpenVPN's own default for the server
  (`hand-window`). The time you take to answer a question between two
  connections is not counted: `komando vpn openvpn start` waits for you, and
  each answer starts its wait again. Once the answer went out, komando does not send the login
  again; it only repeats `PUSH_REQUEST` every 3 seconds until the options
  arrive. After 3 seconds without an answer it tells you to approve on your
  phone. komando does not speak `AUTH_PENDING`, so a server that needs longer
  than 60 seconds ends the login.
- Each session's local port needs a login only komando knows, so other users
  of your computer cannot use it.
- komando reads the `.ovpn` and refuses anything it and OpenVPN could read
  differently (backslash escapes, stray quotes, over-long lines, odd inline
  tags). A profile that leans on one of those tricks is refused; write it
  in plain form instead.

## AnyConnect and the other SSL VPNs

`anyconnect` runs inside komando. Traffic goes over DTLS (UDP, faster) when
the server offers it, and falls back to TLS when UDP is blocked.

A server that offers more than one group to sign in to (the group list of
the Cisco client) is asked: `komando vpn anyconnect start NAME` shows the
groups and you choose one. komando never takes the first group silently.
To connect from a script or an agent, save the group with
`--auth-group NAME` on `vpn anyconnect add` or `edit` (the group's value,
or its name as the list shows it: a value is matched first, and a name
must name one group only); `vpn anyconnect show` says it as `auth_group`,
and `--unset auth-group` clears it. Without a saved group, a start with
nobody to choose stops with `VPN_LOGIN_REQUIRED` (`details.reason` is
`prompt`, `details.asks` is `choice`). A saved group the server does not
offer ends the login, also when the server offers one group only: komando
never signs in to another group in its place. Clear the saved group and
choose again at `komando vpn anyconnect start`.

`fortinet`, `globalprotect`, `f5` and `pulse` also have their own clients in
komando. `globalprotect` has been tried against a real Prisma Access portal
and gateway, with the browser sign-in and Cloud Authentication Service
below. `fortinet`, `f5` and `pulse` are experimental: written to the
vendors' protocols, but not tried against the vendors' own servers.
komando uses these clients:

- when the `openconnect` program is not installed, or
- always, when `KOMANDO_EXPERIMENTAL_VPN` names them
  (`KOMANDO_EXPERIMENTAL_VPN=fortinet,pulse`, or `all`).

Otherwise, if `openconnect` is installed, komando runs it together with
`ocproxy`. That also leaves your computer's network unchanged. Both
programs must be installed; when one is missing, `vpn KIND start` stops with
`VPN_CLIENT_MISSING` (exit 3) and says how to install it. A GlobalProtect
VPN without `--user` always uses komando's own client: only that one does
the browser sign-in below.

### GlobalProtect with a browser sign-in

Many GlobalProtect portals log in through a web page: your company's
sign-in (Microsoft, Okta, Google ...) with a one-time code, also when the
portal uses Palo Alto's Cloud Authentication Service. Add such a VPN with
only its portal, no user and no password:

```bash
komando vpn globalprotect add corp --portal vpn.example.com
komando vpn globalprotect start corp
```

`komando vpn KIND start` asks the portal how it logs in. For a browser sign-in it
opens a window of Chrome, Edge, Brave or Chromium (whichever is on your
computer) with an empty, temporary profile: it shares nothing with your own
browser and is removed afterwards. Sign in there, with your password and
code. The window closes by itself and the VPN connects. Later commands, and
AI agents, use that session; komando never types a password or a code into
the page.

On Windows komando looks for the browser in Program Files, then Program
Files (x86), as Windows names them (not as the environment names them):
Chrome, then Edge, then Brave. It uses one only when the administrators
alone can change it and its folders. A browser installed only in your
own user folder (AppData) is not used: any program you run, an AI agent
too, can write there.

- The portal lists its gateways. komando takes the one the portal ranks
  first for your region, and the next one when that gateway cannot be
  reached.
- A gateway that does not take the portal's login has a sign-in of its
  own. komando says so and shows it in the same window; whether you type
  your password again there is up to your company's sign-in.
- A VPN saved with a user (`--user`) takes only a sign-in for that user,
  in komando's own window, by a pasted address and through the app alike:
  `CORP\ana`, `ana@corp.example` and `ANA` are `ana`; with `--user` holding
  an `@` or a `\` the whole name must match. Another user stops the start
  with `VPN_LOGIN_FAILED`. A VPN saved without a user compares nothing.
- To sign in only once, give a gateway's own address as `--portal`
  (`komando vpn globalprotect edit corp --portal gw1.example.com`): komando then
  skips the portal.
- With none of those browsers, the sign-in opens in your own browser. The
  last page has a link or button that opens GlobalProtect: copy that
  link's address (it starts with `globalprotectcallback:`) and paste it
  into the terminal. komando prints the address it opened
  (`komando: sign in at ...`). A portal that starts the sign-in with a form
  rather than an address gets one on `127.0.0.1`, which shows that form
  once, as a page with an origin of its own (it cannot reach another
  service's cookies on `127.0.0.1`). The form holds no password. While
  your browser opens it, another user of this computer can see the
  address in the list of running programs and open it first. You then
  see "already opened": run the command again.
- Over SSH, or on Linux with no display, komando opens no window and
  starts no browser: either would be on a screen you do not see. Open the
  printed address in your own browser and paste the result. An address on `127.0.0.1` is on
  the computer you are connected to: forward its port first
  (`ssh -L PORT:127.0.0.1:PORT` to it).

### A sign-in shown by the desktop app

`komando vpn KIND start NAME --sign-in-to-app` is for the desktop app on
macOS, not for a terminal: the app shows the sign-in in its own window and
asks the VPN server's questions in its own sheet, instead of komando
opening a window or asking at a terminal. It is taken by `anyconnect`,
`fortinet`, `f5`, `globalprotect`, `pulse`, `openvpn`, `ipsec`, `l2tp` and
`ikev2`. Nothing changes without it.

- The app passes one end of a stream socketpair as descriptor 3. komando
  writes one JSON line per message on it, and reads one line back for a
  page or a question. stdin is not read. komando's own secrets (a saved
  password, the vault's passphrase, a session cookie) never travel on it:
  a saved password goes to the server from komando, and the app is asked
  only what is left.
- A **page** (`"type":"page"`, GlobalProtect's browser sign-in): `vpn`,
  `step`, `server` (the VPN's host it is for), an https `url` or a form as
  `html`, `answer_prefix`. The line back is the address the sign-in ended
  on. A portal and then a gateway are steps 1 and 2; a third is refused.
- A **question** (`"type":"question"`): `vpn`, `step` and `round` (the
  server step, 1 the portal or the VPN's one server and 2 a gateway, and
  the question within it), `kind` (`password`, `code`, `text`, `choice` or
  `notice`), `server` (the host the answer goes to), `text` (the server's
  words, cleaned of control and direction characters, about 200 characters,
  2000 for a notice), `label` (komando's own words), `hidden` and, for a
  choice, `options`. komando sets the kind, `hidden`, the label and the
  server, never from the server's words; a password is always hidden. The
  line back is the answer (at most 4 KiB), one of the `options` as sent for
  a choice, `accept` or `decline` for a notice.
- **Waiting** (`"type":"waiting"`, with `vpn` and `server`): the server
  has held the last answer for 3 seconds, as it does while the person
  approves the login on a phone. It comes once per answer.
- A request that carries an answer may be held up to 120 seconds and is
  never sent again, also when it times out or its connection breaks: a
  second send would be a second push on the phone. When a person answers
  the login (through the app or at the terminal), OpenVPN waits up to 120
  seconds for the server's options after the login (the server's own
  `hand-window` may end it sooner); with nobody to approve a push, the
  limits stay as they were.
- The limits end the start with `VPN_LOGIN_FAILED`. Its details give the
  `reason` as a fixed word, so an app never reads the text: `closed` (the
  channel's end), `timeout` (no answer to a page in 10 minutes or to a
  question in 5, or a held answer past 120 seconds), `not_taken` (the app
  did not take a message in 10 seconds), `bad_answer` (a line before its
  page or question, an answer too long or with a control character, not a
  GlobalProtect login, not one of the options, more than 8 questions in a
  step or a question from a third server), `bad_server_choice` (a kind
  komando does not show, or options that look the same once cleaned),
  `declined` (a declined notice), `stopped` (the command was stopped) or
  `wrong_user` (below). Nothing is asked or sent again.
- A server that asks for a new password (an expired one) stops the start
  with `VPN_LOGIN_REQUIRED`, `reason: password_change`: change it at a
  terminal, then save the new one with `komando credential password add NAME`.
  Pulse reaches it when its server says the password expired, AnyConnect
  when its form asks for a new password (a password field named
  `new_password`, `verify_password` or the like) or a token's new PIN
  (`new_pin`, `new_secondary_password` ...: set it at a terminal; nothing
  is saved for it). The app is never asked for one.
- A locked vault stops the start before anything is sent, with
  `AUDIT_UNAVAILABLE`, `reason: vault_locked` (the store, which keeps the
  audit log, shares the vault's key). The app never asks for the vault's
  passphrase.
- A question of the VPN's session after it is up (a reconnect) has no app
  to go to: it ends the session, and the next command behind the VPN stops
  with `VPN_LOGIN_REQUIRED`.
- It is refused for an AI agent (`VPN_LOGIN_REQUIRED`, `reason: agent`), at
  a terminal, on Windows and Linux, for a kind whose login asks nothing
  (WireGuard, Tailscale, the proxies, `system`), and for an SSL VPN that
  signs in through `openconnect`, which asks its questions at a terminal
  (USAGE): a GlobalProtect VPN saved with a user, or a `fortinet`, `f5` or
  `pulse` VPN, when openconnect is installed and
  `KOMANDO_EXPERIMENTAL_VPN` does not name the kind. Connect those in a
  terminal, or choose komando's own client with
  `KOMANDO_EXPERIMENTAL_VPN=KIND`. komando's own programs never get the
  descriptor.
- Whether a komando has it: `features` of `komando version -o json` lists
  `sign_in_to_app` (the page) and `sign_in_to_app_questions` (the
  questions), on macOS only.
- The audit's record of a start says how its sign-in was shown: `sign_in`
  is `app`, `window` (komando's own), `paste` or `none`. Through the app it
  also lists `questions`: the kinds asked, in order. Never a text, an
  option or an answer; an answer typed hidden is hidden in every error
  text of the command.

## L2TP/IPsec, IPsec and IKEv2 details

All three run inside komando: IPsec (IKE and ESP) and, for `l2tp`, L2TP
and PPP are komando's own code. ESP always travels in UDP (port 4500), so no
admin rights are needed; the server must allow UDP 500 and 4500 and NAT
traversal (nearly all do).

What you need from the VPN's administrator, or from the VPN settings on a
computer where it already works:

| Kind | Settings | komando flags |
|------|----------|---------------|
| `l2tp` | server, pre-shared key ("shared secret"), user name, password | `--server`, `--psk-credential`, `--user`, `--credential` |
| `ipsec` | server, group name, group password, user name, password | `--server`, `--id`, `--psk-credential`, `--user`, `--credential` |
| `ikev2`, user login | server, remote ID (if not the server's name), user name, password; the CA certificate if the server's certificate is not a public one | `--server`, `--remote-id`, `--user`, `--credential`, `--ca FILE` |
| `ikev2`, pre-shared key | server, local ID, pre-shared key | `--server`, `--id`, `--psk-credential` |

```bash
komando credential password add office-psk          # type the pre-shared key
komando credential password add office-pass         # type your password
komando vpn l2tp add office --server vpn.example.com --psk-credential office-psk \
  --user alice --credential office-pass --check 10.1.0.5:22
komando test office
```

- Without `--credential`, a person types the password at
  `komando vpn KIND start NAME` (a password with a one-time code works too,
  as one joined string, where the server takes it that way).
- An `ipsec` server (XAUTH) that asks a question after the password, such as
  a one-time code, an answer or the next code of a token, asks it of a
  person at `komando vpn ipsec start NAME`: the server's words are shown and
  what is typed goes to the server, never to a log or to the audit. A script
  or an agent that meets such a question stops with `VPN_LOGIN_REQUIRED`,
  which says the server asked for a code or an answer (`details.reason` is
  `prompt`, `details.asks` the kind). On Windows a VPN's background session
  cannot hand a question to the command that started it, so there such a
  question is not asked, and the stop is the same: type the code joined to
  the password, where the server takes it that way.
- `l2tp` logs in to PPP with MS-CHAPv2, and checks the server's proof
  that it knows your password too. With a shared pre-shared key anyone who
  knows that key can pretend to be the server, so a server that asks for a
  weaker login is asked for MS-CHAPv2 instead: PAP hands the server your
  password itself, and CHAP-MD5 or no login prove nothing about the
  server. A server that insists stops with an error that says so. The link
  never comes up before the login. If the server cannot do better and you
  accept that, allow the weak logins for that VPN only:
  `komando vpn l2tp edit office --allow-pap`.
- `ipsec` with a group name (`--id`) logs in with IKEv1 aggressive mode,
  like Cisco's own clients. Anyone who sees that login can guess the group
  password offline, and with it pretend to be the server. The session log
  and `komando doctor` warn about it; use `ikev2` if the server offers it.
- `ikev2` with a user login checks the server's certificate against your
  computer's trusted CAs, or against `--ca`, and that it is made out to the
  server's name (or `--remote-id`). komando never skips that check.
- Sessions stay up: komando answers the server's liveness checks and
  rekeys, makes new keys itself before old ones expire, and notices when the
  server goes away.
- Ciphers for IKEv1 (`l2tp`, `ipsec`): AES with SHA-256 or SHA-1 and DH
  group 14 (2048-bit) or 19; ESP with AES-GCM or AES-CBC. The server can
  only pick one of those, nothing weaker. 3DES and DH groups 2 and 5 are
  weak (a well-funded attacker can break them) and are not offered: a
  server that wants them stops with an error that says so. If its admin
  cannot change that, allow them for that VPN only:
  `komando vpn l2tp edit office --legacy-crypto`. They then come after the
  strong ones, and the session log warns when the server picks one. IKEv2:
  AES-GCM and AES-CBC with SHA-2 or SHA-1, DH groups 14, 19, 20, 31 (and 2
  for old servers). Single DES and MD5 are never used.
- `--legacy-crypto` and `--allow-pap` make the login weaker, so turning
  one on needs a person's yes: at your terminal komando asks you first; an
  AI agent or a script adds `--yes` after a person agrees. Turn them on
  when you add the VPN (`komando vpn l2tp add office ... --legacy-crypto`)
  or later with `komando vpn KIND edit`; `--legacy-crypto=false` and
  `--allow-pap=false` turn them off again. `komando doctor` lists every VPN
  that has one on.
- When a session ends by itself, `komando vpn wireguard status` shows why in
  `last_end`.
- If the server does not answer, run `KOMANDO_IPSEC_DEBUG=1 komando vpn KIND start
  NAME`: the session log then lists every IKE message sent and received
  (sizes and types, never keys). Only sends and nothing received means UDP
  500 does not get through, or the server ignores komando's offer.

## Limits

- WireGuard uses the `MTU` line of its config file (1420 when there is
  none). With VPNs stacked inside each other, lower it there.
- `fortinet`, `f5` and `pulse` are experimental, and Pritunl's PIN or
  one-time-code login has not been tried against a Pritunl server.
- GlobalProtect: Prisma Access gateways behind a load balancer are not
  supported. Such a gateway is refused with an error that names the
  portal's other gateways; add one of those as the VPN's `--portal`.
- GlobalProtect: the device report (HIP) some companies ask for is not
  supported. A VPN that needs it connects but may let no traffic through.
- `l2tp`: a tunnel secret on the L2TP layer ("L2TP secret" or "challenge")
  is not supported.
- Pulse/Ivanti: a server that asks for a client certificate (EAP-TTLS) or
  for Host Checker is refused with a clear error. Traffic stays on TLS;
  komando does not switch it to UDP (ESP).
- A `system` VPN changes your computer's routes. `vpn KIND start` compares the
  routes before and after, and warns when two networks claim the same
  addresses.

### What a route's proxy does not connect to

The SOCKS proxy komando serves for a route (a tunnel started with `-D`, or a VPN's
own session) does not connect a client to this computer's own addresses:
`localhost`, this computer's name, a loopback, interface or link-local address, a
zone, and a name that resolves to one. It refuses with `OWN_ADDRESS_DENIED`, and
the client gets "connection not allowed".

Where the route has a far end of its own, the proxy also does not connect a
client to that far end's own addresses: its loopback (`127.0.0.0/8`, `::1`),
`0.0.0.0` and `::`, its own link (`169.254.0.0/16`, `fe80::/10`, a zone), a cloud
metadata address (`169.254.169.254`, `fd00:ec2::254` and the like), multicast and
broadcast, an IPv6 address that carries one of those (`::ffff:127.0.0.1`), and
`localhost` or a number in another form (`127.1`). A name is resolved there, where
the connection would be made; one answer of that kind refuses the name, and the
proxy connects to the address it judged, never to the name again. It refuses with
`FAR_OWN_ADDRESS_DENIED`, the client gets "connection not allowed", and the words
do not repeat the destination. On a tunnel over an SSH server the server's other
addresses count as its own too: its LAN and public addresses, a bridge such as
`172.17.0.1`, and their broadcast addresses, so a service bound to every address
behind the server's firewall stays closed to a client. The proxy reads them from
the server (`ip -o addr show`, else `ifconfig -a`) on the first client's
connection, and again after 10 minutes or a new connection to the server. Other
private addresses of the far network (`10.x`, `192.168.x`) are what a route is
for and stay allowed. A site saved through the server (`komando site web add
NAME URL --via web-1`) is reached at its address and port, also on the server's
LAN or public address; never on its loopback, link-local or metadata addresses. To reach a service on a server's own loopback, save a forward:
`komando host ssh tunnel start web-1 -L 8080:127.0.0.1:8080`.

Which routes are checked:

| Route | This computer's own addresses | The far end's own addresses |
|---|---|---|
| `system` VPN | every destination, by the addresses a name resolves to | (the far end is this computer: the left column) |
| `tailscale` VPN | every destination, by the addresses a name resolves to: the tailnet's own DNS first, then this computer's resolver for a name the tailnet cannot answer. A session that komando 0.29 or older started has no check: a tunnel through it is refused with `VPN_RECONNECT_REQUIRED`, and the session keeps running (below) | (the left column holds them) |
| `socks` or `proxy` VPN whose address is on this computer | the destination as written (no lookup): an address of this computer, `localhost`, a zone. What the local proxy does with any other name is its own | (the left column holds them) |
| `socks` or `proxy` VPN elsewhere | not checked: an address of this computer is the far side's | only as written (no lookup): an address, `localhost`, a number in another form. The outer proxy resolves a name itself, so a name it resolves to its own loopback is not seen here |
| WireGuard, OpenVPN, IPsec, L2TP, IKEv2, AnyConnect, GlobalProtect, Fortinet, Pulse, F5 | not checked: they connect inside their own network | every destination, by what the VPN's own DNS answers. A session that komando 0.31 or older started does not check it: a `-D` tunnel through it is refused with `VPN_RECONNECT_REQUIRED`, and the session keeps running (below) |
| a tunnel over an SSH server (`-D`) | not checked: the server connects, not this computer | every destination, by what the server answers (`getent ahosts`, its own resolver), and the server's own other addresses. Where the server runs no command for komando, every name is refused and only the addresses above are judged ([Tunnels](tunnels.md#limits)) |

A name that does not resolve is not refused: the client gets "host unreachable". A
forward (`-L`) goes to its target as the person saved it: over a `system` or
`tailscale` VPN it is checked against this computer the same way, never against
the far end. A session that komando 0.31 or older started does not check the far
end at all, so a forward through it goes on as before.

A tunnel never stops a session that runs, also one an older komando started: other
programs may use that session, and starting it again may need a person's sign-in.
A `-D` tunnel through such a session (any tunnel through a Tailscale session of
komando 0.29 or older) is refused with `VPN_RECONNECT_REQUIRED` (exit 6), and the
session is left as it was. Reconnect the VPN when nothing needs it, with
`komando vpn KIND stop NAME` and `komando vpn KIND start NAME`: the new session
has the check, and the tunnel works. This is the same for a VPN that signs in with
a saved password, because stopping a session ends every connection through it. The
error's `details` say which VPN it is (`vpn`, `kind`) and who signs in when it
starts again (`sign_in`: `person` for a one-time code, a push, a browser sign-in or
a password that is not saved; `saved` when komando signs in with what is saved,
unless the server asks something new).

A VPN's `--check` address, written as an address and a port, is let through
for a client unless it is the far end's loopback, link-local or metadata address. Each refusal is in the audit log
(event `proxy.refused`, with the route and the code, never the destination), at
most once a minute per code.

## Troubleshooting

| Code | What it means | What to do |
|------|---------------|------------|
| `VPN_DOWN` (exit 4) | the VPN does not answer | the hint depends on the kind: connect the `system` VPN; start the SOCKS proxy (`komando host ssh tunnel start bastion -D 1080`); check that the HTTP proxy answers and lets the port through (many company proxies allow only 443); check that a WireGuard endpoint is reachable and the keys match; for a session VPN, reconnect with `komando vpn KIND stop NAME` and `komando vpn KIND start NAME` |
| `VPN_DOWN` at `vpn KIND start` on WireGuard | nothing answered at `--check` through the tunnel (no handshake yet) | check the endpoint and the keys (`komando vpn wireguard show office`) |
| `VPN_LOGIN_REQUIRED` (exit 4) | the VPN needs a person's login and has no session | a person runs `komando vpn KIND start NAME` |
| `VPN_RECONNECT_REQUIRED` (exit 6) | a tunnel through a session that an older komando started; the session keeps running | a person reconnects the VPN when nothing needs it: `komando vpn KIND stop NAME`, then `komando vpn KIND start NAME` ([what a route's proxy does not connect to](#what-a-routes-proxy-does-not-connect-to)) |
| `VPN_CLIENT_MISSING` (exit 3) | `openconnect` or `ocproxy` is not installed | install the program the message names |
| `VPN_IN_USE` (exit 8) | `vpn KIND remove` on a VPN still on a `--via` path | change those `--via` paths first |
| `VPN_KEY_IN_USE` (exit 8) | another komando session runs the same WireGuard key (another home, or one that does not answer) | stop it with the `vpn KIND stop` command the hint names, or give this VPN its own key |
| `OWN_ADDRESS_DENIED` (exit 5) | the proxy of a route was asked for an address of this computer (see above) | reach that service directly, not through the VPN |
| `FAR_OWN_ADDRESS_DENIED` (exit 5) | the proxy of a route was asked for the far end's own address, or for a name a server without `getent` cannot resolve (see above) | save a forward for that service (`-L PORT:127.0.0.1:PORT`), or give an address |
| `VPN_CONFIG` (exit 2) | the stored settings or config file are wrong | fix them with `komando vpn wireguard add NAME ... --overwrite` |
| `OVPN_UNSUPPORTED` (exit 2) | the OpenVPN profile has an option komando's client does not support | change the profile; the message names the option |
| `SECRET_EXISTS` (exit 8) | a vault secret with the VPN's name exists already | pick another VPN name, or move the secret away first |

`komando vpn KIND stop` on a SOCKS VPN tells you which tunnel to stop.
