# Private servers and tunnels

Reach servers and services that are not on the internet through a bastion or
a tunnel, and open them in the apps on your computer. [All docs](README.md)

## Reach private servers through a bastion

Many private servers can only be reached through one public gateway server,
called a bastion or jump host. Tell Komando once with `--via`, and every
command goes through it by itself:

```bash
komando host ssh add bastion ubuntu@203.0.113.10
komando host ssh add db1 admin@10.0.0.5 --via bastion          # one step
komando host ssh exec db1 -- uptime                                 # goes through bastion
```

```bash
komando host ssh add web2 admin@10.1.0.7 --via bastion,db1     # a chain: bastion, then db1
komando database postgres add prod-db postgres://app@10.0.0.9/app --via bastion # a database behind it
```

- A chain lists the steps in order, from your computer to the target.
- `--via` works the same for servers and conns (databases, caches, storage).
  It can also start with a VPN: see [VPNs](vpn.md).
- Komando opens the connection through the bastion inside its own process.
  No port opens on your computer, and your network settings do not change.
- Servers behind the same bastion share one connection to it within a
  command (see [Servers](servers.md#add-a-server)).

## Open a private database in your own app

To use TablePlus, DBeaver, psql or another app on a database behind a
bastion, start a tunnel by the conn's name. Komando picks a free local port
and prints it:

```bash
komando host ssh tunnel start prod-db
```

```text
tunnel t1108-195255-ab12cd34 is up: 127.0.0.1:53412 (this computer) -> prod-db (10.0.0.9:5432), through bastion
stop it with: komando host ssh tunnel stop t1108-195255-ab12cd34
```

Typed alone at your terminal, `komando host ssh tunnel start` asks which server or
conn it goes to.

```bash
komando host ssh tunnel start prod-db --port 15432     # choose the port yourself
```

Point the app at that address, with the database's user name and password.
The password is in Komando's vault: at your terminal, `komando credential password show
prod-db-pass --reveal | pbcopy` copies it (macOS; `xclip` on Linux) without
showing it. Komando never shows it to an AI agent; an agent uses `komando database KIND query` instead.
The tunnel runs in the background until you stop it with
`komando host ssh tunnel stop`.

## Forward any port

A tunnel makes a service on a server appear on your own computer (or the
other way round). There are three kinds:

| Flag | Direction | Example | Meaning |
|------|-----------|---------|---------|
| `-L` | server → your computer | `-L 15432:localhost:5432` | port 15432 on *your* computer leads to port 5432 as seen from the server |
| `-R` | your computer → server | `-R 9000:localhost:3000` | port 9000 *on the server* leads to port 3000 on your computer |
| `-D` | SOCKS5 proxy | `-D 1080` | apps set to proxy `localhost:1080` connect through the server |

```bash
komando host ssh tunnel start db1 -L 15432:localhost:5432    # then connect to localhost:15432
komando host ssh tunnel start web1 -L 8080:localhost:80      # a web app on web1, at localhost:8080
komando host ssh tunnel start web1 -R 9000:localhost:3000    # show your local app to web1
komando host ssh tunnel start bastion -D 1080                # browse through the bastion
komando host ssh tunnel start office -D 1080                 # browse through the VPN office (-L works too; -R needs a server)
```

IPv6 addresses go in brackets, as with ssh: `-L 8080:[::1]:80`, or
`-L [::1]:8080:[fd00::5]:5432` to listen on the IPv6 loopback.

The proxy of `-D` connects an app to the server's network, not to the server
itself: it refuses the server's own loopback, its LAN, public and bridge
addresses (`172.17.0.1`), its link-local and cloud metadata addresses, `0.0.0.0`,
and a name that the server resolves to one of those (`FAR_OWN_ADDRESS_DENIED`;
the app gets "connection not allowed"). It resolves a name on the server first
(`getent ahosts`), keeps the answer 30 seconds, and connects to the address it
judged. A site saved through the server (`--via`) is reached at its address,
also the server's LAN or public one, never its loopback or metadata address. A
service on the server's own loopback is reached with `-L`, which you write
yourself: `-L 8080:localhost:80` above. [VPNs](vpn.md#what-a-routes-proxy-does-not-connect-to)
lists every route's checks.

- A port of `0` picks a free one. The result shows the address that was used.
- For `-R`, the listening address is on the server. The result says so
  (`remote_listen`, `listen_on`).
- Ctrl-C while a tunnel starts stops it and forgets it (`CANCELLED`).

## See and stop tunnels

```bash
komando host ssh tunnel list                                 # tunnels and whether they still run
komando host ssh tunnel stop t1108-195255-ab12cd34           # stop one by its ID
komando host ssh tunnel stop --all
```

```text
ID                     HOST     KIND   LISTEN           TO                         STATE  AGE
t1108-195255-ab12cd34  bastion  local  127.0.0.1:53412  prod-db (10.0.0.9:5432)    up     2h
```

- `tunnel list` removes entries for tunnels that are no longer running.
- `tunnel stop` takes IDs or `--all`, not both.
- A tunnel whose process is gone, or whose process ID now belongs to
  another program, shows as down and is never signalled.
- `komando status` shows tunnels together with VPNs, logins and exec sessions
  ([What is still running](commands.md#see-what-is-still-running)).

## Behind a company proxy

Some networks reach the internet only through a company proxy. Set it the
way `curl`, `kubectl` and `docker` read it, for example in `~/.zshrc`:

```bash
export HTTPS_PROXY=http://proxy.example.com:3128
export NO_PROXY=.internal,10.0.0.0/8     # names and networks reached directly
```

| What | How it gets out |
|---|---|
| Web APIs: Kubernetes clusters (also `cluster kubernetes exec`, `cluster kubernetes tunnel start`, `cluster kubernetes shell`), registries, S3 storage, secret stores (Vault, 1Password, Bitwarden, AWS, GCP, Azure), the logins and tunnels of AnyConnect, Fortinet, GlobalProtect, F5 and Pulse VPNs, and `komando update` | through `HTTPS_PROXY` (and `HTTP_PROXY` for `http://` addresses), except what `NO_PROXY` names |
| Servers (SSH), databases, caches, FTP and SFTP | not through `HTTPS_PROXY`: `ssh` and `psql` do not read it either, and a company proxy usually lets only web traffic out. Reach them through the proxy added as a VPN, then `--via NAME`: an HTTP proxy with `komando vpn proxy add NAME --proxy-address HOST:PORT`, a SOCKS proxy with `komando vpn socks add NAME --proxy-address HOST:PORT`; or through a bastion |
| WireGuard, L2TP/IPsec, IPsec and IKEv2 VPNs | not through a proxy: they use UDP, which a web proxy cannot carry |

- `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` count only when a person
  runs Komando. When an AI agent runs it, its environment is the agent's,
  and Komando takes no proxy from it: otherwise the agent could send
  every login through a proxy of its own. If an agent's commands must go
  through the company proxy, add the proxy as a VPN and use `--via`, or
  for a cluster put `proxy-url` in its kubeconfig.
- Komando checks certificates against the computer's own CAs (and a
  conn's `?ca=`, a VPN's `--ca` or a kubeconfig's CA). `SSL_CERT_FILE`
  and `SSL_CERT_DIR` are ignored, on Linux, macOS and Windows: a proxy
  that inspects TLS needs its CA in the system's trust store, or given as
  `?ca=` / `--ca`.
- A kubeconfig's `proxy-url` wins over `HTTPS_PROXY` for that cluster, as
  with `kubectl`. It may be `http://`, `https://` or `socks5://`.
- A server or conn reached with `--via` goes out through its path, never
  through these proxies.
- An HTTP proxy as a VPN (`proxy` kind) tunnels each connection with
  CONNECT.
- Addresses on this computer (`localhost`, a tunnel's `127.0.0.1` port)
  never use a proxy.
- A user name and password in the proxy URL
  (`http://user:password@proxy:3128`) are sent to the proxy. Errors show
  the URL with the password hidden.

## Limits

- Tunnels listen on `127.0.0.1`, so only your computer can use them. To
  listen on another address (`-L 0.0.0.0:8080:...`), add `--yes`; an AI
  agent adds it only after a person agrees ([Safety](safety.md)). Anyone on that network can
  then use the tunnel without logging in.
- `-R` needs a server at the end of the path: a VPN cannot listen for you.
- One tunnel takes exactly one of `-L`, `-R` and `-D`.
- `-D` runs commands on the server for its checks (`getent ahosts`, and `ip` or
  `ifconfig` for the server's addresses). Where they cannot run, every name is
  refused and only addresses work, and an address of the server's own LAN is not
  recognised as the server's (loopback, link-local and metadata addresses still
  are). That is a server without `getent` (macOS, BusyBox, Windows), an account
  with no shell (`nologin`), a key limited to one command (`command=` in
  `authorized_keys`, `ForceCommand`) or to forwarding only. Give the app an
  address instead of a name, save a forward (`-L`) for the service, or use an
  account or key that may run commands.
- The server's addresses are read in 5 seconds at most. A server slower than
  that is asked again after a minute; until then an address of its own networks
  is not recognised as the server's. Where `ip` and `ifconfig` are missing it is
  asked again after 10 minutes. A server that lists more than 64 KiB of addresses
  (a Kubernetes node in IPVS mode lists every service address) has the addresses
  before that judged as its own; the interfaces come first, so its LAN address is
  among them. Each case is one line in the tunnel's log
  (`komando host ssh tunnel list` names the log file).
- Many company proxies let only port 443 through.
- WireGuard, L2TP/IPsec, IPsec and IKEv2 VPNs cannot go through a web proxy.
- Over WinRM, a Windows server takes no tunnels ([Windows servers](windows.md)).

## Troubleshooting

| Error code | What it means | What to do |
|------------|---------------|------------|
| `OPEN_BIND` | the tunnel would listen on an address other computers can reach (exit 6) | keep the default `127.0.0.1`, or add `--yes` when you mean it |
| `PORT_IN_USE` | the local port is taken (exit 8); for `-R`, sshd on the server may have `AllowTcpForwarding` off | pick another port, or `0` for a free one |
| `CANCELLED` | Ctrl-C stopped the tunnel before it came up; nothing is left running | start it again |
| `TUNNEL_NOT_FOUND` | no tunnel with that ID | see them with `komando host ssh tunnel list` |
| `FAR_OWN_ADDRESS_DENIED` | an app asked `-D` for the server's own address, or for a name the server cannot resolve without `getent` (exit 5; in the tunnel's log and the audit log) | reach the server's own service with `-L PORT:127.0.0.1:PORT`, or give an address |
| `VPN_RECONNECT_REQUIRED` | the tunnel goes through a VPN session that an older Komando started, which cannot carry it safely (exit 6); the session keeps running | reconnect the VPN when nothing needs it: `komando vpn KIND stop NAME`, then `komando vpn KIND start NAME` |
| `VPN_DOWN` | the VPN or proxy on the path did not come up, or a proxy refused the port | read the message; `komando vpn KIND test NAME` tries again |
| `HOST_IN_USE` | a server you want to remove is still a step on another one's `--via` path | change their `--via` first |
