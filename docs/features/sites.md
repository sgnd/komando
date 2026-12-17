# Web sites

Keep the web pages you open often by name, with the route that reaches each:
an internal dashboard behind a bastion, an admin page on a private network, a
status page on the internet. A saved site is listed, grouped, tagged, renamed,
protected and removed like any other entry. [All docs](README.md)

## Save a site

```bash
komando site web add grafana https://grafana.corp.example/d/overview --via bastion
komando site web add wiki https://wiki.corp.example/
komando site web list
```

- The address starts with `https://` or `http://`. The page in it (`/d/overview`)
  is where the site starts; a query (`?team=ops`) is kept too.
- **The address holds no user name and no password.** `https://alice@host/` and
  `https://alice:secret@host/`, and a `password=` in its query, are refused with
  `SITE_URL_INVALID`; the text never repeats what you typed. A password for a page goes in the Vault, not in its address.
- `--via` names the route: servers (bastions) or a VPN, like any entry
  ([Private servers and tunnels](tunnels.md), [VPNs](vpn.md)). Without it the page
  is reached from this computer. While a site names a server or a VPN, that server
  or VPN cannot be removed (`HOST_IN_USE`, `VPN_IN_USE`).
- A site with a private address (an IP address, `localhost`, a name with one label
  or ending in `.lan`, `.local` or `.internal`) and no `--via` is saved like any
  other. Nothing on this page refuses it. A site holds no login yet; when it does,
  a login will not be filled into a site that has a private address and no route.
- Add `--group`, `--tag`, `--label` and `--notes` as for any entry, and `--protected`
  to make every change to it ask first.

## The origin

A site's origin is its scheme, host and port, and nothing else: no path, no query,
no user name.

| You type | The origin is |
|---|---|
| `https://Grafana.Corp.Example:443/d/overview?x=1` | `https://grafana.corp.example` |
| `http://grafana.corp.example:80/` | `http://grafana.corp.example` |
| `https://grafana.corp.example:8443/` | `https://grafana.corp.example:8443` |
| `http://127.1:3000/` | `http://127.0.0.1:3000` |
| `https://[::1]/` | `https://[::1]` |

The port is left out when it is the scheme's own (443 for `https`, 80 for `http`).
The host is written one way: lower case, a name in other letters as its `xn--` form,
no trailing dot (the address is saved without it), an IP address the way a browser
reads it (`127.1` is `127.0.0.1`). An IPv6 address that is an IPv4 address
(`[::ffff:127.0.0.1]`) is refused: write the IPv4 address.
An address that cannot be read one way is refused, not guessed. `list` and `show`
print the origin in JSON as `origin`.

## Look, change, check

```bash
komando site web show grafana -o json
komando site web edit grafana --url https://grafana.corp.example/d/other --via bastion,jump
komando site web edit grafana --add-tag dashboards
komando site web rename grafana grafana-prod
komando site web test grafana
komando site web remove wiki
komando list kind:web
```

- `test` checks that the route is up and the host answers on its port. It sends no
  request to the page, so it reads no page content; `komando test @group` reaches
  sites too.
- `remove` forgets the site only.

A site holds no login yet: it is the address and the route.

## Errors

| Code | Meaning |
|---|---|
| `SITE_URL_INVALID` (2) | The address has a user name or password, no host, a bad port or a host that cannot be read. |
| `HOST_IN_USE`, `VPN_IN_USE` (8) | A site still reaches the page through that server or VPN. |

All error codes: [Error codes](error-codes.md).
