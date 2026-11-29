# Rotate keys and passwords, and when someone leaves

Change a key or a password everywhere komando uses it, in the right order,
and take away access when someone leaves. [All docs](README.md)

## Rotate an SSH key

Make the new key, put it on the servers, check that every server logs in
with it, and only then take the old one away:

```bash
komando credential key create deploy-2                          # a new key pair, sealed in komando's store
komando credential key install deploy-2 @web --set-default    # on the servers, and komando logs in with it from then on
komando test @web                                 # every server still logs in
komando credential key uninstall deploy @web --dry-run          # how many lines the old key has
komando credential key uninstall deploy @web                    # take the old key off the servers
komando credential key remove deploy                             # and out of komando (refused while a server uses it)
```

Typed alone, `komando credential key install` asks for the key, then the servers.

A key that servers use under different users has a copy per user
(`deploy-admin` beside `deploy`; `komando credential key list` shows them). Each copy
is rotated and removed by its own name: `credential key remove deploy` leaves
`deploy-admin`.

`credential key uninstall` stops before it removes the key komando itself still logs in
with (you would lock yourself out): at your terminal you type the name to
go on; an AI agent or a script adds `--allow-dangerous` after a person
agrees.

## Rotate a server's password

Change the password on the server as you always do, then give komando the
new one. It replaces the old value under the same name, so every server
that uses it follows:

```bash
komando host ssh edit web1 --ask-password        # type the new one (stored as credential:web1-pass)
komando test web1
```

A password several servers share: `komando credential password add NAME` with the
secret's name (`komando credential list` shows what uses each one).

## Rotate a database password

Store the new password under a new name, let the database take it, point
the conn at it, check, then remove the old one:

```bash
komando credential password add prod-db-pass-2                                 # the new password, typed once
komando database postgres user edit prod-db app --credential prod-db-pass-2 --allow-dangerous   # the database takes it (as a SCRAM verifier)
komando database postgres edit prod-db --credential prod-db-pass-2    # komando logs in with it from then on
komando test prod-db
komando credential password remove prod-db-pass                                    # the old one
```

On a protected conn, `database postgres user edit` and `database postgres edit`
ask you first at your terminal; an AI agent or a script adds `--yes` after a
person agrees (see [Safety](safety.md#what-needs-a-yes)).

## When someone leaves

1. Take their SSH key off every server, by its public key file or line:

   ```bash
   komando credential key uninstall ~/keys/alice.pub all --dry-run
   komando credential key uninstall ~/keys/alice.pub all
   ```

2. Lock their own account on the servers (or remove it later):

   ```bash
   komando host ssh exec all --sudo -- usermod --lock alice
   ```

3. Change every password they knew: `komando credential list` shows each secret
   and what uses it; rotate them as above.
4. Did they know the vault's passphrase? Give it a new one:
   `komando config vault passphrase` (then set the new `KOMANDO_VAULT_PASS`
   wherever you use it).
5. See what they did with komando:

   ```bash
   komando audit list --actor alice --since 30d
   ```

`--actor` matches the name in `KOMANDO_ACTOR`, the AI agent (`claude`,
`codex` ...) or the computer account that ran komando.

## Limits

- `credential key remove` is refused while a server still uses the key: point those
  servers at the new key first (`credential key install --set-default` does it).
- `credential key uninstall` removes the key from `~/.ssh/authorized_keys` of the login
  user, or of `--user NAME` (with sudo). Keys in other users' files stay.
- `audit list --actor` finds only what was done through komando.

## Troubleshooting

| Error | What it means | What to do |
|-------|---------------|------------|
| `POLICY_BLOCKED` (exit 6) | `credential key uninstall` of the key komando logs in with | deploy another key with `--set-default` first |
| `KEY_IN_USE` (exit 8) | `credential key remove` of a key a server still uses | point the server at another key first |
| `KEY_EXISTS` (exit 8) | `credential key create` to a name that is taken | choose another name, or `komando credential key remove NAME` first |
| `PROTECTED_TARGET`, `PROTECTED_TARGET` (exit 6) | a change on a protected server or conn | at your terminal komando asks first; a script adds `--yes` |
| `AUTH_FAILED` (exit 4) | the new key or password does not log in | check it before you remove the old one; see [Results and errors](output.md#troubleshooting) |
