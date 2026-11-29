#!/usr/bin/env bash
# The store moves to format 3 only from `komando doctor` answered y (cut
# step E1). The BUILT komando runs at a pseudo-terminal, as a person types,
# on a store made by the last format-2 release:
#
#   test/e2e/store_move.sh NEW OLD
#
# NEW is the komando under test, OLD the release LastFormat2Release names
# (internal/store/migrate3_fix.go). The OLD release writes every stored kind
# (secrets, keys, servers, conns, VPNs, recipes, a server CA, a pinned host
# key, audit entries). After a dry run, completion (run from .zshrc), help,
# version, schema, komando alone, the completion helper, a mistyped line, a
# usage error, another command and doctor answered n, the store is still
# format 2, byte-equal, with no backup; doctor answered y moves it once. NEW
# then reads every kind back and the counts match what OLD wrote; last, the
# way back as the plan prints it (the backup over store.db, then OLD's
# doctor --accept-old-copy) and OLD reads every kind again.
# Every run gets `env -i` with HOME and KOMANDO_HOME in a temp folder: it
# never reads or writes ~/.komando. komando refuses an AI agent here
# (NEEDS_PERSON), so a person or CI runs it. It needs python3, ssh-keygen
# and sshd (a throwaway one on 127.0.0.1, run as this user, for the pin).
# STORE_MOVE_KEYCHAIN=FILE (macOS, a test keychain the caller made and
# unlocked) puts the vault key and the store's change count in that keychain
# file instead of KOMANDO_KEYCHAIN=off: the way back then also needs the
# old release's doctor --accept-old-copy, as a person's Mac does. Never the
# login keychain: the file is named, and no default is changed.
set -euo pipefail
T=$(mktemp -d /tmp/store-move.XXXXXX) # short: a macOS TMPDIR is long, and a socket path is limited
KC=${STORE_MOVE_KEYCHAIN:-off}
export HOME="$T/home" KOMANDO_HOME="$T/home/.komando" KOMANDO_KEYCHAIN="$KC"
SSHD_PID=
trap '[ -z "$SSHD_PID" ] || kill "$SSHD_PID" 2>/dev/null; rm -rf "$T"' EXIT
chmod 700 "$T"
H=$HOME
mkdir -m 700 "$H"

E2E="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=pty.sh
. "$E2E/pty.sh"
[ $# -eq 2 ] || { echo "usage: $0 NEW OLD" >&2; exit 2; }
NEW=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
OLD=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
DB=$H/.komando/store.db
[ "$KC" = off ] || [ -f "$KC" ] || { echo "STORE_MOVE_KEYCHAIN $KC is not a keychain file" >&2; exit 2; }

# ENV: komando gets nothing from this shell but the temp home
ENV=(env -i PATH=/usr/bin:/bin HOME="$H" KOMANDO_HOME="$H/.komando" KOMANDO_KEYCHAIN="$KC"
  TMPDIR="$T" LANG=C.UTF-8 TERM=xterm)
format() {
  python3 -I -c 'import sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
print(c.execute("SELECT v FROM meta WHERE k = ?", ("format",)).fetchone()[0])' "$DB"
}
# keymode: where the store says its vault key is (keyfile or keychain)
keymode() {
  python3 -I -c 'import sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
r = c.execute("SELECT v FROM meta WHERE k = ?", ("key_mode",)).fetchone()
print(r[0] if r else "none")' "$DB"
}
sum() { python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$DB"; }
backups() { find "$H/.komando" -maxdepth 1 -name 'store-v0-17-backup-*' | wc -l | tr -d ' '; }

# flat: the screen as one line; the terminal wraps long lines anywhere
flat() { tr -s '\r\n\t ' ' '; }

fail=0
pass() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

echo "== a format-2 store made by $("$OLD" --version 2>&1 | head -1)"

# jval EXPR: EXPR (Python) over the "data" of the JSON answer on stdin; walk(d,
# KEY) yields every value of KEY anywhere in it
jval() {
  python3 -I -c '
import json, sys
d = json.load(sys.stdin)["data"]
def walk(x, key):
    if isinstance(x, dict):
        for k, v in x.items():
            if k == key:
                yield v
            yield from walk(v, key)
    elif isinstance(x, list):
        for v in x:
            yield from walk(v, key)
print(eval(sys.argv[1]))' "$1"
}
# oldrd and newrd EXPR ARGS...: what EXPR makes of the answer of that command
# (a command that exits non-zero but answers, a dry run that would be blocked, still counts)
oldrd() { local e=$1 o; shift; o=$("${ENV[@]}" "$OLD" -o json "$@" 2>/dev/null </dev/null || true); printf %s "$o" | jval "$e" 2>/dev/null || echo unreadable; }
newrd() { local e=$1 o; shift; o=$("${ENV[@]}" "$NEW" -o json "$@" 2>/dev/null </dev/null || true); printf %s "$o" | jval "$e" 2>/dev/null || echo unreadable; }
# want LABEL WANT GOT
want() { if [ "$2" = "$3" ]; then pass "$1"; else bad "$1: want [$2], got [$3]"; fi; }
# seed ARGS...: one write by the old release; the run stops if it fails
seed() {
  local o
  o=$("${ENV[@]}" "$OLD" -o text "$@" </dev/null 2>&1) || { echo "FAIL the old release refused: $*: $o"; exit 1; }
}
# seedperson INPUT ARGS...: the same, for a command only a person at a terminal runs
seedperson() {
  local in=$1 o
  shift
  o=$(ptyrun "$in" "${ENV[@]}" "$OLD" "$@" | flat) || { echo "FAIL the old release refused: $*: $o"; exit 1; }
}

# what the old release writes, one of each stored kind and more
printf 'FAKE-demo-pass-not-real' | "${ENV[@]}" "$OLD" -o text secret set demo-pass
printf 'FAKE-conn-pass-not-real' | "${ENV[@]}" "$OLD" -o text secret set conn-pass
seed key gen deploy-key
seed key gen ops-key
# a throwaway sshd gives the pin its host key; it never takes a login
command -v ssh-keygen >/dev/null || { echo "FAIL ssh-keygen is missing"; exit 1; }
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
[ -x "$SSHD" ] || { echo "FAIL sshd is missing: the pin cannot be made"; exit 1; }
ssh-keygen -q -t ed25519 -N '' -C e2e-host -f "$T/host_key"
PORT=$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
printf '%s\n' "ListenAddress 127.0.0.1" "HostKey $T/host_key" "PidFile $T/sshd.pid" "UsePAM no" \
  "PasswordAuthentication no" "AuthorizedKeysFile none" "LogLevel ERROR" >"$T/sshd_config"
"$SSHD" -D -e -f "$T/sshd_config" -p "$PORT" >"$T/sshd.log" 2>&1 &
SSHD_PID=$!
for _ in $(seq 1 50); do
  python3 -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1)' "$PORT" 2>/dev/null && break
  sleep 0.2
done
seed host add demo-1 demo@192.0.2.10 --password-ref secret:demo-pass
seed host add demo-2 demo@192.0.2.11
seed host add web-1 root@192.0.2.12 --key deploy-key
seed host add pin-1 demo@127.0.0.1:"$PORT" --key ops-key
seed host trust pin-1
seed conn add pg-1 postgres://app@10.0.0.5:5432/shop --password-ref secret:conn-pass
seed conn add cache-1 rediss://10.0.0.6:6379
python3 -I - "$T/wg.conf" <<'PY'
import base64, os, sys
k = lambda: base64.b64encode(os.urandom(32)).decode()
open(sys.argv[1], "w").write("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/32\n\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 10.77.0.1/32\n" % (k(), k()))
PY
seed vpn add wg-1 wireguard --config "$T/wg.conf" --check 10.77.0.1:7
seed vpn add socks-1 socks --proxy-address 127.0.0.1:1080
seed recipe add restart-app 'systemctl restart {{app}}' --needs-sudo
seed recipe add disk-of 'df -h {{path=/}}' --read-only --desc 'Disk use of a path'
ssh-keygen -q -t ed25519 -N '' -C e2e-ca -f "$T/ca"
seedperson '' host ca add corp --key "$T/ca.pub" --hosts '*.corp.example'

[ "$(format)" = 2 ] || { echo "FAIL the old release made format $(format), not 2"; exit 1; }

# what the old release holds, as it reports it
TARGETS='",".join(sorted(t["name"] for t in d["targets"]))'
SECRETS='",".join(sorted(s["name"] for s in d["secrets"]))'
CREDENTIALS='",".join(sorted(s["name"] for s in d["credentials"]))'
FPS='",".join(sorted(walk(d, "fingerprint")))'
RECIPES='",".join(sorted(r["name"] for r in d["recipes"]))'
PINS='sum(walk(d, "would_remove_entries"))'
WANT_TARGETS=cache-1,demo-1,demo-2,pg-1,pin-1,socks-1,web-1,wg-1
WANT_RECIPES=disk-of,restart-app
before_targets=$(oldrd "$TARGETS" list)
before_secrets=$(oldrd "$SECRETS" secret list)
before_keys=$(oldrd "$FPS" key list)
before_cas=$(oldrd 'len(d["items"])' host ca list)
before_recipes=$(oldrd "$RECIPES" recipe list --category saved)
before_pins=$(oldrd "$PINS" host trust pin-1 --reset --dry-run)
before_audit=$(oldrd 'd["count"]' audit -n 1000)
want "the old release holds 8 servers, conns and VPNs" "$WANT_TARGETS" "$before_targets"
want "the old release holds 2 keys, as fingerprints" 2 "$(printf %s "$before_keys" | tr ',' '\n' | grep -c .)"
want "the old release holds 1 server CA" 1 "$before_cas"
want "the old release holds 2 saved recipes" "$WANT_RECIPES" "$before_recipes"
want "the old release holds 1 pinned host key" 1 "$before_pins"
want "the old audit chain is intact" True "$(oldrd 'd["ok"]' audit verify)"
if [ "$before_audit" = unreadable ] || [ "$before_audit" -lt 10 ]; then bad "the old release wrote $before_audit audit entries, want 10 or more"; else pass "the old release wrote $before_audit audit entries"; fi
if [ "$KC" != off ]; then want "the old release keeps its vault key in the test keychain" keychain "$(keymode)"; fi
SUM=$(sum)

# still2 LABEL INPUT [WANT] ARGS...: the line at the pty, INPUT typed at a
# question; the store stays format 2, byte-equal, no backup; the screen
# shows WANT (a word, or - for nothing)
still2() {
  local label=$1 input=$2 want=$3 shown
  shift 3
  shown=$(ptyrun "$input" "${ENV[@]}" "$NEW" "$@" | flat || true)
  if [ "$(format)" != 2 ] || [ "$(sum)" != "$SUM" ] || [ "$(backups)" != 0 ]; then
    bad "$label: format $(format), $(backups) backup(s), store.db changed: $(printf %s "$shown" | tail -c 400)"
  elif [ "$want" != - ] && ! printf %s "$shown" | grep -qF -- "$want"; then
    bad "$label: the screen lacks '$want': $(printf %s "$shown" | tail -c 400)"
  else
    pass "$label"
  fi
}

echo "== $NEW, at a terminal"
still2 "doctor --dry-run" 'n\n' "would" doctor --dry-run
still2 "-o text doctor --dry-run" 'n\n' "nothing was written" -o text doctor --dry-run
still2 "completion zsh" 'n\n' - completion zsh
still2 "version" 'n\n' - version
still2 "schema" 'n\n' - schema
still2 "komando alone" 'n\n' -
still2 "the completion helper by hand" 'n\n' - __complete host show ""
still2 "a mistyped line" 'n\n' - lsit
still2 "a usage error" 'n\n' - list --no-such-flag
still2 "another command" 'n\n' "komando doctor" list
still2 "doctor answered n" 'n\n' "nothing was changed" doctor
still2 "doctor answered with Enter" '\n' "nothing was changed" doctor

raw=$(ptyrun 'y\n' "${ENV[@]}" "$NEW" doctor || true)
shown=$(printf %s "$raw" | flat)
if [ "$(format)" = 3 ] && [ "$(backups)" = 1 ] && printf %s "$shown" | grep -qF "[y/N]" && printf %s "$shown" | grep -qF -- "--accept-old-copy"; then
  pass "doctor answered y: the plan, then format 3 and one backup"
else
  bad "doctor answered y: format $(format), $(backups) backup(s): $(printf %s "$shown" | tail -c 600)"
fi
ptyrun 'y\n' "${ENV[@]}" "$NEW" doctor >/dev/null || true
if [ "$(format)" = 3 ] && [ "$(backups)" = 1 ]; then pass "doctor again: no second move"; else bad "doctor again: $(backups) backup(s)"; fi

# the plan names what the old release wrote (komando wraps a long line between words: $shown has one space there)
if printf %s "$shown" | grep -qF "4 servers, 2 services, 2 VPNs"; then pass "the plan counts 4 servers, 2 services, 2 VPNs"; else bad "the plan does not count 4 servers, 2 services, 2 VPNs: $(printf %s "$shown" | tail -c 600)"; fi

if [ "$KC" != off ]; then want "the moved store keeps its vault key in the test keychain" keychain "$(keymode)"; fi
echo "== $NEW reads back what $("$OLD" --version 2>&1 | head -1) wrote"
want "servers, conns and VPNs: the same names" "$WANT_TARGETS" "$(newrd "$TARGETS" list)"
want "keys: the same fingerprints" "$before_keys" "$(newrd "$FPS" credential key list)"
after_secrets=$(newrd "$CREDENTIALS" credential list)
for n in $(printf %s "$before_secrets" | tr ',' ' '); do
  case ",$after_secrets," in *",$n,"*) pass "secret $n is a credential";; *) bad "secret $n is not in credential list: [$after_secrets]";; esac
done
want "server CAs: the same count" "$before_cas" "$(newrd 'len(d["items"])' credential certificate list)"
want "server CA: its name and pattern" "corp *.corp.example" "$(newrd 'd["items"][0]["name"] + " " + ",".join(d["items"][0]["hosts"])' credential certificate list)"
want "recipes: the same saved ones" "$before_recipes" "$(newrd "$RECIPES" snippet list --category saved)"
want "pinned host keys: the same count" "$before_pins" "$(newrd "$PINS" host ssh trust pin-1 --reset --dry-run)"
want "the audit chain is intact" True "$(newrd 'd["ok"]' audit check)"
after_audit=$(newrd 'd["count"]' audit list -n 1000)
if [ "$after_audit" != unreadable ] && [ "$after_audit" -ge "$before_audit" ]; then pass "audit entries: $after_audit now, $before_audit before"; else bad "audit entries: $after_audit now, $before_audit before"; fi

# the way back, as the plan prints it: the backup over store.db, then the
# old release's doctor --accept-old-copy
echo "== the way back with $("$OLD" --version 2>&1 | head -1)"
BK=$(find "$H/.komando" -maxdepth 1 -type f -name 'store-v0-17-backup-*' | head -1)
if [ -z "$BK" ]; then
  bad "the way back: the backup is not a file in $H/.komando: $(find "$H/.komando" -maxdepth 1 | tr '\n' ' ')"
else
  cp "$BK" "$DB"
  # the keychain remembers the moved store's change count, so the old copy is refused until it is accepted
  if [ "$KC" != off ]; then want "the way back: the old copy is refused before it is accepted" unreadable "$(oldrd 'd["count"]' list)"; fi
  ptyrun 'y\n' "${ENV[@]}" "$OLD" doctor --accept-old-copy >/dev/null || true
  want "the way back: the store is format 2 again" 2 "$(format)"
  want "the way back: the same servers, conns and VPNs" "$WANT_TARGETS" "$(oldrd "$TARGETS" list)"
  want "the way back: the same secrets" "$before_secrets" "$(oldrd "$SECRETS" secret list)"
  want "the way back: the same keys" "$before_keys" "$(oldrd "$FPS" key list)"
  want "the way back: the same server CAs" "$before_cas" "$(oldrd 'len(d["items"])' host ca list)"
  want "the way back: the same recipes" "$before_recipes" "$(oldrd "$RECIPES" recipe list --category saved)"
  want "the way back: the same pinned host keys" "$before_pins" "$(oldrd "$PINS" host trust pin-1 --reset --dry-run)"
  want "the way back: the audit chain is intact" True "$(oldrd 'd["ok"]' audit verify)"
  back_audit=$(oldrd 'd["count"]' audit -n 1000)
  if [ "$back_audit" != unreadable ] && [ "$back_audit" -ge "$before_audit" ]; then pass "the way back: $back_audit audit entries, $before_audit before"; else bad "the way back: $back_audit audit entries, $before_audit before"; fi
fi

[ "$fail" = 0 ] && echo "RESULT: only doctor answered y moved the store" || echo "RESULT: FAILED"
exit "$fail"
