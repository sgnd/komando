# shellcheck shell=bash
# Every command runs at least once in e2e. These are the ones no other check
# reaches: the plain, everyday path of each, against the lab (hosts direct,
# bastion, target (protected), swarm1; conns pg, maria, cache, bucket).
#
# Two commands are the exceptions, as they need the computer komando runs on,
# not the lab:
# - `secret keychain` moves the vault key into this computer's keychain: the
#   login keychain on a Mac (a person's own), the Secret Service on Linux
#   (which a CI runner does not have).
# - `config approval-code` is turned on by a person at a terminal, who types
#   the code from an authenticator app on their phone.
# Their unit tests cover them instead (internal/cli/credential_keychain_test.go,
# internal/cli/approval_code_cmd_test.go), without touching a real keychain.
ok() { jget 'd["ok"]'; }
has() { jget "'$1' in json.dumps(d)"; } # has TEXT: the JSON answer mentions TEXT
C="t-cov-$$"                            # unique per run, so a rerun never meets leftovers

# each part runs in the area that has its containers (run.sh)
if in_area data; then
# inventory and settings
check "version" True "$($K version | ok)"
# a go build is a source build, which update refuses; a release build checks GitHub
check "update (dry run)" True "$($K update --dry-run | jget 'd["ok"] or d["error"]["code"] in ("SOURCE_BUILD", "CONN_UNREACHABLE")')"
check "config show" True "$($K config show | ok)"
check "list" True "$($K list | has maria)"
check "database postgres show" True "$($K database postgres show pg | jget 'd["data"]["name"] == "pg"')"
check "secret list" True "$($K credential list | has agent-pass)"
check "group list" True "$($K group list | has lab)"
q $K group create "$C-g" direct
check "group remove" True "$($K group remove "$C-g" direct | ok)"
check "host ssh trust" True "$($K host ssh trust direct | ok)"
check "export" True "$($K export kind:host | has direct)"
$K export kind:host >"$TMP/hosts.json"
check "import komando (dry run)" True "$($K import komando "$TMP/hosts.json" --dry-run | ok)"
check "export" True "$($K export --to "$TMP/$C-export.json" | ok)"
ssh-keygen -q -t ed25519 -N '' -C "$C" -f "$TMP/$C-key"
q $K credential key add "$C-key" "$TMP/$C-key"
check "key list" True "$($K credential key list | has "$C-key")"
check "key show" True "$($K credential key show "$C-key" | ok)"
check "key edit" True "$($K credential key edit "$C-key" --unset passphrase-credential | ok)"
q $K credential key remove "$C-key"
check "policy list" True "$($K policy list | has rm-root)"
check "policy check blocks rm -rf /" True "$($K policy check 'rm -rf /' | has rm-root || true)"
q $K policy create "curl .*$C"
check "policy create applies" True "$($K policy check "curl https://$C" | has custom || true)"
q $K policy remove "curl .*$C" --yes

# files and jobs
q $K fs mkdir direct "/tmp/$C/sub"
q $K fs write direct "/tmp/$C/a.txt" --content one
check "fs ls" True "$($K fs ls direct "/tmp/$C" | has a.txt)"
q $K fs chmod direct 640 "/tmp/$C/a.txt"
check "fs chmod" 640 "$($K host ssh exec direct --read-only -- stat -c %a "/tmp/$C/a.txt" | jget 'd["data"]["results"][0]["stdout"].strip()')"
q $K fs mv direct "/tmp/$C/a.txt" "/tmp/$C/sub/b.txt"
check "fs mv" True "$($K fs stat direct "/tmp/$C/sub/b.txt" | jget 'd["data"]["exists"]')"
JID=$($K host ssh exec direct --wait 0 -- 'sleep 30' | sess_id || true)
check "status lists the session" True "$($K status | has "$JID")"
check "exec --attach" True "$($K host ssh exec direct --attach "$JID" --wait 0 | jget 'd["data"]["results"][0]["session"] == "'"$JID"'"')"
q $K host ssh exec direct --attach "$JID" --stop
q $K host ssh exec direct --attach "$JID" --remove
q $K snippet create "$C-hello" 'echo hello {{who}}' --read-only
check "snippet exec" "hello lab" "$($K snippet exec "$C-hello" direct --var who=lab | jget 'd["data"]["results"][0]["stdout"].strip()')"
q $K snippet remove "$C-hello"
check "tunnel list" True "$($K host ssh tunnel list | ok)"

# data
q $K cache redis raw cache --write -- SET "$C:k" v
q $K copy "$TMP/hosts.json" "bucket:$C/hosts.json"
check "storage s3 object link" True "$($K storage s3 object link bucket "$C/hosts.json" | jget 'd["data"]["url"].startswith("http")')"
check "storage s3 object link --endpoint signs for that address" True "$($K storage s3 object link bucket "$C/hosts.json" --endpoint https://files.example.com | jget 'd["data"]["url"].startswith("https://files.example.com/") and "warning" not in d["data"]')"
U=$($K storage s3 object link bucket "$C/hosts.json" --endpoint http://s3:3900 | jget 'd["data"]["url"]')
check "a link signed for an address works there" True "$($K host ssh exec bastion -- "curl -sf '$U'" | has direct)"

# system modules
check "pkg installed" True "$($K pkg installed direct curl | jget 'd["data"]["results"][0]["data"][0]["installed"]')"
check "pkg upgradable" True "$($K pkg upgradable direct | ok)"
check "pkg update (dry run)" True "$($K pkg update direct --dry-run | ok)"
check "pkg upgrade (dry run)" True "$($K pkg upgrade direct --dry-run | ok)"
q $K pkg install direct tree
check "pkg install" True "$($K pkg installed direct tree | jget 'd["data"]["results"][0]["data"][0]["installed"]')"
q $K pkg rm direct tree
check "pkg rm" False "$($K pkg installed direct tree | jget 'd["data"]["results"][0]["data"][0]["installed"]')"

# VPNs
check "vpn list" True "$($K vpn system list | has corp)"
check "vpn show" corp "$($K vpn system show corp | jget 'd["data"]["vpn"]["name"]')"
check "vpn test of a VPN that is down" VPN_DOWN "$($K vpn system test corp | jget 'd["data"]["results"][0]["error"]["code"]' || true)"
# renames: a conn reached through a SOCKS VPN keeps working when both get new names
TUN=$($K host ssh tunnel start bastion -D "127.0.0.1:$E2E_SOCKS" | jget 'd["data"]["id"]')
q $K vpn socks add "$C-vpn" --proxy-address "127.0.0.1:$E2E_SOCKS"
q $K database postgres add "$C-db" 'postgres://app@pg:5432/app?sslmode=disable' --via "$C-vpn" --credential pg-pass
check "vpn rename takes the conn's --via along" "conn $C-db --via" "$($K vpn socks rename "$C-vpn" "$C-vpn2" | jget '" ".join(d["data"]["updated"])')"
check "database postgres rename" "renamed $C-db2" "$($K database postgres rename "$C-db" "$C-db2" | jget 'd["data"]["action"] + " " + d["data"]["to"]')"
check "the conn has both new names" "$C-db2 $C-vpn2" "$($K database postgres show "$C-db2" | jget 'd["data"]["name"] + " " + d["data"]["via"]')"
check "the old conn name is gone" TARGET_NOT_FOUND "$($K database postgres show "$C-db" | jget 'd["error"]["code"]' || true)"
check "database postgres query through the renamed conn and VPN" 1 "$($K database postgres query "$C-db2" 'select 1' | jget 'd["data"]["results"][0]["rows"][0][0]')"
q $K database postgres remove "$C-db2"
q $K vpn socks remove "$C-vpn2"
q $K host ssh tunnel stop "$TUN"
fi

if in_area swarm; then
# docker on swarm1: the ready-made snippets read, host ssh exec changes
q $K host ssh exec swarm1 --allow-dangerous -- docker run -d --name "$C-c" busybox sleep 300
check "snippet docker-ps" True "$($K snippet exec docker-ps swarm1 | has "$C-c")"
check "snippet docker-images" True "$($K snippet exec docker-images swarm1 | has busybox)"
check "docker inspect through exec" True "$($K host ssh exec swarm1 --read-only -- docker inspect "$C-c" | ok)"
check "docker exec through exec" hi "$($K host ssh exec swarm1 -- docker exec "$C-c" echo hi | jget 'd["data"]["results"][0]["stdout"].strip()')"
check "snippet docker-logs" True "$($K snippet exec docker-logs swarm1 --var container="$C-c" | ok)"
check "logs --container --since today (busybox date)" True "$($K logs swarm1 --container "$C-c" --since today | ok)"
check "logs --container --since yesterday --until today" True "$($K logs swarm1 --container "$C-c" --since yesterday --until today | ok)"
check "snippet docker-stats" True "$($K snippet exec docker-stats swarm1 | ok)"
q $K host ssh exec swarm1 -- docker restart "$C-c"
q $K host ssh exec swarm1 -- docker stop "$C-c"
q $K host ssh exec swarm1 -- docker start "$C-c"
q $K host ssh exec swarm1 -- docker stop "$C-c"
check "docker pull through exec (dry run)" True "$($K host ssh exec swarm1 --dry-run -- docker pull busybox | ok)"
check "docker compose through exec (dry run)" True "$($K host ssh exec swarm1 --dry-run -- docker compose ps | ok)"
# prune only as a preview: a real one would also remove other checks' stopped containers
PRUNE=$($K snippet exec docker-prune-preview swarm1)
check "snippet docker-prune-preview lists the stopped container" True "$(echo "$PRUNE" | jget "'$C-c' in [c['name'] for c in d['data']['result']['containers']]")"
check "docker system prune through exec says it needs --allow-dangerous" POLICY_BLOCKED "$($K host ssh exec swarm1 --dry-run -- docker system prune -f | jget 'd["meta"]["would_be_blocked"]["code"]')"
q $K host ssh exec swarm1 --allow-dangerous -- docker rm "$C-c"
fi
