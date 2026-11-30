# shellcheck shell=bash
# Server operations: logs, sudo refusals, pkg, docker, vpn. The lab's
# servers are containers without systemd. Self-cleaning: everything made
# here is named t-fixops*.
r0='d["data"]["results"][0]'

# logs on a server without systemd say so, with exit 3
set +e
$K logs direct --unit ssh >/dev/null; check "logs --unit without a journal exits 3" 3 $?
$K logs direct --file /t-fixops-nope >/dev/null; check "logs of a missing file exits 3" 3 $?
$K logs direct --file /etc/hostname --unit ssh >/dev/null; check "logs with two sources is a usage error" 2 $?
$K logs direct -p loud >/dev/null; check "logs with a bad priority is a usage error" 2 $?
$K logs direct --file /etc/hostname --since -1h >/dev/null; check "logs --file --since is a usage error" 2 $?
$K logs direct -n -1 >/dev/null; check "logs -n -1 is a usage error" 2 $?
$K logs direct --file /t-fixops-nope --follow --timeout 3s >/dev/null; check "logs -f of a missing file exits 3" 3 $?
set -e
check "logs --unit names NO_JOURNAL or NO_SYSTEMD" True "$($K logs direct --unit ssh | jget "${r0}[\"error\"][\"code\"] in ('NO_JOURNAL', 'NO_SYSTEMD')" || true)"
check "logs --file reads the file" direct "$($K logs direct --file /etc/hostname -n 1 | jget "${r0}[\"stdout\"].strip()")"

# a login user without sudo rights: the error names the cause and the next
# command. The user is made through exec, with the key written as root.
q $K credential key create t-fixops-k
NSKEY=$($K credential key show t-fixops-k | jget 'd["data"]["public_key"]')
q $K host ssh exec direct --sudo -- "useradd -m -s /bin/sh t-fixopsns && mkdir -p ~t-fixopsns/.ssh && echo '$NSKEY' > ~t-fixopsns/.ssh/authorized_keys && chown -R t-fixopsns ~t-fixopsns/.ssh && chmod 700 ~t-fixopsns/.ssh"
q $K host ssh add t-fixops-ns "t-fixopsns@127.0.0.1:$E2E_SSH_DIRECT" --key t-fixops-k
q $K host ssh trust t-fixops-ns
check "exec --sudo without sudo rights names the next command" True "$($K host ssh exec t-fixops-ns --sudo -- true | jget "'--sudo-credential t-fixops-ns-sudo' in json.dumps(d) or '--user OTHER' in json.dumps(d)" || true)"
for sub in ps stats images; do
  check "docker $sub --sudo without sudo rights names PERMISSION_DENIED" PERMISSION_DENIED "$($K docker $sub t-fixops-ns --sudo | jget "${r0}['error']['code']" || true)"
done
check "docker ps --sudo refused says to leave out --sudo as root" True "$($K docker ps t-fixops-ns --sudo | jget "'--user OTHER' in ${r0}['error']['hint'] or 'leave out --sudo' in ${r0}['error']['hint']" || true)"
q $K host ssh remove t-fixops-ns
$K host ssh exec direct --sudo --allow-dangerous -- 'userdel -r t-fixopsns' >/dev/null 2>&1 || true
q $K credential key remove t-fixops-k

# package managers through exec: essential packages, a real install and removal, the read snippets
set +e
$K host ssh exec direct --sudo -- apt-get remove -y openssh-server >/dev/null; check "removing an essential package is blocked" 6 $?
set -e
q $K host ssh exec direct --sudo -- apt-get install -y tree
check "exec installs a package" tree "$($K host ssh exec direct -- 'command -v tree >/dev/null && echo tree' | jget "${r0}[\"stdout\"].strip()")"
q $K host ssh exec direct --sudo -- apt-get remove -y tree
check "exec removes a package" gone "$($K host ssh exec direct -- 'command -v tree >/dev/null || echo gone' | jget "${r0}[\"stdout\"].strip()")"
q $K host ssh exec swarm1 --sudo -- apk add tree
check "exec installs a package on Alpine" tree "$($K host ssh exec swarm1 -- 'command -v tree >/dev/null && echo tree' | jget "${r0}[\"stdout\"].strip()")"
q $K host ssh exec swarm1 --sudo -- apk del tree
check "pkg-upgradable lists rows" True "$($K snippet exec pkg-upgradable direct | jget "isinstance(${r0}['result']['packages'], list)")"
check "pkg-security lists rows and the state" True "$($K snippet exec pkg-security direct | jget "isinstance(${r0}['result']['security_updates'], list) and 'pending_updates' in ${r0}['result']['state']")"
check "pkg-security on Alpine says apk has no security notices" "False True" "$($K snippet exec pkg-security swarm1 | jget "${r0}['result']['security_notices'], 'unclassified_updates' in ${r0}['result']" | tr -d "(),")"

# docker: a container name is never an option of docker
set +e
$K docker exec swarm1 -- --privileged -u root t-fixops id >/dev/null; check "docker exec refuses a container that is a docker option" 2 $?
set -e

# vpn: status sees a working SOCKS proxy, dry-run makes the real checks
set +e
$K vpn socks remove lab --dry-run >/dev/null; check "vpn rm --dry-run sees VPN_IN_USE" 8 $?
$K vpn socks add lab --proxy-address 127.0.0.1:1 --dry-run >/dev/null; check "vpn add --dry-run sees VPN_EXISTS" 8 $?
$K vpn socks add direct --proxy-address 127.0.0.1:1 --dry-run >/dev/null; check "vpn add --dry-run sees NAME_TAKEN" 8 $?
set -e
check "vpn status: stopped SOCKS proxy is down" False "$($K vpn socks status | jget '[v["up"] for v in d["data"]["vpns"] if v["name"] == "lab"][0]')"
q $K host ssh tunnel start bastion -D "127.0.0.1:$E2E_SOCKS"
check "vpn status: running SOCKS proxy is up" True "$($K vpn socks status | jget '[v["up"] for v in d["data"]["vpns"] if v["name"] == "lab"][0]')"
check "vpn stop of a SOCKS VPN names the tunnel" True "$($K vpn socks stop lab | jget '"tunnel stop" in d["data"]["notes"][0]')"
q $K host ssh tunnel stop --all
check "vpn stop with nothing up" True "$($K vpn socks stop lab | jget 'd["ok"]')"
check "vpn test hint is not itself" True "$($K vpn socks test lab | jget '"tunnel start" in d["data"]["results"][0]["error"]["hint"]' || true)"
check "vpn edit changes notes" t-fixops "$($K vpn system edit corp --notes t-fixops | jget 'd["data"]["vpn"]["notes"]')"
q $K vpn system edit corp --notes ''

# a person at a terminal: deletes ask for the name of what goes, a wrong
# name changes nothing (komando's own questions, no flags)
tty() { ptyrun "$1" env NO_COLOR=1 TERM=dumb "$K" -o text "${@:2}" | tr -d '\r'; } # tty ANSWER ARGS...
set +e
O=$(tty 'wrong\n' docker prune swarm1); RC=$?
check "person: docker prune asks for the server's name" 1 "$(grep -c 'Type the name swarm1 to continue' <<<"$O")"
check "person: docker prune never asks a bare yes" 0 "$(grep -c 'Type yes' <<<"$O")"
check "person: a wrong name stops docker prune (6)" 6 "$RC"
O=$(tty 'wrong\n' host ssh exec direct --sudo -- apt-get remove -y openssh-server); RC=$?
check "person: removing an essential package asks for the server's name" 1 "$(grep -c 'Type the name direct to continue' <<<"$O")"
check "person: a wrong name keeps the package (6)" "6 kept" "$RC $($K host ssh exec direct -- 'test -x /usr/sbin/sshd && echo kept' | jget "${r0}[\"stdout\"].strip()")"
# logs --follow ends with Ctrl-C: a clean stop, not an error
O=$(ptyrun $'\x03' env NO_COLOR=1 TERM=dumb "$K" -o text logs direct --file /etc/hostname --follow | tr -d '\r'); RC=$?
check "person: logs --follow shows the lines before Ctrl-C" 1 "$(grep -c '^direct' <<<"$O")"
check "person: Ctrl-C ends logs --follow cleanly (0)" "0 0" "$RC $(grep -ci 'error' <<<"$O")"
set -e

# a group: one result per server, each with its own error
check "pkg-upgradable @lab: each server answers" "True True" "$($K snippet exec pkg-upgradable @lab | jget "' '.join(str(r['ok']) for r in d['data']['results'])")"
