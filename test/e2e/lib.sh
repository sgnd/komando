# shellcheck shell=bash
# Sourced by run.sh for one area of the e2e lab: the home komando uses, the
# helpers every check uses (check, jget, q, A, $TMP, ptyrun), starting and
# stopping the area's containers, and the setup steps (+name in run.sh's
# area table: setup_name here) that make the inventory a check needs.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
E2E="$ROOT/test/e2e"
K="${E2E_BIN:?test/e2e/run.sh builds the lab komando and sets E2E_BIN}"
# the person's home, keychain, keyring and ssh-agent stay out of reach
. "$E2E/lab_env.sh"
lab_refuse_here || exit 1
lab_env || exit 1
# E2E_HOME keeps the inventory after the run (with KEEP=1 for the
# containers), to try commands by hand against the same lab: one folder per
# area, E2E_HOME/AREA
KOMANDO_HOME="${E2E_HOME:+$E2E_HOME/$AREA}"
KOMANDO_HOME="${KOMANDO_HOME:-$(mktemp -d)}"
mkdir -p "$KOMANDO_HOME" && chmod 700 "$KOMANDO_HOME"
export KOMANDO_HOME
export KOMANDO_ACTOR="e2e"
# a new vault would put its key in this computer's keychain (the login
# keychain on a Mac): every run would leave one there. The unit tests cover
# the keychain with stand-ins (internal/vault/newkey_test.go).
export KOMANDO_KEYCHAIN=off
# the table word of the provider of a storage conn of the lab, for
# storage PROVIDER object VERB
sprov() {
  case "$1" in
    bucket* | t-ver | t-aws-*) echo s3 ;;
    cloud-gcs) echo gcs ;;
    cloud-az) echo azblob ;;
    files-sftp) echo sftp ;;
    files-ftps) echo ftp ;;
    smb-*) echo smb ;;
    cloud-dav) echo webdav ;;
    *) echo "sprov: no storage provider for $1" >&2; return 1 ;;
  esac
}
# the audit log and the inventory as text, from the sealed store
audit_text() { "$K" audit list -n 0 -o json 2>/dev/null; }
inventory_text() { "$K" export -o json 2>/dev/null; }
# this script is a script, even when an AI agent starts it; the agent
# checks say so on purpose (and never open an approval window)
unset CLAUDECODE CLAUDE_CODE_ENTRYPOINT GEMINI_CLI CODEX_SANDBOX CODEX_THREAD_ID CURSOR_AGENT KOMANDO_AGENT AI_AGENT
# these move an AI agent's settings folder: with one set, the agents check's
# `agent skill install` and `uninstall --yes` would change the settings of
# whoever runs the lab, not the lab's HOME
AGENT_SETTINGS_VARS="CLAUDE_CONFIG_DIR CODEX_HOME GEMINI_CLI_HOME CURSOR_CONFIG_DIR"
# shellcheck disable=SC2086
unset $AGENT_SETTINGS_VARS
# settings_vars_clear: stop the run when a check set one of them again
settings_vars_clear() {
  local v
  for v in $AGENT_SETTINGS_VARS; do
    if [ -n "${!v+x}" ]; then
      echo "e2e: $v is set before a check; the run stops so that no check reaches a real settings folder" >&2
      exit 1
    fi
  done
}
# an agent's komando keeps the usual data folder, ~/.komando of the
# account's home in the user database, whatever HOME and KOMANDO_HOME say.
# The lab's komando (built with the e2elab tag, run.sh, $E2E_BIN) takes that home
# from KOMANDO_E2E_ACCOUNT_HOME: A runs with a home whose .komando is this
# run's folder. A released komando knows no such variable.
AGENT_HOME="$(mktemp -d)"
ln -s "$KOMANDO_HOME" "$AGENT_HOME/.komando"
A() { CLAUDECODE=1 KOMANDO_NO_DIALOG=1 KOMANDO_E2E_ACCOUNT_HOME="$AGENT_HOME" HOME="$AGENT_HOME" "$K" "$@"; }
TMP="$(mktemp -d)"
PROJECT=${E2E_PROJECT:-komando-e2e}
export E2E_SSH_BASTION=${E2E_SSH_BASTION:-2222} E2E_SSH_DIRECT=${E2E_SSH_DIRECT:-2223}
export E2E_SSH_SWARM=${E2E_SSH_SWARM:-2224} E2E_REGISTRY=${E2E_REGISTRY:-5005}
export E2E_BAO=${E2E_BAO:-8201} E2E_MOTO=${E2E_MOTO:-5016} E2E_VW=${E2E_VW:-8090} E2E_K3S_OLD=${E2E_K3S_OLD:-16444}
export E2E_AZURITE=${E2E_AZURITE:-10010} E2E_SSH_OTP=${E2E_SSH_OTP:-2228} E2E_SSO=${E2E_SSO:-8095}
E2E_SOCKS=${E2E_SOCKS:-18080}
PASS=0
FAIL=0

# DC ARGS...: docker compose on this lab
DC() { docker compose -p "$PROJECT" -f "$E2E/compose.yml" "$@"; }

# in_area NAME: this run is the area NAME. A check file that several areas
# source puts each part under the one area whose containers it needs, so
# every part runs once in a full run.
in_area() { [ "$AREA" = "$1" ]; }
# skipped REASON: a check could not run here (its server does not start on
# this machine); the results name the area SKIPPED with REASON, never ok
skipped() { echo "  SKIPPED: $1"; [ -z "${E2E_RESULTS:-}" ] || echo "$AREA $1" >>"$E2E_RESULTS.skipped"; }
# has_service NAME: the area started that compose service
has_service() { case " ${SERVICES[*]} " in *" $1 "*) return 0 ;; esac; return 1; }

# jget '<python expression on d>' : evaluate against JSON on stdin
# A run in a session prints its ID as the first JSON line, then the result:
# d is the whole input when it is one JSON value (a file), else the last
# line. When the output is not the JSON the check expects (an error instead
# of data), it prints that output, so a failure in CI says why.
jget() { python3 -c "
import json,sys
raw=sys.stdin.read()
try:
    try:
        d=json.loads(raw)
    except ValueError:
        d=json.loads(raw.strip().splitlines()[-1])
    print($1)
except Exception as e:
    sys.stderr.write('jget: %s: %s; komando printed: %s\n' % (type(e).__name__, e, raw.strip()[:1500] or '(nothing)')); sys.exit(1)
"; }

# sess_id: the session ID, from the first JSON line of an exec's output on stdin
sess_id() { python3 -c "import json,sys; print(json.loads(sys.stdin.readline())['session'])"; }
# SDIR ID: the session's folder on the server, as xhas takes it
SDIR() { echo ".komando/sessions/$1"; }
# xhas HOST PATH: True when the file or folder is there (read with host ssh exec)
xhas() { "$K" host ssh exec "$1" --read-only -- stat "$2" | jget 'd["data"]["results"][0]["exit_code"] == 0'; }

check() { # check "name" expected actual
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  ok   $1"
  else FAIL=$((FAIL+1)); echo "  FAIL $1: expected [$2] got [$3]"; fi
}

# q CMD...: a step that must work; when it does not, say which and what it printed
q() { local o; o=$("$@") || { echo "  step failed: ${*:2}"; echo "$o" | head -c 600; echo; return 1; }; }

. "$E2E/pty.sh"

# wait_port PORT: until something listens on 127.0.0.1:PORT (at most 30s)
wait_port() { for _ in $(seq 1 30); do nc -z 127.0.0.1 "$1" 2>/dev/null && return 0; sleep 1; done; }

# wait_sshd PORT: until the sshd behind 127.0.0.1:PORT sends its banner (an open port is not enough: Docker accepts before sshd runs); at most 60s
wait_sshd() {
  local l
  for _ in $(seq 1 30); do
    l=$( { exec 3<>"/dev/tcp/127.0.0.1/$1" && read -r -t 2 l <&3 && echo "$l"; } 2>/dev/null ) || true
    case "$l" in SSH-*) return 0 ;; esac
    sleep 2
  done
  echo "  lab: no sshd banner on 127.0.0.1:$1 after 60s" >&2; return 1
}

# k3s_unready SERVICE [DEPLOYMENT...]: what the cluster still lacks, one line; nothing when it has settled:
# the node has its pod CIDR (the network is set up) and each named kube-system deployment has all its replicas ready
k3s_unready() {
  local s=$1 d o; shift
  o=$(DC exec -T "$s" kubectl get nodes -o 'jsonpath={.items[0].spec.podCIDR}' 2>&1) || { echo "kubectl get nodes said: ${o:0:300}"; return 0; }
  [ -n "$o" ] || { echo "the node has no pod CIDR yet"; return 0; }
  for d in "$@"; do
    o=$(DC exec -T "$s" kubectl -n kube-system get deploy "$d" -o 'jsonpath={.status.readyReplicas}/{.spec.replicas}' 2>&1) || { echo "deployment $d: ${o:0:300}"; return 0; }
    [ -n "${o%/*}" ] && [ "${o%/*}" = "${o#*/}" ] || { echo "deployment $d has ${o:-nothing} replicas ready"; return 0; }
  done
}

# wait_k3s SERVICE [DEPLOYMENT...]: before the first dial: the node is Ready, the default ServiceAccount exists
# (a new cluster makes no pod before it), the cluster has settled (k3s_unready: the network and the named
# kube-system deployments, which a komando login to the bastion must not race) and the bastion's sshd
# answers; at most 2 minutes each
wait_k3s() {
  local i s=$1 w
  shift
  for i in $(seq 1 60); do
    DC exec -T "$s" kubectl get nodes 2>/dev/null | grep -q " Ready" && break
    if [ "$i" = 60 ]; then echo "  lab: the $s node is not Ready after 120s" >&2; return 1; fi
    sleep 2
  done
  for i in $(seq 1 60); do
    DC exec -T "$s" kubectl get serviceaccount default >/dev/null 2>&1 && break
    if [ "$i" = 60 ]; then echo "  lab: $s has no default ServiceAccount after 120s" >&2; return 1; fi
    sleep 2
  done
  for i in $(seq 1 60); do
    w=$(k3s_unready "$s" "$@")
    [ -z "$w" ] && break
    if [ "$i" = 60 ]; then echo "  lab: $s has not settled after 120s: $w" >&2; return 1; fi
    sleep 2
  done
  wait_sshd "$E2E_SSH_BASTION"
}

# wait_k8s_via_bastion CONN: until komando reaches the cluster CONN through the bastion three times in a row
# (one login that works is not a path that holds); at most 2 minutes
wait_k8s_via_bastion() {
  local i ok=0 o
  for i in $(seq 1 60); do
    if o=$($K cluster kubernetes raw "$1" -- get nodes 2>&1); then
      ok=$((ok+1))
      [ "$ok" -ge 3 ] && return 0
      sleep 1
    else
      ok=0
      sleep 2
    fi
  done
  echo "  lab: komando did not reach $1 through the bastion three times in a row within 2 minutes; last output:" >&2
  echo "$o" | head -c 600 >&2; echo >&2; return 1
}

lab_up() {
  [ "${#SERVICES[@]}" -gt 0 ] || return 0
  echo "==> start containers: ${SERVICES[*]}"
  DC up -d --build --wait "${SERVICES[@]}" >/dev/null 2>&1 || DC up -d --build "${SERVICES[@]}" >/dev/null
}

# at_area_end FN: lab_down runs FN as well, so containers a check starts
# itself (outside the compose project) go even when the area fails midway
AREA_END=()
at_area_end() { AREA_END+=("$1"); }

lab_down() {
  local f
  if [ "${KEEP:-0}" != 1 ]; then
    for f in ${AREA_END[@]+"${AREA_END[@]}"}; do "$f"; done
  fi
  [ "${#SERVICES[@]}" -gt 0 ] || return 0
  [ "${KEEP:-0}" = 1 ] || DC down -v >/dev/null 2>&1 || true
}

# ---- setup steps (+name in run.sh) ----

# +hosts: the vault secret agent-pass and the lab servers this area started:
# bastion, direct, and target (protected, only reachable through bastion)
setup_hosts() {
  echo "==> inventory & vault"
  q sh -c 'printf %s agentpass | "$0" credential password add agent-pass' "$K"
  if has_service bastion; then
    wait_port "$E2E_SSH_BASTION"
    q $K host ssh add bastion "agent@127.0.0.1:$E2E_SSH_BASTION" --credential agent-pass -g lab
  fi
  if has_service direct; then
    wait_port "$E2E_SSH_DIRECT"
    q $K host ssh add direct "agent@127.0.0.1:$E2E_SSH_DIRECT" --credential agent-pass -g lab -t test
  fi
  if has_service target; then
    q $K host ssh add target agent@target --via bastion --credential agent-pass -g lab --protected
  fi
  sleep 1
}

# +data: a Garage bucket and the conns pg, maria (protected), cache and
# bucket, all through the bastion, with their passwords in the vault
setup_data() {
  echo "==> conns through bastion (db, cache, storage)"
  for _ in $(seq 1 60); do DC ps --format '{{.Health}}' pg maria 2>/dev/null | grep -qv healthy || break; sleep 1; done
  echo -n apppass | $K credential password add pg-pass >/dev/null
  echo -n shoppass | $K credential password add maria-pass >/dev/null
  echo -n redispass | $K credential password add redis-pass >/dev/null
  q $K database postgres add pg 'postgres://app@pg:5432/app?sslmode=disable' --via bastion --credential pg-pass
  q $K database mysql add maria 'mysql://shop@maria:3306/shop' --via bastion --credential maria-pass --protected
  q $K cache redis add cache 'redis://redis:6379/0' --via bastion --credential redis-pass
  setup_bucket
}

# +bucket: a Garage bucket and the conn bucket through the bastion
setup_bucket() {
  G() { DC exec -T s3 /garage "$@" 2>/dev/null; }
  NODE=$(G status | awk '/^[0-9a-f]{16}/{print $1; exit}')
  G layout assign -z dc1 -c 1G "$NODE" >/dev/null && G layout apply --version 1 >/dev/null
  G bucket create backups >/dev/null && G key create komando > "$TMP/s3key" && G bucket allow --read --write --owner backups --key komando >/dev/null
  S3ID=$(awk '/Key ID/{print $3}' "$TMP/s3key")
  awk '/Secret key/{printf "%s", $3}' "$TMP/s3key" | $K credential password add s3-secret >/dev/null
  q $K storage s3 add bucket "s3://$S3ID@backups/e2e?endpoint=http://s3:3900&region=garage" --via bastion --credential s3-secret
}

# +maria_conn: the protected conn maria, for checks that only edit the
# inventory (no MariaDB runs)
setup_maria_conn() {
  echo -n shoppass | $K credential password add maria-pass >/dev/null
  q $K database mysql add maria 'mysql://shop@maria:3306/shop' --via bastion --credential maria-pass --protected
}

# +vpns: the SOCKS VPN lab (through the bastion, in use by target-lab) and
# the system VPN corp, which is down
setup_vpns() {
  q $K vpn socks add lab --proxy-address "127.0.0.1:$E2E_SOCKS" --check pg:5432
  q $K vpn system add corp --check 127.0.0.1:1
  q $K host ssh add target-lab agent@target --via lab --credential agent-pass
}

# +swarm: swarm1, a one-node Docker Swarm manager over SSH
setup_swarm() {
  wait_port "$E2E_SSH_SWARM"
  q $K host ssh add swarm1 "agent@127.0.0.1:$E2E_SSH_SWARM" --credential agent-pass
  for _ in $(seq 1 60); do $K host ssh exec swarm1 --read-only -- docker node ls >/dev/null 2>&1 && break; sleep 2; done
}

# +files_pass: the vault secret of the lab's file servers (user deploy)
setup_files_pass() { echo -n deploypass | $K credential password add files-pass >/dev/null; }

# write_tools_yaml FILE: a busybox web server and its Service, for exec and
# port-forward in Kubernetes
write_tools_yaml() {
  cat > "$1" <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata: { name: tools, namespace: default }
spec:
  replicas: 1
  selector: { matchLabels: { app: tools } }
  template:
    metadata: { labels: { app: tools } }
    spec:
      containers:
        - name: tools
          image: busybox:1.37
          command: ["sh", "-c", "mkdir -p /www && echo hello-from-pod > /www/index.html && exec httpd -f -p 8080 -h /www"]
          ports: [{ name: http, containerPort: 8080 }]
---
apiVersion: v1
kind: Service
metadata: { name: tools, namespace: default }
spec:
  selector: { app: tools }
  ports: [{ port: 80, targetPort: http }]
YAML
}
