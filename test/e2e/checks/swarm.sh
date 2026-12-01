# shellcheck shell=bash
# Docker Swarm (a one-node manager, Docker-in-Docker, over SSH). +swarm
# has added swarm1.
check "swarm run reads" True "$($K cluster swarm raw swarm1 -- service ls | jget 'd["data"]["results"][0]["ok"]')"
set +e; $K cluster swarm raw swarm1 --write -- service rm e2e_web >/dev/null; check "swarm run rm needs --allow-dangerous" 6 $?; set -e
check "docker volume rm through exec needs --allow-dangerous" POLICY_BLOCKED "$($K host ssh exec swarm1 -- docker volume rm nothing | jget 'd["error"]["code"]' || true)"
check "docker reads through exec stay reads" True "$($K host ssh exec swarm1 --read-only -- docker volume ls | jget 'd["data"]["results"][0]["ok"]')"
# C113: a stack file already on the manager is read there and rated
q $K host ssh exec swarm1 -- 'printf "services:\n  web:\n    image: nginx\n    privileged: true\n" > /tmp/e2e-priv.yml; printf "services:\n  web:\n    image: nginx\n" > /tmp/e2e-ok.yml'
set +e; $K cluster swarm raw swarm1 --write -- stack deploy -c /tmp/e2e-priv.yml e2epriv >/dev/null; check "swarm run: a privileged stack file on the server needs --allow-dangerous" 6 $?; set -e
set +e; $K cluster swarm raw swarm1 --write -- stack deploy -c /tmp/e2e-none.yml e2enone >/dev/null; check "swarm run: a stack file the server lacks needs --allow-dangerous" 6 $?; set -e
check "docker through exec: a privileged stack file on the server needs --allow-dangerous" POLICY_BLOCKED "$($K host ssh exec swarm1 -- docker stack deploy -c /tmp/e2e-priv.yml e2epriv | jget 'd["error"]["code"]' || true)"
check "swarm run: a plain stack file on the server stays write" "True True" "$($K cluster swarm raw swarm1 --write --dry-run -- stack deploy -c /tmp/e2e-ok.yml e2eok | jget 'd["ok"], "would_be_blocked" not in d.get("meta", {})' | tr -d '(),')"
