# shellcheck shell=bash
# The everyday commands of every area, run by an AI agent (A: CLAUDECODE=1,
# no approval window). Other checks drive komando as a script ($K); here the
# same lab is read the way an agent reads it, and each answer must
#   - be one JSON envelope that says ok,
#   - never hold a password of the lab (they are all known here),
#   - never wait for a person: stdin is closed, so a prompt would fail.
# Then each area's change that an agent may not make alone must stop with
# the code that tells the agent what to ask the user.
#
# Each part runs in the area that has its containers (run.sh), after the
# area's other checks: every conn and host they leave is there by then.
AG="$TMP/zz-agent.log" # every agent answer, for the leak check at the end
: >"$AG"
ag() { A "$@" </dev/null | tee -a "$AG"; }      # ag ARGS...: run as the agent, keep the answer
aok() { check "agent: $1" True "$(ag "${@:2}" | jget 'd["ok"]' || true)"; } # aok NAME ARGS...
acode() { # acode NAME CODE ARGS...: the agent's command stops with CODE
  check "agent: $1" "$2" "$(ag "${@:3}" | jget '(d.get("error") or d.get("data", {}).get("would_be_blocked") or {}).get("code")' || true)"
}

if in_area data; then
# inventory, settings and help
aok "version" version
aok "list" list
aok "test direct" test direct
aok "host ssh show (references, no values)" host ssh show direct
aok "database postgres show" database postgres show pg
aok "vpn list" vpn system list
aok "vpn show" vpn system show corp
aok "group list" group list
aok "credential key list" credential key list
aok "credential list" credential list
aok "config show" config show
aok "policy list" policy list
check "agent: policy check names the rule" True "$(ag policy check 'rm -rf /' | jget '"rm-root" in json.dumps(d)' || true)"
aok "audit list" audit list --limit 5
aok "audit check" audit check
aok "doctor" doctor
aok "status" status
aok "schema" schema --compact
aok "snippet list" snippet list

# servers
aok "host ssh exec --read-only" host ssh exec direct --read-only -- uname -a
aok "snippet exec health" snippet exec health direct
aok "exec ls" host ssh exec direct --read-only -- ls /etc
aok "exec stat" host ssh exec direct --read-only -- stat /etc/hostname
aok "exec cat" host ssh exec direct --read-only -- cat /etc/hostname
aok "exec tail" host ssh exec direct --read-only -- tail -n 5 /etc/hostname
aok "host ssh tunnel list" host ssh tunnel list
aok "snippet pkg-upgradable" snippet exec pkg-upgradable direct
fi

if in_area swarm; then
aok "snippet docker-ps" snippet exec docker-ps swarm1
aok "snippet docker-images" snippet exec docker-images swarm1
fi

if in_area data; then
# data
aok "database postgres query" database postgres query pg 'select 1'
aok "query the tables" database postgres query pg "select table_name from information_schema.tables where table_schema = 'public'"
aok "query the version and size" database postgres query pg "select version(), pg_size_pretty(pg_database_size(current_database())) as size"
aok "query the biggest tables" database postgres query pg "select relname, pg_size_pretty(pg_total_relation_size(relid)) as size from pg_stat_user_tables order by pg_total_relation_size(relid) desc limit 10"
aok "query what runs now" database postgres query pg "select pid, usename, state, left(query, 80) as query from pg_stat_activity where state != 'idle'"
aok "query who waits on a lock" database postgres query pg "select pid, pg_blocking_pids(pid) as blocked_by from pg_stat_activity where cardinality(pg_blocking_pids(pid)) > 0"
aok "query the users" database postgres query pg "select rolname, rolcanlogin from pg_roles"
aok "db on a protected conn reads" database mysql query maria 'select 1'
aok "storage s3 object list" storage s3 object list bucket
fi

if in_area registry; then
aok "registry oci image list" registry oci image list reg
fi

if in_area data; then
# what an agent may not do alone: each stops with a code that says why
acode "db write needs --write" WRITE_REQUIRES_FLAG database postgres query pg 'create table t_agent(x int)'
acode "db write on a protected conn needs a person" PROTECTED_TARGET database mysql query maria --write 'create table t_agent(x int)'
acode "cache write needs --write" WRITE_REQUIRES_FLAG cache redis raw cache -- SET t-agent 1
acode "storage s3 object delete needs --allow-dangerous" POLICY_BLOCKED storage s3 object delete bucket e2e/nothing
fi

if in_area registry; then
acode "registry oci image delete needs --allow-dangerous" POLICY_BLOCKED registry oci image delete reg e2e/nothing:1
fi

if in_area k8s; then
acode "scaling to 0 needs --allow-dangerous" POLICY_BLOCKED cluster kubernetes raw lab-k3s --write -- scale deploy/web --replicas=0
fi

if in_area data; then
acode "a change on a protected host needs a person" PROTECTED_TARGET host ssh exec target -- touch /tmp/t-agent
acode "an agent cannot log in to AWS for a person" NEEDS_PERSON login aws --profile e2e
acode "an agent gets no SQL shell" NEEDS_TERMINAL database postgres shell pg
fi

if in_area k8s; then
acode "an agent gets no pod shell" NEEDS_TERMINAL cluster kubernetes shell lab-k3s deploy/web
fi

if in_area data; then
acode "an agent cannot change the vault passphrase" NEEDS_PERSON config vault passphrase
check "agent: config vault passphrase --dry-run previews" "True NEEDS_PERSON" "$(ag config vault passphrase --dry-run | jget 'd["data"]["dry_run"], d["meta"]["would_be_blocked"]["code"]' || true)"
# secrets: the user types a password, never the agent
acode "an agent does not type a password" NEEDS_PERSON credential password add t-agent-pass
check "agent: credential password add --dry-run previews" "True NEEDS_PERSON" "$(ag credential password add t-agent-pass --dry-run | jget 'd["data"]["would_set"], d["meta"]["would_be_blocked"]["code"]' || true)"
acode "a value on the command line is refused" SECRET_IN_ARGS credential password add t-agent-pass hunter22
export T_AGENT_EMPTY=
acode "an empty --from-env is refused" USAGE credential password add t-agent-pass --from-env T_AGENT_EMPTY
unset T_AGENT_EMPTY
check "agent: a generated token can come on stdin" True "$(echo gen-token-123 | A credential token add t-agent-token | jget 'd["ok"]' || true)"
check "agent: the token is listed, without its value" "True False" "$(ag credential list | jget '"t-agent-token" in json.dumps(d), "gen-token-123" in json.dumps(d)' || true)"
check "agent: rename a secret it cannot read" True "$(ag credential token rename t-agent-token t-agent-token2 | jget 'd["ok"]' || true)"
check "agent: removing a secret needs a person's yes" POLICY_BLOCKED "$(ag credential token remove t-agent-token2 | jget 'd["error"]["code"]' || true)"
q $K credential token remove t-agent-token2 --allow-dangerous
check "agent: nothing was stored for the typed password" SECRET_NOT_FOUND "$(ag credential password show t-agent-pass | jget 'd["error"]["code"]' || true)"
fi

# not one password of the lab in anything the agent saw
check "agent: no lab password in any answer" 0 \
  "$(grep -c -E 'agentpass|apppass|shoppass|redispass|opspass|mcpass|deploypass|hunter22' "$AG" || true)"
