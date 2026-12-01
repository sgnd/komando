# shellcheck shell=bash
# No way around protection.
set +e; $K host ssh exec direct -- rm -r /tmp/somedir >/dev/null; check "rm -r over exec needs --allow-dangerous" 6 $?; set -e

# no way around protection
q $K snippet create touch-it 'touch /tmp/komando-e2e'
check "snippet list has built-ins and saved" True "$($K snippet list | jget 'any(r["builtin"] for r in d["data"]["recipes"]) and any(not r["builtin"] for r in d["data"]["recipes"])')"
set +e; $K snippet exec touch-it target >/dev/null; check "recipe on protected host needs --yes" 6 $?; set -e
set +e; $K host ssh remove target >/dev/null; check "removing a protected host needs --yes" 6 $?; set -e
set +e; $K config set audit off >/dev/null; check "turning off audit needs --yes" 6 $?; set -e
set +e; $K credential password add leaked hunter2 >/dev/null; check "secret value as argument refused" 2 $?; set -e
