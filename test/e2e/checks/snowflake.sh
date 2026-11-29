# shellcheck shell=bash
# Snowflake through --via bastion, against komando's own fake of the SQL
# API (test/e2e/snowflake; no Snowflake account or free emulator runs
# here): key-pair and token logins, TLS with a private CA, placeholders,
# what needs --write never reaching the server, a dry run that only
# reports a write. Snowflake's own SQL is not checked here
# (docs/features/databases.md).
set +e
SFC() { docker compose -p "$PROJECT" -f "$E2E/compose.yml" "$@"; }
for _ in $(seq 1 60); do SFC exec -T snowflake test -s /e2e/user.key 2>/dev/null && break; sleep 1; done
if ! SFC exec -T snowflake test -s /e2e/user.key 2>/dev/null; then
  echo "  the snowflake fake is not running; its state and last log lines:"
  SFC ps -a snowflake 2>&1 | sed 's/^/    /'
  SFC logs --tail 30 snowflake 2>&1 | sed 's/^/    /'
  echo "  the Snowflake checks are skipped (the fake could not run here)"
  set -e
  return 0
fi
SFC exec -T snowflake cat /e2e/ca.crt | $K credential token add sf-ca >/dev/null
SFC exec -T snowflake cat /e2e/user.key | $K credential password add sf-key >/dev/null
printf 'e2e-pat-1' | $K credential password add sf-pat >/dev/null
q $K database snowflake add sf 'snowflake://e2e@e2e-acct/E2E_DB/PUBLIC?warehouse=E2E_WH&ca=credential:sf-ca' --via bastion --credential sf-key
check "snowflake conn test logs in with a key pair through --via" login "$($K test sf | jget 'd["data"]["results"][0]["detail"]["check"]')"
check "snowflake reads with a ? placeholder" "['hi', 42]" "$($K database snowflake query sf 'select ? as greeting, 42 as n' --arg hi | jget 'd["data"]["results"][0]["rows"][0]')"
check "snowflake insert needs --write" WRITE_REQUIRES_FLAG "$($K database snowflake query sf "insert into orders values (1, 'pen')" | jget 'd["error"]["code"]')"
check "snowflake a dry run only reports a write" True "$($K database snowflake query sf --write --dry-run "insert into orders values (1, 'pen')" | jget '"skipped" in d["data"]["results"][0]')"
check "snowflake insert" 2 "$($K database snowflake query sf --write "insert into orders values (1, 'pen'), (2, 'ink')" | jget 'd["data"]["results"][0]["rows_affected"]')"
check "snowflake: only the real insert reached the server" 1 "$(SFC exec -T snowflake cat /e2e/statements.log | grep -c '^insert')"
check "snowflake a write goes alone" USAGE "$($K database snowflake query sf --write "insert into orders values (3, 'x'); select 1" | jget 'd["error"]["code"]')"
check "snowflake drop is destructive" POLICY_BLOCKED "$($K database snowflake query sf --write 'drop table orders' | jget 'd["error"]["code"]')"
check "snowflake cancelling a query is destructive" POLICY_BLOCKED "$($K database snowflake query sf --write "select system\$cancel_query('x')" | jget 'd["error"]["code"]')"
check "snowflake quotes hide nothing" SQL_HIDDEN_CODE "$($K database snowflake query sf 'select 1 /* a /* b */ drop table orders */' | jget 'd["error"]["code"]')"
check "snowflake has no backup command" USAGE "$($K database snowflake backup sf | jget 'd["error"]["code"]')"
check "snowflake user add is not supported" NOT_SUPPORTED "$($K db user add sf bob --password-ref credential:sf-pat | jget 'd["error"]["code"]')"
q $K database snowflake add sf-pat 'snowflake://e2e@e2e-acct/E2E_DB?ca=credential:sf-ca' --via bastion --credential sf-pat
check "snowflake logs in with a programmatic access token" login "$($K test sf-pat | jget 'd["data"]["results"][0]["detail"]["check"]')"
q $K database snowflake add sf-noca 'snowflake://e2e@e2e-acct/E2E_DB' --via bastion --credential sf-pat
check "snowflake: a certificate from an unknown CA is refused" DB_CONNECT "$($K database snowflake query sf-noca 'select 1' | jget 'd["error"]["code"]')"
check "no snowflake secret in the audit log" 0 "$(audit_text | grep -c -E 'e2e-pat-1|PRIVATE KEY' || true)"
q $K database snowflake remove sf
q $K database snowflake remove sf-pat
q $K database snowflake remove sf-noca
$K credential password remove sf-ca sf-key sf-pat --allow-dangerous >/dev/null 2>&1 || true
set -e
