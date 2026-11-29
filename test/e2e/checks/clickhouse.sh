# shellcheck shell=bash
# ClickHouse through --via bastion, over its HTTP interface: login, reads
# with readonly=1, writes with --write (each alone, a dry run only reports
# them), the table functions that reach out, schema, info, explain, sizes,
# activity, users and grants. Uses the database e2e_ch and drops it at the
# end.
set +e
CHC() { docker compose -p "$PROJECT" -f "$E2E/compose.yml" "$@"; }
printf 'Admin-pass-1' | $K credential password add ch-admin >/dev/null
printf 'Ro-pass-1x' | $K credential password add ch-ro >/dev/null
q $K database clickhouse add admin-ch 'clickhouse://admin@clickhouse:8123/default' --via bastion --credential ch-admin
for _ in $(seq 1 60); do [ "$($K test admin-ch | jget 'd["data"]["results"][0]["ok"]' 2>/dev/null)" = True ] && break; sleep 1; done
if [ "$($K test admin-ch | jget 'd["data"]["results"][0]["ok"]' 2>/dev/null)" != True ]; then
  echo "  clickhouse is not answering; its state and last log lines:"
  CHC ps -a clickhouse 2>&1 | sed 's/^/    /'
  CHC logs --tail 30 clickhouse 2>&1 | sed 's/^/    /'
  echo "  the ClickHouse checks are skipped (the server could not run here)"
  q $K database clickhouse remove admin-ch
  $K credential password remove ch-admin ch-ro --allow-dangerous >/dev/null 2>&1 || true
  set -e
  return 0
fi
check "clickhouse test logs in through --via" login "$($K test admin-ch | jget 'd["data"]["results"][0]["detail"]["check"]')"
check "clickhouse create database needs --write" WRITE_REQUIRES_FLAG "$($K database clickhouse query admin-ch 'create database e2e_ch' | jget 'd["error"]["code"]')"
q $K database clickhouse query admin-ch --write 'create database e2e_ch'
q $K database clickhouse add shop-ch 'clickhouse://admin@clickhouse:8123/e2e_ch' --via bastion --credential ch-admin
q $K database clickhouse query shop-ch --write "create table orders (id UInt64, item String, total Decimal(10, 2), placed DateTime default now()) engine = MergeTree order by id"
check "clickhouse insert needs --write" WRITE_REQUIRES_FLAG "$($K database clickhouse query shop-ch "insert into orders (id, item, total) values (1, 'pen', 1.5)" | jget 'd["error"]["code"]')"
check "clickhouse a dry run only reports a write" True "$($K database clickhouse query shop-ch --write --dry-run "insert into orders (id, item, total) values (1, 'pen', 1.5)" | jget '"skipped" in d["data"]["results"][0]')"
check "clickhouse insert" 2 "$($K database clickhouse query shop-ch --write "insert into orders (id, item, total) values (1, 'pen', 1.5), (2, 'ink', 12.25)" | jget 'd["data"]["results"][0]["rows_affected"]')"
check "clickhouse a write goes alone" USAGE "$($K database clickhouse query shop-ch --write "insert into orders (id, item) values (3, 'x'); select 1" | jget 'd["error"]["code"]')"
check "clickhouse select with {p1:UInt64}" "['ink', '12.25']" "$($K database clickhouse query shop-ch 'select item, total from orders where id = {p1:UInt64}' --arg 2 | jget 'd["data"]["results"][0]["rows"][0]')"
check "clickhouse settings are refused in a read" USAGE "$($K database clickhouse query shop-ch 'select 1 settings readonly = 0' | jget 'd["error"]["code"]')"
check "clickhouse url() needs --allow-dangerous" WRITE_REQUIRES_FLAG "$($K database clickhouse query shop-ch "select * from url('http://bastion:1/x', CSV, 'a String')" | jget 'd["error"]["code"]')"
check "clickhouse heredocs are refused" SQL_HIDDEN_CODE "$($K database clickhouse query shop-ch 'select $$x$$' | jget 'd["error"]["code"]')"
check "clickhouse quotes hide nothing" True "$($K database clickhouse query shop-ch "select 'it\\'s; drop table orders' as t" | jget 'd["ok"]')"
check "clickhouse drop is destructive" POLICY_BLOCKED "$($K database clickhouse query shop-ch --write 'drop table orders' | jget 'd["error"]["code"]')"
q $K database clickhouse user add admin-ch e2e_ro --credential ch-ro --allow-dangerous
q $K database clickhouse query admin-ch --write --allow-dangerous 'grant select on e2e_ch.* to e2e_ro'
q $K database clickhouse add ro-ch 'clickhouse://e2e_ro@clickhouse:8123/e2e_ch' --via bastion --credential ch-ro
check "clickhouse: the new user logs in with the vault password" 2 "$($K database clickhouse query ro-ch 'select count() from orders' | jget 'd["data"]["results"][0]["rows"][0][0]')"
check "clickhouse: and may only read what was granted" False "$($K database clickhouse query ro-ch --write "insert into orders (id) values (9)" | jget 'd["ok"]')"
q $K database clickhouse remove ro-ch
q $K database clickhouse query admin-ch --write --allow-dangerous 'drop user e2e_ro'
check "clickhouse: dropping the user removed it" 0 "$($K database clickhouse query admin-ch "select count() from system.users where name = 'e2e_ro'" | jget 'd["data"]["results"][0]["rows"][0][0]')"
check "clickhouse has no backup command" USAGE "$($K database clickhouse backup shop-ch | jget 'd["error"]["code"]')"
check "no clickhouse password in the audit log" 0 "$(audit_text | grep -c -E 'Admin-pass-1|Ro-pass-1x' || true)"
q $K database clickhouse remove shop-ch
q $K database clickhouse query admin-ch --write --allow-dangerous 'drop database e2e_ch'
q $K database clickhouse remove admin-ch
$K credential password remove ch-admin ch-ro --allow-dangerous >/dev/null 2>&1 || true
set -e
