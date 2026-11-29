# shellcheck shell=bash
# Users with `database KIND user add|edit` (the password from a saved
# credential), rights and removal through `database KIND query`, against
# PostgreSQL and MariaDB, through the bastion. The proof that the password
# is right: the new user logs in with it. Self-cleaning.
printf 'Ro-pass-1' | $K credential password add dbu-pass >/dev/null
printf 'Ro-pass-2' | $K credential password add dbu-pass2 >/dev/null
printf rootpass | $K credential password add dbu-root >/dev/null
q $K database postgres add dbu-pg 'postgres://app@pg:5432/app?sslmode=disable' --via bastion --credential pg-pass
q $K database postgres query dbu-pg --write "create table if not exists dbu_t(id int)"
q $K database postgres query dbu-pg --write "insert into dbu_t values (1)"
check "user add --dry-run hides the password" "True False" \
  "$($K database postgres user add dbu-pg dbu_ro --credential dbu-pass --dry-run | jget '"[hidden]" in d["data"]["sql"], "Ro-pass" in json.dumps(d)')"
check "user add needs --allow-dangerous" 6 "$($K database postgres user add dbu-pg dbu_ro --credential dbu-pass >/dev/null 2>&1; echo $?)"
q $K database postgres user add dbu-pg dbu_ro --credential dbu-pass --allow-dangerous
check "the new user is listed" True "$($K database postgres query dbu-pg "select count(*) > 0 from pg_roles where rolname = 'dbu_ro' and rolcanlogin" | jget 'd["data"]["results"][0]["rows"][0][0]')"
q $K database postgres query dbu-pg --write --allow-dangerous "grant select on public.dbu_t to dbu_ro"
q $K database postgres add dbu-pg-ro 'postgres://dbu_ro@pg:5432/app?sslmode=disable' --via bastion --credential dbu-pass
check "postgres: the new user logs in with the vault password (SCRAM verifier)" 1 "$($K database postgres query dbu-pg-ro 'select count(*) as n from dbu_t' | jget 'd["data"]["results"][0]["rows"][0][0]')"
check "postgres: and may only read what was granted" False "$($K database postgres query dbu-pg-ro --write 'insert into dbu_t values (2)' | jget 'd["ok"]' || true)"
check "the grant shows in the catalog" SELECT "$($K database postgres query dbu-pg "select privilege_type from information_schema.role_table_grants where grantee = 'dbu_ro' and table_name = 'dbu_t'" | jget 'd["data"]["results"][0]["rows"][0][0]')"
q $K database postgres user edit dbu-pg dbu_ro --credential dbu-pass2 --allow-dangerous
check "postgres: after user edit the old password fails" False "$($K database postgres query dbu-pg-ro 'select 1' | jget 'd["ok"]' || true)"
q $K database postgres edit dbu-pg-ro --credential dbu-pass2
check "postgres: and the new one works" 1 "$($K database postgres query dbu-pg-ro 'select 1' | jget 'd["data"]["results"][0]["rows"][0][0]')"
q $K database postgres query dbu-pg --write --allow-dangerous "revoke select on public.dbu_t from dbu_ro"
check "drop role needs --allow-dangerous" 6 "$($K database postgres query dbu-pg --write 'drop role dbu_ro' >/dev/null 2>&1; echo $?)"
q $K database postgres query dbu-pg --write --allow-dangerous "drop role dbu_ro"
check "drop role removed it" 0 "$($K database postgres query dbu-pg "select count(*) from pg_roles where rolname = 'dbu_ro'" | jget 'd["data"]["results"][0]["rows"][0][0]')"
q $K database postgres query dbu-pg --write --allow-dangerous "drop table dbu_t"
q $K database postgres remove dbu-pg dbu-pg-ro

# MariaDB: the account is 'user'@'host'; the server is protected (as conn maria), so changes need --yes
q $K database mysql add dbu-my 'mysql://root@maria:3306/shop' --via bastion --credential dbu-root --yes
q $K database mysql user add dbu-my dbu_ro --credential dbu-pass --allow-dangerous --yes
q $K database mysql query dbu-my --write --allow-dangerous --yes "grant select on shop.* to 'dbu_ro'@'%'"
q $K database mysql add dbu-my-ro 'mysql://dbu_ro@maria:3306/shop' --via bastion --credential dbu-pass --yes
check "mariadb: the new user logs in with the vault password" 1 "$($K database mysql query dbu-my-ro 'select 1 as n' | jget 'd["data"]["results"][0]["rows"][0][0]')"
check "mariadb: show grants shows SELECT on shop" True "$($K database mysql query dbu-my "show grants for 'dbu_ro'@'%'" | jget 'any("SELECT ON `shop`.*" in r[0] for r in d["data"]["results"][0]["rows"])')"
check "mariadb: no write without the grant" False "$($K database mysql query dbu-my-ro --write --yes 'create table dbu_x(id int)' | jget 'd["ok"]' || true)"
q $K database mysql query dbu-my --write --allow-dangerous --yes "drop user 'dbu_ro'@'%'"
check "mariadb: the user is gone" 0 "$($K database mysql query dbu-my "select count(*) from mysql.user where user = 'dbu_ro'" | jget 'd["data"]["results"][0]["rows"][0][0]')"
q $K database mysql remove dbu-my dbu-my-ro --yes
check "no database user password in the audit log" 0 "$(audit_text | grep -c 'Ro-pass' || true)"
$K credential password remove dbu-pass dbu-pass2 dbu-root --allow-dangerous >/dev/null 2>&1 || true
