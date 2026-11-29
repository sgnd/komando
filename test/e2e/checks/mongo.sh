# shellcheck shell=bash
# MongoDB through --via bastion: login, a read, a write that needs --write,
# the destructive guard, schema, info, users and db kill. Uses the e2e_mongo database and
# drops it at the end.
set +e
MDC() { docker compose -p "$PROJECT" -f "$E2E/compose.yml" "$@"; }
for _ in $(seq 1 60); do
  MDC exec -T mongo mongosh --quiet -u root -p mongopass --eval 'db.runCommand({ping: 1}).ok' 2>/dev/null | grep -q 1 && break
  sleep 1
done
if ! MDC exec -T mongo mongosh --quiet -u root -p mongopass --eval 'db.runCommand({ping: 1}).ok' 2>/dev/null | grep -q 1; then
  echo "  mongo is not answering; its state and last log lines:"
  MDC ps -a mongo 2>&1 | sed 's/^/    /'
  MDC logs --tail 30 mongo 2>&1 | sed 's/^/    /'
fi
echo -n mongopass | $K credential password add mongo-pass >/dev/null
q $K conn add shop-mongo 'mongodb://root@mongo/e2e_mongo?authSource=admin' --via bastion --password-ref credential:mongo-pass
for _ in $(seq 1 30); do [ "$($K conn test shop-mongo | jget 'd["data"]["results"][0]["ok"]' 2>/dev/null)" = True ] && break; sleep 1; done
check "mongo conn test logs in through --via" login "$($K conn test shop-mongo | jget 'd["data"]["results"][0]["detail"]["check"]')"
check "mongo insert needs --write" WRITE_REQUIRES_FLAG "$($K database mongodb query shop-mongo '{"insert": "users", "documents": [{"name": "Ada"}]}' | jget 'd["error"]["code"]')"
check "mongo insert" 2 "$($K database mongodb query shop-mongo --write '{"insert": "users", "documents": [{"name": "Ada", "plan": "pro"}, {"name": "Bob"}]}' | jget 'd["data"]["reply"]["n"]')"
check "mongo find" "['Ada']" "$($K database mongodb query shop-mongo '{"find": "users", "filter": {"plan": "pro"}}' | jget '[x["name"] for x in d["data"]["documents"]]')"
check "mongo find as text is one document a line" 2 "$($K database mongodb query shop-mongo '{"find": "users"}' -o text | grep -c '"name"')"
check "mongo delete-all is destructive" POLICY_BLOCKED "$($K database mongodb query shop-mongo --write '{"delete": "users", "deletes": [{"q": {}, "limit": 0}]}' | jget 'd["error"]["code"]')"
MDC exec -T mongo mongosh --quiet -u root -p mongopass e2e_mongo --authenticationDatabase admin --eval 'db.users.find({$where: "sleep(30000) || true"}).toArray()' >"$TMP/mslow.out" 2>&1 &
MSLOW=$!
OPID=
for _ in $(seq 1 50); do
  OPID=$($K database mongodb query shop-mongo '{"currentOp": 1, "$all": true, "$db": "admin"}' | jget '([str(o["opid"]) for o in d["data"]["reply"]["inprog"] if "sleep(30000)" in str(o.get("command"))] + [""])[0]')
  [ -n "$OPID" ] && break
  sleep 0.2
done
check "mongo currentOp shows the slow read" True "$([ -n "$OPID" ] && echo True || echo False)"
check "mongo killOp needs --allow-dangerous" POLICY_BLOCKED "$($K database mongodb query shop-mongo --write "{\"killOp\": 1, \"op\": $OPID, \"\$db\": \"admin\"}" | jget 'd["error"]["code"]' || true)"
check "mongo killOp stops it" True "$($K database mongodb query shop-mongo --write --allow-dangerous "{\"killOp\": 1, \"op\": $OPID, \"\$db\": \"admin\"}" | jget 'd["ok"]')"
wait "$MSLOW" 2>/dev/null
check "the slow read was interrupted" 1 "$(grep -c -i interrupted "$TMP/mslow.out")"
check "mongo has no backup command" USAGE "$($K database mongodb backup shop-mongo | jget 'd["error"]["code"]')"
q $K database mongodb query shop-mongo --write --allow-dangerous '{"dropDatabase": 1}'
q $K conn rm shop-mongo
set -e
