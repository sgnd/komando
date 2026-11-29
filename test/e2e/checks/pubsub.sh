# shellcheck shell=bash
# Google Cloud Pub/Sub through --via bastion, answered by the emulator:
# conn test, a topic and a subscription are created (dry run first),
# messages go in, peek pulls them and gives every one back, and purge and
# rm need --allow-dangerous.
set +e
q $K queue pubsub add pubsub1 'pubsub://test-project?endpoint=http://pubsub:8085' --via bastion
for _ in $(seq 1 60); do [ "$($K test pubsub1 | jget 'd["data"]["results"][0]["ok"]' 2>/dev/null)" = True ] && break; sleep 1; done
check "pubsub conn test through --via" login "$($K test pubsub1 | jget 'd["data"]["results"][0]["detail"]["check"]')"
check "pubsub http endpoint across the network is refused" INSECURE_PROTOCOL "$($K queue pubsub add gcp-plain 'pubsub://test-project?endpoint=http://pubsub.example.com:8085' | jget 'd["error"]["code"]')"
check "pubsub info names the project" test-project "$($K queue pubsub info pubsub1 | jget 'd["data"]["project"]')"
check "pubsub create --dry-run makes nothing" TOPIC_NOT_FOUND "$($K --dry-run queue pubsub topic create pubsub1 e2e-orders >/dev/null; $K queue pubsub topic show pubsub1 e2e-orders | jget 'd["error"]["code"]')"
check "pubsub create topic" projects/test-project/topics/e2e-orders "$($K queue pubsub topic create pubsub1 e2e-orders | jget 'd["data"]["full_name"]')"
check "pubsub create twice" TOPIC_EXISTS "$($K queue pubsub topic create pubsub1 e2e-orders | jget 'd["error"]["code"]')"
check "pubsub create subscription" e2e-orders "$($K queue pubsub topic create pubsub1 subscriptions/e2e-billing --config topic=e2e-orders --config ackDeadlineSeconds=20 | jget 'd["data"]["of_topic"]')"
q $K queue pubsub message create pubsub1 e2e-orders --value '{"id": 1}' --header source=e2e
q $K queue pubsub message create pubsub1 e2e-orders --value '{"id": 2}' --key k1
check "pubsub peek of a topic points to its subscriptions" SUBSCRIPTION_NOT_FOUND "$($K queue pubsub message list pubsub1 e2e-orders | jget 'd["error"]["code"]')"
check "pubsub peek pulls and gives back" "2 True" "$($K queue pubsub message list pubsub1 e2e-billing | jget '"%d %s" % (d["data"]["count"], d["data"]["requeued"])')"
check "pubsub peek again sees the same messages" 2 "$($K queue pubsub message list pubsub1 e2e-billing | jget 'd["data"]["count"]')"
check "pubsub peek --idle is for Kafka" NOT_SUPPORTED "$($K queue pubsub message list pubsub1 e2e-billing --idle 2s | jget 'd["error"]["code"]')"
check "pubsub ls -n 1 is cut and says so" "1 True" "$($K queue pubsub topic create pubsub1 e2e-zz >/dev/null; $K queue pubsub topic list pubsub1 'e2e-*' -n 1 | jget '"%d %s" % (d["data"]["count"], d["data"].get("truncated"))')"
check "pubsub describe lists the subscription" e2e-billing "$($K queue pubsub topic show pubsub1 e2e-orders | jget 'd["data"]["subscription_info"][0]["subscription"]')"
check "pubsub groups lists subscriptions" pull "$($K queue pubsub consumer list pubsub1 | jget '[g for g in d["data"]["groups"] if g["name"] == "e2e-billing"][0]["delivery"]')"
check "pubsub has no consumer show" USAGE "$($K queue pubsub consumer show pubsub1 e2e-billing | jget 'd["error"]["code"]')"
check "pubsub purge needs --allow-dangerous" POLICY_BLOCKED "$($K queue pubsub message delete --all pubsub1 e2e-billing | jget 'd["error"]["code"]')"
check "pubsub rm needs --allow-dangerous" POLICY_BLOCKED "$($K queue pubsub topic delete pubsub1 e2e-orders | jget 'd["error"]["code"]')"
check "pubsub purge empties the subscription" 0 "$($K queue pubsub message delete --all pubsub1 e2e-billing --allow-dangerous >/dev/null; $K queue pubsub message list pubsub1 e2e-billing | jget 'd["data"]["count"]')"
q $K queue pubsub topic delete pubsub1 subscriptions/e2e-billing e2e-orders --allow-dangerous
O=$(ptyrun 'e2e-zz\n' env NO_COLOR=1 TERM=dumb "$K" -o text queue pubsub topic delete pubsub1 e2e-zz | tr -d '\r')
check "pubsub person: rm names the topic and removes it" "1 TOPIC_NOT_FOUND" "$(grep -c 'deletes e2e-zz and every message in it' <<<"$O") $($K queue pubsub topic show pubsub1 e2e-zz | jget 'd["error"]["code"]')"
q $K queue pubsub remove pubsub1
set -e
