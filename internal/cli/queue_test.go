package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/queuex"
	"github.com/sgnd/komando/internal/store"
)

func jsonOf(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestQueueKafka runs the queue commands against an in-process Kafka
// (franz-go's kfake): reads need no flag, rm and purge need
// --allow-dangerous, every change has a dry run, and peek moves no group.
func TestQueueKafka(t *testing.T) {
	invHome(t)
	c, err := kfake.NewCluster(kfake.NumBrokers(1))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	addr := c.ListenAddrs()[0]
	mustRun(t, "queue", "kafka", "add", "events", "kafka://"+addr)
	if d := mustRun(t, "test", "events"); !strings.Contains(jsonOf(d), `"check":"login"`) {
		t.Errorf("test: %v", d)
	}

	if d := mustRun(t, "--dry-run", "queue", "kafka", "topic", "create", "events", "orders", "--partitions", "2", "--replicas", "1"); d["dry_run"] != true {
		t.Errorf("dry-run create: %v", d)
	}
	setGate(tcl, false, gateDryRun)
	if d := mustRun(t, "queue", "kafka", "topic", "list", "events"); d["count"].(float64) != 0 {
		t.Fatalf("a dry-run create made a topic: %v", d)
	}
	mustRun(t, "queue", "kafka", "topic", "create", "events", "orders", "--partitions", "2", "--replicas", "1", "--config", "retention.ms=3600000")
	wantCode(t, "TOPIC_EXISTS", "queue", "kafka", "topic", "create", "events", "orders")

	mustRun(t, "queue", "kafka", "message", "create", "events", "orders", "--value", `{"id": 1}`, "--key", "1", "--partition", "0")
	file := filepath.Join(t.TempDir(), "msg.json")
	os.WriteFile(file, []byte(`{"id": 2}`), 0o600)
	if d := mustRun(t, "queue", "kafka", "message", "create", "events", "orders", "--from", file, "--header", "source=test", "--partition", "1"); d["offset"].(float64) != 0 {
		t.Errorf("send --from: %v", d)
	}
	wantCode(t, "TOPIC_NOT_FOUND", "queue", "kafka", "message", "create", "events", "nope", "--value", "x")
	wantCode(t, "USAGE", "queue", "kafka", "message", "create", "events", "orders", "--value", "x", "--from", file)
	wantCode(t, "USAGE", "queue", "kafka", "message", "create", "events", "orders", "--header", "novalue", "--value", "x")
	wantCode(t, "HIDDEN_VALUE", "queue", "kafka", "message", "create", "events", "orders", "--value", "password=[hidden]")

	d := mustRun(t, "queue", "kafka", "message", "list", "events", "orders")
	if d["count"].(float64) != 2 || !strings.Contains(jsonOf(d), `"source":"test"`) {
		t.Errorf("peek: %v", d)
	}
	wantCode(t, "PARTITION_NOT_FOUND", "queue", "kafka", "message", "list", "events", "orders", "--partition", "9")
	wantCode(t, "USAGE", "queue", "kafka", "message", "list", "events", "orders", "-n", "0")
	if d := mustRun(t, "queue", "kafka", "topic", "show", "events", "orders"); len(d["partitions"].([]any)) != 2 || d["config"].(map[string]any)["retention.ms"] != "3600000" {
		t.Errorf("describe: %v", d)
	}
	if d := mustRun(t, "queue", "kafka", "info", "events"); len(d["brokers"].([]any)) != 1 {
		t.Errorf("info: %v", d)
	}

	// a group that read partition 0 only
	cl, _ := kgo.NewClient(kgo.SeedBrokers(addr))
	commit := kadm.Offsets{}
	commit.Add(kadm.Offset{Topic: "orders", Partition: 0, At: 1, LeaderEpoch: -1})
	if _, err := kadm.NewClient(cl).CommitOffsets(context.Background(), "billing", commit); err != nil {
		t.Fatal(err)
	}
	cl.Close()
	if d := mustRun(t, "queue", "kafka", "consumer", "list", "events"); d["count"].(float64) != 1 {
		t.Errorf("groups: %v", d)
	}
	if d := mustRun(t, "queue", "kafka", "consumer", "show", "events", "billing"); d["lag"].(float64) != 1 {
		t.Errorf("lag: %v", d)
	}
	wantCode(t, "CONSUMER_GROUP_NOT_FOUND", "queue", "kafka", "consumer", "show", "events", "nobody")

	if e := wantCode(t, "POLICY_BLOCKED", "queue", "kafka", "message", "delete", "--all", "events", "orders"); !strings.Contains(e.Message, "deletes every message in orders") {
		t.Errorf("purge names the topic: %s", e.Message)
	}
	if e := wantCode(t, "POLICY_BLOCKED", "queue", "kafka", "topic", "delete", "events", "orders", "audit"); !strings.Contains(e.Message, "deletes orders, audit and every message") {
		t.Errorf("rm names the topics: %s", e.Message)
	}

	// a long list is cut at --limit, the first by name, and says so
	mustRun(t, "queue", "kafka", "topic", "create", "events", "audit", "--partitions", "1", "--replicas", "1")
	if d := mustRun(t, "queue", "kafka", "topic", "list", "events", "-n", "1"); d["count"].(float64) != 1 || d["truncated"] != true || d["topics"].([]any)[0].(map[string]any)["name"] != "audit" {
		t.Errorf("ls -n 1: %v", d)
	}
	if d := mustRun(t, "queue", "kafka", "topic", "list", "events", "-n", "2"); d["count"].(float64) != 2 || d["truncated"] != nil {
		t.Errorf("ls -n 2: %v", d)
	}
	wantCode(t, "USAGE", "queue", "kafka", "topic", "list", "events", "-n", "0")
	mustRun(t, "queue", "kafka", "topic", "delete", "events", "audit", "--allow-dangerous")
	setGate(tcl, false, gateAllowDangerous)
	if d := mustRun(t, "--dry-run", "queue", "kafka", "message", "delete", "--all", "events", "orders"); d["messages"].(float64) != 2 || !strings.Contains(jsonOf(d), "POLICY_BLOCKED") {
		t.Errorf("dry-run purge: %v", d)
	}
	setGate(tcl, false, gateDryRun)
	mustRun(t, "queue", "kafka", "message", "delete", "--all", "events", "orders", "--allow-dangerous")
	setGate(tcl, false, gateAllowDangerous)
	if d := mustRun(t, "queue", "kafka", "message", "list", "events", "orders"); d["count"].(float64) != 0 {
		t.Errorf("peek after purge: %v", d)
	}
	wantCode(t, "POLICY_BLOCKED", "queue", "kafka", "topic", "delete", "events", "orders")
	mustRun(t, "queue", "kafka", "topic", "delete", "events", "orders", "--allow-dangerous")
	setGate(tcl, false, gateAllowDangerous)

	if e := wantCode(t, "NO_MATCHING_TARGETS", "cache", "redis", "raw", "events", "--", "PING"); !strings.Contains(e.Hint, "komando queue") {
		t.Errorf("hint: %s", e.Hint)
	}
}

// TestQueueConnTLS: a kafka conn straight over the network needs tls=true
// or ?insecure=1, like redis://; doctor flags the weak ones.
func TestQueueConnTLS(t *testing.T) {
	invHome(t)
	wantCode(t, "INSECURE_PROTOCOL", "queue", "kafka", "add", "k", "kafka://broker.example.com:9092")
	mustRun(t, "queue", "kafka", "add", "k", "kafka://app@broker.example.com:9093,b2.example.com:9093?tls=true&sasl=scram-sha-512")
	mustRun(t, "host", "ssh", "add", "office", "u@10.0.0.1")
	mustRun(t, "queue", "kafka", "add", "k-via", "kafka://broker.internal:9092", "--via", "office")
	mustRun(t, "queue", "kafka", "add", "k-plain", "kafka://broker.example.com:9092?insecure=1")
	if got := plainConn(&store.Conn{Name: "k-plain", URL: "kafka://broker.example.com:9092?insecure=1"}); !strings.Contains(got, "tls=true") {
		t.Errorf("doctor: %q", got)
	}
	if got := plainConn(&store.Conn{Name: "k", URL: "kafka://broker.example.com:9093?tls=skip-verify"}); !strings.Contains(got, "not checked") {
		t.Errorf("doctor skip-verify: %q", got)
	}
	if w := weakTLS("", "kafka://broker.example.com:9093?tls=skip-verify"); len(w) != 1 {
		t.Errorf("weakTLS: %v", w)
	}
	if p := connPlace(&store.Conn{URL: "kafka://app@b1:9093,b2:9093?tls=true&sasl=plain", PasswordRef: "credential:k"}); p.dest != "b1:9093,b2:9093 (sasl=plain&tls=true)" {
		t.Errorf("the password goes to %q", p.dest)
	}
}

func TestQueueTextRabbit(t *testing.T) {
	yes, unacked, two := true, int64(1), 2
	for _, c := range []struct {
		v    interface{ Text() string }
		want string
	}{
		{queueInfo{Info: &queuex.Info{Version: "4.1.4", RabbitInfo: &queuex.RabbitInfo{Product: "RabbitMQ", Vhost: "/", User: "app"}}}, "server:  RabbitMQ 4.1.4\ncluster: -\nvhost:   /\nuser:    app\n\n(add ?management="},
		{queueInfo{Info: &queuex.Info{RabbitInfo: &queuex.RabbitInfo{Management: true, Platform: "Erlang/OTP 27",
			Totals: &queuex.RabbitTotals{Queues: 2, Messages: 3, Ready: 2, Unacked: 1}, Nodes: []queuex.RabbitNode{{Name: "rabbit@a", Running: true, Type: "disc"}}}}},
			"messages: 3 (2 ready, 1 unacked)\n\nNODE      STATE    TYPE\nrabbit@a  running  disc"},
		{queueTopics{kind: "rabbitmq"}, "no queues"},
		{queueTopics{kind: "rabbitmq", Topics: []queuex.Topic{{Name: "jobs", Messages: 3, RabbitQueue: &queuex.RabbitQueue{Type: "quorum", Ready: 2, Unacked: 1, Consumers: 1}}}}, "jobs   quorum  3         2      1        1          -"},
		{queueTopic{TopicDetail: &queuex.TopicDetail{Name: "jobs", RabbitQueueDetail: &queuex.RabbitQueueDetail{Vhost: "/", Ready: 4, Consumers: 1}}}, "ready: 4\nconsumers: 1"},
		{queueTopic{TopicDetail: &queuex.TopicDetail{Name: "jobs", Messages: 3, RabbitQueueDetail: &queuex.RabbitQueueDetail{Vhost: "/", Management: true, Type: "quorum", Durable: &yes,
			Exclusive: true, AutoDelete: true, Ready: 2, Unacked: &unacked, Arguments: map[string]any{"x-max-length": 100},
			ConsumerOf: []queuex.RabbitConsumer{{Tag: "ctag-1", AckRequired: true, Prefetch: 10, Active: true}}}}}, "type: quorum, durable, auto-delete, exclusive"},
		{queuePeek{PeekResult: &queuex.PeekResult{Queue: "jobs", Count: 1, More: true, Requeued: true, DeliveryLimit: 20, Messages: []queuex.Received{{Value: "hi",
			RabbitDelivery: &queuex.RabbitDelivery{Redelivered: true, Deliveries: 2, Exchange: "orders", RoutingKey: "paid", Properties: map[string]string{"content_type": "text/plain"}},
			Headers:        map[string]string{"source": "web"}}}}}, "# message 1, redelivered, delivered 2 times, exchange orders, routing key paid, content_type=text/plain, source=web\nhi\n(the first 1 message"},
		{queuePeek{PeekResult: &queuex.PeekResult{Queue: "jobs"}}, "no messages waiting"},
		{queueSent{Sent: &queuex.Sent{Queue: "jobs", Size: 2}}, "sent 2 B to queue jobs"},
		{queueSent{Sent: &queuex.Sent{Queue: "jobs", DryRun: true}}, "would send 0 B to queue jobs (nothing sent)"},
		{queueCreated{Created: &queuex.Created{Queue: "jobs", RabbitCreated: &queuex.RabbitCreated{Vhost: "/"}, DryRun: true}}, "would create (the name is free; nothing created): durable queue jobs (the vhost's default type)"},
		{queueDeleted{Topics: []queuex.Deleted{{Queue: "jobs", Exists: true, Messages: 1, Consumers: &two}}}, "deleted jobs (1 message; its 2 consumers were cancelled)"},
		{queuePurged{Purged: &queuex.Purged{Queue: "jobs", Messages: 2, DryRun: true}}, "would delete 2 messages waiting in queue jobs"},
	} {
		if got := c.v.Text(); !strings.Contains(got, c.want) {
			t.Errorf("%T: %q does not hold %q", c.v, got, c.want)
		}
	}
}

func TestQueueText(t *testing.T) {
	key, p, o := "k1", int32(1), int64(7)
	for _, c := range []struct {
		v    interface{ Text() string }
		want string
	}{
		{queueTopics{}, "no topics"},
		{queueTopics{Conn: "events", kind: "kafka", Count: 1, Truncated: true, Topics: []queuex.Topic{{Name: "a", KafkaTopic: &queuex.KafkaTopic{}}}}, "only the first 1 by name: narrow it with a pattern (komando queue kafka topic list events 'orders-*') or raise --limit"},
		{queueTopics{Topics: []queuex.Topic{{Name: "orders", Messages: 10, KafkaTopic: &queuex.KafkaTopic{Partitions: 3, Replicas: 2}}}}, "orders  3           2         10"},
		{queueTopic{TopicDetail: &queuex.TopicDetail{Name: "orders", Messages: 1, KafkaTopicDetail: &queuex.KafkaTopicDetail{Partitions: []queuex.Partition{{Leader: -1}}}}}, "orders (1 partition, 0 replicas, 1 message)"},
		{queuePeek{PeekResult: &queuex.PeekResult{From: "newest", Count: 1, More: true, Partial: true,
			Messages: []queuex.Received{{KafkaRecord: &queuex.KafkaRecord{Partition: 1, Offset: 7, Key: &key}, Value: "aGk=", Encoding: "base64", ValueTruncated: true, Size: 2048}}}}, "key k1, base64\naGk=\n(cut: the value is 2.0 KiB)"},
		{queuePeek{PeekResult: &queuex.PeekResult{}}, "no messages"},
		{queueGroups{Groups: []queuex.Group{{Name: "billing", State: "Stable", Members: 2, Topics: []string{"orders"}, Lag: 5}}}, "billing  Stable"},
		{queueLag{GroupLag: &queuex.GroupLag{Group: "billing", Members: 1, Partitions: []queuex.PartitionLag{{Topic: "orders", Committed: -1, Lag: -1, Error: "no commit"}}}}, "(, 1 member)"},
		{queueSent{Sent: &queuex.Sent{Topic: "orders", KafkaSent: &queuex.KafkaSent{Partition: &p, Offset: &o}, Size: 3}}, "partition 1, offset 7"},
		{queueSent{Sent: &queuex.Sent{Topic: "orders", KafkaSent: &queuex.KafkaSent{}, DryRun: true}}, "the partition its key picks"},
		{queueCreated{Created: &queuex.Created{Topic: "orders", KafkaCreated: &queuex.KafkaCreated{Partitions: -1, Replicas: 3}, DryRun: true}}, "the default number of partitions, 3 replicas"},
		{queueDeleted{Topics: []queuex.Deleted{{Topic: "a", Exists: true, Messages: 2}, {Topic: "b"}}, DryRun: true}, "would delete a (2 messages)\nb does not exist"},
		{queuePurged{Purged: &queuex.Purged{Topic: "a", Messages: 1, Partitions: 1, DryRun: true}}, "would delete 1 message from a (1 partition)"},
		{queueInfo{Info: &queuex.Info{KafkaInfo: &queuex.KafkaInfo{Brokers: []queuex.Broker{{ID: 1, Address: "b1:9092", Controller: true}}}}}, "version: unknown"},
	} {
		if got := c.v.Text(); !strings.Contains(got, c.want) {
			t.Errorf("%T: %q does not hold %q", c.v, got, c.want)
		}
	}
}

// The table and the body agree on every default (Audit A-C479-1, row C514):
// bodyArgv passes only the options a person typed, so an option that is not
// typed falls back to the body's default, and help is built from the
// table's. A number or a duration the body starts at must be the table's
// default; the zero values (0, false, empty: not given) are the same.
func TestQueueBodyDefaultsMatchTable(t *testing.T) {
	zero := func(s string) bool { return s == "" || s == "0" || s == "false" || s == "0s" || s == "[]" }
	for _, l := range capability.All() {
		if l.Type != "queue" || l.State != capability.Built {
			continue
		}
		body := queueBodies[[2]string{l.Area, l.Verb}]
		if body == nil {
			continue
		}
		for _, o := range l.Options {
			if o.Name == "all" {
				continue // the leaf's own switch: the handler runs the purge body without it
			}
			f := body().Flags().Lookup(o.Name)
			if f == nil {
				t.Errorf("%s --%s: the body has no such flag", l.Key, o.Name)
				continue
			}
			want := o.Default
			if o.Kind == capability.Bytes || o.Kind == capability.Duration {
				continue // the table writes these as text; TestBuiltDefaultsParse reads them
			}
			if f.DefValue != want && !(zero(f.DefValue) && zero(want)) {
				t.Errorf("%s --%s: the table's default is %q, the body's %q", l.Key, o.Name, want, f.DefValue)
			}
		}
	}
}

// TestQueueProvidersCarryEqualTableEntries pins the all-carriers rule for
// queue: the leaves of one area and verb carry the same entry in every table
// keyed by ID (idTables) and in cmdKeys, whichever provider they sit under.
func TestQueueProvidersCarryEqualTableEntries(t *testing.T) {
	type entry struct {
		v  any
		ok bool
	}
	seen := map[[2]string]map[string]map[string]entry{} // area and verb, provider, table
	for _, l := range capability.All() {
		if l.Type != "queue" || l.State != capability.Built {
			continue
		}
		id := strings.Join(l.Key.Path(), ".")
		if want := (safetyKey{l.Type, l.Area, l.Verb}); cmdKeys[id] != want {
			t.Errorf("%s: cmdKeys has %v, the leaf's key is %v", id, cmdKeys[id], want)
		}
		got := map[string]entry{}
		for _, tb := range idTables() {
			v, ok := tb.get(id)
			got[tb.name] = entry{v, ok}
		}
		// What the old queue peek and send commands had, every provider keeps.
		if got["personalCmds"].ok != (l.Area == "message" && l.Verb == "list") {
			t.Errorf("%s: personalCmds has an entry: %v", id, got["personalCmds"].ok)
		}
		from, _ := got["gateLocalFlags"].v.([]string)
		if want := map[bool]string{true: "from", false: ""}[l.Area == "message" && l.Verb == "create"]; strings.Join(from, ",") != want {
			t.Errorf("%s: gateLocalFlags is %q, want %q", id, from, want)
		}
		if got["localReads"].ok != l.LocalRead || got["leavesHome"].ok != l.LeavesHome {
			t.Errorf("%s: localReads %v, leavesHome %v; the leaf says %v, %v", id, got["localReads"].ok, got["leavesHome"].ok, l.LocalRead, l.LeavesHome)
		}
		area := [2]string{l.Area, l.Verb}
		if seen[area] == nil {
			seen[area] = map[string]map[string]entry{}
		}
		seen[area][l.Provider] = got
	}
	if len(seen) == 0 {
		t.Fatal("no queue leaf is built")
	}
	for area, byProvider := range seen {
		var first string
		for p := range byProvider {
			if first == "" || p < first {
				first = p
			}
		}
		for p, tables := range byProvider {
			for name, e := range tables {
				if want := byProvider[first][name]; e.ok != want.ok || e.ok && !sameEntry(e.v, want.v) {
					t.Errorf("queue %s %s: %s has %s %s, %s has %s", area[0], area[1], p, name, entryText(e.v, e.ok), first, entryText(want.v, want.ok))
				}
			}
		}
	}
}

// TestQueueLeavesRefuseAnotherProvidersConn: a queue leaf takes the conn of
// its own provider only; a conn of another provider is WRONG_KIND with the
// path that fits, before anything connects. A group (or a label selector) is
// checked conn by conn, for a verb that takes one name as for test and remove.
func TestQueueLeavesRefuseAnotherProvidersConn(t *testing.T) {
	invHome(t)
	mustRun(t, "queue", "kafka", "add", "k1", "kafka://broker.example.com:9092?insecure=1")
	mustRun(t, "queue", "rabbitmq", "add", "r1", "amqp://app@rabbit.example.com:5672/?insecure=1")
	mustRun(t, "queue", "nats", "add", "n1", "nats://nats.example.com:4222?insecure=1")
	mustRun(t, "group", "create", "grp", "n1")
	for _, c := range []struct {
		args []string
		hint string
	}{
		{[]string{"queue", "sqs", "message", "delete", "--all", "k1", "t", "--dry-run"}, "komando queue kafka message delete k1"},
		{[]string{"queue", "nats", "topic", "delete", "r1", "t", "--dry-run"}, "komando queue rabbitmq topic delete r1"},
		{[]string{"queue", "pubsub", "message", "list", "k1", "t"}, "komando queue kafka message list k1"},
		{[]string{"queue", "kafka", "remove", "n1", "--dry-run"}, "komando queue nats remove n1"},
		{[]string{"queue", "kafka", "test", "@grp"}, "komando queue nats test n1"},
		{[]string{"queue", "kafka", "message", "list", "@grp", "t"}, "komando queue nats message list n1"},
	} {
		if e := wantCode(t, "WRONG_KIND", c.args...); !strings.Contains(e.Hint, c.hint) {
			t.Errorf("%v: the hint names the path that fits (%q): %q", c.args, c.hint, e.Hint)
		}
	}
}

// TestQueueMessageDeleteNeedsAll: for every queue provider, `message delete`
// without --all is USAGE (exit 2) with the --all hint, before it connects:
// --all is what separates emptying a topic from a delete with no target.
func TestQueueMessageDeleteNeedsAll(t *testing.T) {
	invHome(t)
	urls := map[string]string{
		"kafka":    "kafka://broker.example.com:9092?insecure=1",
		"rabbitmq": "amqp://app@rabbit.example.com:5672/?insecure=1",
		"nats":     "nats://nats.example.com:4222?insecure=1",
		"sqs":      "sqs://eu-west-1?endpoint=http://127.0.0.1:9",
		"pubsub":   "pubsub://my-project",
	}
	for _, p := range slices.Sorted(maps.Keys(urls)) {
		name := p + "-q"
		mustRun(t, "queue", p, "add", name, urls[p])
		for _, extra := range [][]string{nil, {"--dry-run"}} {
			args := append([]string{"queue", p, "message", "delete", name, "t"}, extra...)
			e := wantCode(t, "USAGE", args...)
			if e.Exit != out.ExitUsage || !strings.Contains(e.Hint, "komando queue "+p+" message delete NAME TOPIC --all") {
				t.Errorf("%v: exit %d, hint %q", args, e.Exit, e.Hint)
			}
		}
	}
}

// An AI agent's message list (peek) asks a person first, as a destructive
// query does: message bodies can hold live tokens and personal data. Without
// the person's yes, and in a dry run, it reaches no server.
func TestQueuePeekAsksForAgents(t *testing.T) {
	invHome(t)
	ct := newCountingTarget(t)
	mustRun(t, "queue", "kafka", "add", "k", fmt.Sprintf("kafka://127.0.0.1:%d?insecure=1", ct.port()))
	for _, c := range []struct {
		name  string
		allow bool
		flags []string
	}{
		{"no flag", true, nil},
		{"the person says no", false, []string{"--allow-dangerous"}},
		{"a dry run", true, []string{"--allow-dangerous", "--dry-run"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := asAgent(t, c.allow, true)
			before := ct.n.Load()
			_, e := invRun(t, append([]string{"queue", "kafka", "message", "list", "k", "orders"}, c.flags...)...)
			if c.name != "a dry run" && (e == nil || e.Code != "POLICY_BLOCKED") {
				t.Errorf("want POLICY_BLOCKED: %v", e)
			}
			if got := ct.n.Load() - before; got != 0 {
				t.Errorf("%d connections to the server", got)
			}
			if want := map[bool]int{true: 0, false: 1}[c.name != "the person says no"]; *n != want {
				t.Errorf("%d windows, want %d", *n, want)
			}
		})
	}
}
