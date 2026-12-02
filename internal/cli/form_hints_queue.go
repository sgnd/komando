package cli

import (
	"slices"
	"strings"
)

// The questions for the Message queues area. Each provider's texts use its
// own word for what messages go to (a Kafka or Pub/Sub topic, a RabbitMQ or
// SQS queue, a NATS stream) and name no other provider.

func init() {
	hints := map[string]formHint{"queue": {}}
	for _, p := range queueFormProviders {
		for k, h := range inventoryHints("queue", p.word, "queue", "Queues", p.kind) {
			hints[k] = h
		}
		qh := queueHints(p.word)
		hints["queue "+p.word+" info"] = qh["info"]
		for _, area := range []string{"topic", "message"} {
			hints["queue "+p.word+" "+area] = formHint{}
		}
		for _, k := range []string{"topic list", "topic show", "topic create", "topic delete", "message list", "message create", "message delete"} {
			hints["queue "+p.word+" "+k] = qh[k]
		}
		if queueHasConsumer(p.word, "list") {
			hints["queue "+p.word+" consumer"] = formHint{}
			hints["queue "+p.word+" consumer list"] = qh["consumer list"]
			if queueHasConsumer(p.word, "show") {
				hints["queue "+p.word+" consumer show"] = qh["consumer show"]
			}
		}
		for k, h := range queueNext(p.word) { // the Next: lines join the questions of the same command
			q := hints["queue "+p.word+" "+k]
			q.next = h.next
			hints["queue "+p.word+" "+k] = q
		}
	}
	addFormHints(hints)
}

// queueFormProviders are the providers of the table: the word in the path
// and the kind the Add form asks for.
var queueFormProviders = []struct{ word, kind string }{
	{"kafka", "Apache Kafka"}, {"rabbitmq", "RabbitMQ"}, {"nats", "NATS JetStream"},
	{"sqs", "Amazon SQS"}, {"pubsub", "Google Cloud Pub/Sub"},
}

// queueNoun is what one provider calls the thing messages go to; queueName
// is how its own product is written. A text under one provider names only
// its own words.
var (
	queueNoun = map[string]string{"kafka": "topic", "rabbitmq": "queue", "nats": "stream", "sqs": "queue", "pubsub": "topic"}
	queueName = map[string]string{"kafka": "Kafka", "rabbitmq": "RabbitMQ", "nats": "NATS", "sqs": "SQS", "pubsub": "Pub/Sub"}
)

// onlyFor is text when the provider is one of those listed, else "".
func onlyFor(p, text string, providers ...string) string {
	if slices.Contains(providers, p) {
		return text
	}
	return ""
}

// queueHints are the questions of the queue commands of one provider, by
// the words after the provider.
func queueHints(p string) map[string]formHint {
	noun := queueNoun[p]
	conn := formArg{ask: "Which message queue?", pick: "queue",
		help: "A " + queueName[p] + " queue from your list. Add one with komando queue " + p + " add."}
	join := func(parts ...string) string { return strings.TrimSpace(strings.Join(parts, " ")) }
	consumerHelp := map[string]string{"kafka": "A consumer group, as consumer list shows.", "nats": "STREAM/CONSUMER, or the consumer's name alone."}
	consumerAsk := "Which consumer?"
	if p == "kafka" {
		consumerAsk = "Which consumer group?"
	}
	configEx := map[string]string{"kafka": "retention.ms=604800000", "rabbitmq": "x-max-length=1000", "nats": "max_age=7d", "sqs": "VisibilityTimeout=60", "pubsub": "topic=orders"}
	return map[string]formHint{
		"info":          {args: []formArg{conn}},
		"consumer list": {args: []formArg{conn}},
		"topic list": {args: []formArg{conn, {ask: "Only names like? (leave empty for all)", example: "orders-*",
			help: "A pattern: * stands for any letters, so orders-* lists orders-eu, orders-us ..."}},
			flags: []formFlag{{name: "internal", ask: "Also list Kafka's own topics (__consumer_offsets ...)?"}}},
		"topic show": {args: []formArg{conn, {ask: "Which " + noun + "?", example: "orders",
			help: join("Shows its settings, message counts and who reads it.", onlyFor(p, "A subscription is subscriptions/NAME.", "pubsub"))}}},
		"consumer show": {args: []formArg{conn, {ask: consumerAsk, example: "billing",
			help: join(consumerHelp[p], onlyFor(p, "As consumer list shows.", "nats"))}}},
		"message list": {args: []formArg{conn, {ask: "Which " + noun + " to look into?", example: "orders",
			help: join("Shows messages without taking them away.", onlyFor(p, "A subscription, not a topic.", "pubsub"),
				onlyFor(p, "The queue needs the management port.", "rabbitmq"))}},
			flags: []formFlag{
				{name: "limit", ask: "Show at most how many messages?", help: "A few is enough for a first look.", def: "10"},
				{name: "oldest", ask: "The oldest messages still kept, not the newest?",
					help: join("Yes shows the first messages still kept.", onlyFor(p, "RabbitMQ always reads from the front.", "rabbitmq"))}}},
		"message create": {args: []formArg{conn, {ask: "Send to which " + noun + "?", example: "orders",
			help: join("It has to exist already.", onlyFor(p, "A subject, like orders.new.", "nats"))}},
			flags: []formFlag{
				{name: "value", ask: "What is the message? (leave empty to read it from a file)", example: `{"id": 42, "status": "paid"}`,
					help: "The text of the message, often JSON."},
				{name: "from", ask: "Or read the message from which file on this computer?", example: "./order.json", local: true,
					help: "Only when you left the message empty."},
				{name: "key", ask: "A key for the message?", example: "customer-7",
					help: join(onlyFor(p, "Messages with the same key stay in order.", "kafka"),
						onlyFor(p, "A FIFO queue needs one (the message group).", "sqs"), "Empty for none.")}}},
		"topic create": {args: []formArg{conn, {ask: "What should the new " + noun + " be called?", example: "orders",
			help: join(onlyFor(p, "subscriptions/NAME makes a subscription; then give its topic below as topic=NAME.", "pubsub"),
				onlyFor(p, "A name ending in .fifo makes a FIFO queue.", "sqs"), "Letters, digits, dot, dash and underscore.")}},
			flags: []formFlag{
				{name: "partitions", ask: "How many partitions?", help: "More partitions let more readers work at once. Empty uses the brokers' default.", example: "6"},
				{name: "replicas", ask: "How many copies?", help: "3 keeps the data when a server fails. Empty uses the default.", example: "3"},
				{name: "type", ask: "Which queue type?", choices: []string{"classic", "quorum", "stream"},
					help: "quorum keeps copies on several nodes. Empty uses the server's default."},
				{name: "config", ask: "Any settings? (KEY=VALUE)", example: configEx[p],
					help: "Empty for none."}}},
		"message delete": {args: []formArg{conn, {ask: "Empty which " + noun + "?", example: "orders-retry",
			help: join("Deletes every waiting message and keeps the "+noun+".", onlyFor(p, "A subscription, not a topic.", "pubsub"), "Cannot be undone: try it first.")}},
			flags: []formFlag{{name: "all", ask: "Delete every waiting message?", help: "Yes is the only way this command runs: it deletes all of them."}}},
		"topic delete": {args: []formArg{conn, {ask: "Delete which " + noun + "s? (several: separate them with spaces)", example: "old-orders",
			help: join("Deletes them with their messages.", onlyFor(p, "subscriptions/NAME for a subscription.", "pubsub"), "Cannot be undone: try it first.")}}},
	}
}

// queueNext are the Next: lines of one provider's queue commands.
func queueNext(p string) map[string]formHint {
	c := "queue " + p + " "
	out := map[string]formHint{
		"topic list":     {next: []string{c + "topic show {} TOPIC", c + "message list {} TOPIC"}},
		"topic show":     {next: []string{c + "message list {} TOPIC"}},
		"message list":   {next: []string{c + "topic show {} TOPIC", c + "message create {} TOPIC --value V --dry-run"}},
		"message create": {next: []string{c + "message list {} TOPIC -n 1"}},
		"topic create":   {next: []string{c + "message create {} TOPIC --value V --dry-run", c + "topic show {} TOPIC"}},
		"message delete": {next: []string{c + "topic list {}"}},
		"topic delete":   {next: []string{c + "topic list {}"}},
	}
	if queueHasConsumer(p, "list") {
		out["topic list"] = formHint{next: append(out["topic list"].next, c+"consumer list {}")}
		if queueHasConsumer(p, "show") {
			out["topic show"] = formHint{next: append(out["topic show"].next, c+"consumer show {} CONSUMER")}
			out["consumer list"] = formHint{next: []string{c + "consumer show {} CONSUMER"}}
		}
	}
	return out
}
