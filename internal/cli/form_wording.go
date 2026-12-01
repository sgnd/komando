package cli

import (
	"slices"
	"strings"

	"github.com/spf13/pflag"
)

// An option's help is written once for every provider of a command
// (`--partition` is Kafka's, `--all-versions` is S3's). The form follows the
// path: under `queue nats message list` it must not name Kafka, so it words
// the option for the provider the path names, or leaves it out when the
// option is another provider's.

// helpLabels are how an option's help writes a provider before its own
// words: "Kafka: only this partition".
var helpLabels = map[string]string{
	"kafka": "Kafka", "rabbitmq": "RabbitMQ", "nats": "NATS", "sqs": "SQS", "pubsub": "Pub/Sub", "s3": "S3",
}

// optionWords are, by type and name, the options whose help does not follow the "Label: text"
// shape: the words for each provider that has the option. A provider that is
// not listed is not asked it, unless keep is set (then it keeps the help).
var optionWords = map[string]struct {
	by   map[string]string
	keep bool
}{
	"queue replicas": {by: map[string]string{
		"kafka": "How many copies of each partition (default: the broker's)",
		"nats":  "How many copies of the stream (default: 1)"}},
	"queue config": {by: map[string]string{
		"kafka":    "A setting KEY=VALUE, like retention.ms=86400000 (repeatable)",
		"rabbitmq": "A setting KEY=VALUE, like x-max-length=1000 (repeatable)",
		"nats":     "A setting KEY=VALUE, like max_age=7d (repeatable)",
		"sqs":      "A setting KEY=VALUE, like VisibilityTimeout=60 (repeatable)",
		"pubsub":   "A setting KEY=VALUE, like ackDeadlineSeconds=60 (repeatable)"}},
	"storage mode": {by: map[string]string{"sftp": "Change the mode of PATH, as chmod does; no DST then"}},
	"vpn id": {by: map[string]string{
		"ipsec": "The group name",
		"ikev2": "Your identity (default: --user)"}},
	"vpn psk-credential": {by: map[string]string{
		"l2tp":  "The credential holding the pre-shared key",
		"ikev2": "The credential holding the pre-shared key",
		"ipsec": "The credential holding the pre-shared key (the group password)"}},
	"vpn psk-ref": {by: map[string]string{
		"l2tp":  "The pre-shared key, as a reference like --credential",
		"ikev2": "The pre-shared key, as a reference like --credential",
		"ipsec": "The pre-shared key (the group password), as a reference like --credential"}},
	"host login":        {by: map[string]string{"winrm": "How komando logs in, as show names it: ask (a person types the password at every connect; never stored) or password (a stored one)"}, keep: true},
	"vpn proxy-address": {by: map[string]string{"socks": "Host:port of the proxy"}, keep: true},
}

// providerUsage words option name's usage for the provider the command key
// names; false when the option is another provider's and is not asked.
func providerUsage(key, name, usage string) (string, bool) {
	w := strings.Fields(key)
	if len(w) < 3 || !slices.Contains(scopedTypes, w[0]) {
		return usage, true
	}
	prov := w[1]
	if ow, ok := optionWords[w[0]+" "+name]; ok {
		if t, ok := ow.by[prov]; ok {
			return t, true
		}
		return usage, ow.keep
	}
	return labelledUsage(prov, usage)
}

// labelledUsage handles "Label: text" and "Label: text; Other: text": the
// words of the provider's own label, or false when it has none.
func labelledUsage(prov, usage string) (string, bool) {
	var own string
	found, labelled := false, false
	for _, seg := range strings.Split(usage, "; ") {
		label, rest, ok := strings.Cut(seg, ": ")
		if !ok || !slices.Contains(labelValues(), label) {
			if labelled { // a continuation of the segment before
				continue
			}
			return usage, true
		}
		labelled = true
		if label == helpLabels[prov] {
			own, found = rest, true
		}
	}
	if !found {
		return usage, !labelled
	}
	return strings.ToUpper(own[:1]) + own[1:], true
}

func labelValues() []string {
	vs := make([]string, 0, len(helpLabels))
	for _, v := range helpLabels {
		vs = append(vs, v)
	}
	return vs
}

// withUsage is flag f with another usage: the flag itself is shared with
// every provider of the command and stays as it is.
func withUsage(f *pflag.Flag, usage string) *pflag.Flag {
	c := *f
	c.Usage = usage
	return &c
}
