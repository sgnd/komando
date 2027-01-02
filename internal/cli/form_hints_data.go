package cli

import (
	"slices"
	"strings"

	"github.com/spf13/pflag"
)

// The questions for `komando cache redis ...` and `cache memcached ...`:
// the inventory verbs of the table and raw, which is today's `cache run`.

func init() {
	hints := map[string]formHint{}
	for _, p := range []struct{ word, kind, what string }{{"redis", "Redis or Valkey", "Redis"}, {"memcached", "Memcached", "Memcached"}} {
		for k, h := range inventoryHints("cache", p.word, "cache", "Caches", p.kind) {
			hints[k] = h
		}
		hints["cache "+p.word+" raw"] = cacheRawHint(p.word, p.what, formArg{ask: "Which cache?", pick: "cache",
			help: "A cache from your list. Add one first: komando cache " + p.word + " add."})
	}
	pick := formArg{ask: "Which cache?", pick: "cache", help: "A Redis cache from your list. Add one first: komando cache redis add."}
	hints["cache redis key"] = formHint{}
	hints["cache redis key list"] = formHint{args: []formArg{pick}, flags: []formFlag{
		{name: "pattern", ask: "Which keys?", example: "session:*", help: "A pattern: * any text, ? one letter, [abc] one of them. Leave * for every key."},
		{name: "details", ask: "Also each key's type, time to live and size?", help: "Two more round trips for the page, at most 100 keys."},
		{name: "limit", ask: "About how many keys a page?", example: "100", help: "1 to 1000, at most 100 with the details."},
		{name: "cursor", ask: "Go on from a cursor? (leave empty to start)", example: "48213", help: "next_cursor of the page before."}},
		next: []string{"cache redis key read {} KEY"}}
	hints["cache redis key read"] = formHint{args: []formArg{pick,
		{ask: "Which key?", example: "user:42", help: "Its whole name, as key list shows it."}}, flags: []formFlag{
		{name: "count", ask: "At most how many items?", example: "100", help: "Of a hash, list, set, sorted set or stream: 1 to 10000."},
		{name: "max-bytes", ask: "At most how many bytes?", example: "64KiB", help: "One budget for the whole value, at most 16 MiB."}}}
	addFormHints(hints)
}

// inventoryHints are the questions of the seven inventory verbs of one
// provider of a type whose entries are conns: add asks the questions of
// the form group (of one kind when kindLabel is set), the others ask for
// the entry. The pickers offer the conns of the type's family (db for
// database).
func inventoryHints(typ, provider, noun, group, kindLabel string) map[string]formHint {
	fam := familyOfType(typ)
	pick := formArg{ask: "Which " + noun + "?", pick: fam, help: "A " + noun + " from your list. Add one first: komando " + typ + " " + provider + " add."}
	cmd := typ + " " + provider + " "
	edit := invEntryEdit(typ, provider)
	edit.args = []formArg{{ask: "Which " + formPlural(noun) + "?", pick: fam, free: true,
		help: "Pick one from your list, or type @group, tag:prod or several names separated by spaces or commas."}}
	return map[string]formHint{
		typ + " " + provider: {},
		cmd + "add": {form: func(cl *call) []formGroup { return formKindOnly(cl, group, kindLabel) },
			next: []string{"test {}", cmd + "show {}"}},
		cmd + "edit": edit,
		cmd + "list": {args: []formArg{{ask: "Which " + formPlural(noun) + "? (leave empty for all)", pick: fam, free: true,
			help: "Pick one, or type @group or several names separated by commas."}}},
		cmd + "remove": {args: []formArg{{ask: "Which " + formPlural(noun) + " should come off your list?", pick: fam, free: true,
			help: "Only komando's list changes; the " + noun + " itself is not touched."}}},
		cmd + "rename": {args: []formArg{{ask: "Which " + noun + " do you want to rename?", pick: fam,
			help: "Groups, notes and everything else that names it are changed too."}, invNewName}},
		cmd + "show": {args: []formArg{pick}},
		cmd + "test": {args: []formArg{{ask: "Which " + formPlural(noun) + "?", pick: fam, free: true,
			help: "Pick one, or type @group, tag:prod or several names separated by commas."}}, flags: []formFlag{invWait}},
	}
}

// cacheRawHint is the questions of `cache PROVIDER raw`, with the words of
// that provider's own commands.
func cacheRawHint(word, what string, pick formArg) formHint {
	if word == "memcached" {
		return formHint{args: []formArg{pick,
			{ask: "Which " + what + " command?", example: "stats",
				help: "One word, like get, gets, stats or version. Its arguments come next."},
			{ask: "Its arguments? (leave empty when there are none)", example: "user:42",
				help: "Separate them with spaces, like: items or slabs."}},
			flags: []formFlag{{name: "write", ask: "May it change data?",
				help: "No sends only commands known to just read, so nothing can change. Say yes only for set, delete, flush_all and the like."}}}
	}
	return formHint{args: []formArg{pick,
		{ask: "Which " + what + " command?", example: "HGETALL",
			help: "One word, like GET, HGETALL, TTL or EXPIRE. Its arguments come next."},
		{ask: "Its arguments? (leave empty when there are none)", example: "user:42",
			help: "Separate them with spaces, like: leaderboard 0 9 WITHSCORES."}},
		flags: []formFlag{{name: "write", ask: "May it change data?",
			help: "No sends only commands known to just read, so nothing can change. Say yes only for SET, DEL, EXPIRE and the like."}}}
}

// formPlural is the plural of an entry noun: registry gives registries,
// and storage, which has no plural of its own, gives file storages as
// promptKinds says it.
func formPlural(noun string) string {
	if noun == "storage" {
		return "file storages"
	}
	if stem, ok := strings.CutSuffix(noun, "y"); ok {
		return stem + "ies"
	}
	return noun + "s"
}

// formKindOnly is the Add group of a family with only the kind of one
// provider, so `cache redis add` asks the Redis questions and no others.
func formKindOnly(cl *call, group, kindLabel string) []formGroup {
	if kindLabel == "" {
		return formGroupNamed(cl, group)
	}
	var out []formGroup
	for _, g := range formGroupNamed(cl, group) {
		g.kinds = append([]formKind(nil), g.kinds...)
		for _, k := range g.kinds {
			if k.label == kindLabel {
				g.kinds = []formKind{k}
				out = append(out, g)
			}
		}
	}
	return out
}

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
