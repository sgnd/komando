# The JSON answers of backup, restore, user changes and the queue commands

The Mac app and scripts read these answers with `-o json`. Every answer has
`ok`, `command`, `data` and `meta` ([Read a result](output.md#read-a-result));
this page lists the fields of `data` for the commands below, and what a dry
run adds. Within one output contract komando only adds fields, so a field
listed here keeps its name and type ([Will my scripts keep
working?](output.md#will-my-scripts-keep-working)).

The tables of the queue commands and of backup and restore are made from the
Go types by a test, so they list every field: **Type** is `text`, `number`,
`yes or no`, `list` or `object`; **optional** means the field is left out when
it is empty; **For** says which engine has it (a field several engines share
says every engine); **Meaning** is the comment of the field in the code, and is
empty where the code has none yet. Times are RFC 3339 text. A field a message
or a list holds is written `messages[].offset`; a free-form object
(`headers`, `config`) is written `headers.*`. The fields of a user change and
of a dry run are in the sections below.

## A dry run's answer

`--dry-run` changes nothing and answers with the plan. `meta` says what the real
run would meet:

| Field | Meaning |
|---|---|
| `meta.dry_run` | `true` on a dry run |
| `meta.would_need` | the approval flags the real run needs (`--yes`, `--allow-dangerous`) |
| `meta.would_be_blocked` | `code`, `message` and `hint` of the stop the real run would hit, for example `POLICY_BLOCKED`; absent when nothing would stop it |
| `meta.not_simulated` | the steps the dry run could not try without making them, for example a MySQL `CREATE TABLE`; absent when there are none |
| `meta.body_sha256` | restore: the SHA-256 of the file the real run would send, the hash the approval window shows |

For an AI agent a dry run of a command a person must allow shows the plan only
and reaches no server: `data` is `conn`, `risk`, `dry_run` and `note` (`nothing
sent: the real run needs a person's yes first`).

`data` keeps the fields of the real answer, with `dry_run: true`, for backup,
restore, a user change, a SQL or MongoDB query and the queue commands. These
commands have no result to show before they run, so `data` holds the plan alone.
Where the table does not list `dry_run`, read `meta.dry_run`:

| Command | `data` of a dry run |
|---|---|
| `host ssh exec` | `would_run`: a list with `host`, `address`, `remote_command` and `stdin_bytes` for each server; `would_be_blocked` when a stop waits |
| `host ssh shell` | `host`, `address`, `user`, `via`, `protected`, `dry_run` |
| `host ssh trust` | `results`: a list with `host`, `address`, `would_fetch_from`, and when they apply `expected_fingerprint` and `would_remove_entries` |
| `host ssh tunnel start` | `host`, `kind`, `spec`, and when there are any `via`, `conn`, `target` |
| `host ssh tunnel stop` | `would_stop`: the list of tunnel IDs |
| `copy` with a server, without `--sync` | `src`, `dst`, `direction`, `hosts`; between two remote places `hosts` and `conns` only when one of the places is of that kind |
| `database KIND shell` | `conn`, `kind`, `via`, `write`, `dry_run` |
| `database mongodb query --write` | the query's own fields, `dry_run`, and `note`: nothing was sent, and how the command was rated |
| `cache KIND raw --write` | `conn`, `risk`, `dry_run`, `note` |
| `cluster kubernetes raw`, a change the server cannot try | `conn`, `would_run` (the kubectl line as text), `dry_run` |
| `cluster kubernetes raw NAME --write -- apply -f FILE` | `conn`, `would_apply` (the objects' names), `changes` (one entry for each object), `dry_run` |
| `cluster kubernetes exec` | `conn`, `pod`, `container`, `command`, `would_run` (as text) |
| `cluster kubernetes shell` | `conn`, `pod`, `container`, `command`, `dry_run` |
| `cluster kubernetes tunnel start` | `conn`, `object`, `local`, `remote`, `would_run` (as text) |
| `registry oci image delete` | `conn`, `tags`, `would_delete`, `would_remove_tags`, `dry_run`; `tags_note` when not every tag was checked |
| `registry oci image prune` | `conn`, `repo`, `tags` (how many), `delete` (a list with `digest`, `tags`, `created`), `keep` (a list with `tag`, `reason`), `dry_run` |
| `registry oci image copy` | `from`, `to`, `source`, `dry_run`; `would_replace` when the tag points at another image now |
| `credential run` | `program`, `args`, `env` (each value as its reference or `[value]`), `dry_run` |
| `credential password add` | `name`, `ref`, `replaced`, `would_set`, `action`: `would_store` or `would_replace`; `warning` when there is one |
| `credential password rename` | `from`, `to`, `ref`, `replaced`, `would_move`, `would_update` (what uses it) |
| `credential key add` and `edit` | the key's own fields, `action`: `would_add` or `would_change` |
| `credential key install` | `hosts`, `would_run` (the script as text); with `--public-key-file` the fields of the real answer, `status`: `would_add` |
| `credential key uninstall` | `key`, `results` (a list with `host`, `ok`, `would_remove`), `summary` |
| `credential key remove` | `would_remove`: the one name, as text; `would_delete_file` and `note` when they apply |
| `credential certificate add` and `remove` | the fields of the real answer, `action`: `would_add`, `would_revoke` or `would_remove` |
| `add` of a server or conn, `import` | the fields of the real answer, `action`: `would_add`, for a server or conn also `would_replace` |
| `rename` of a server, conn, VPN, key or group | the fields of the real answer, `action`: `would_rename` |
| `vpn KIND add` | `would_add` (the VPN), `warnings` when there are any |
| `vpn KIND edit` | `would_change`: the VPN, or a list of them for a selector or several names |
| `vpn KIND start` | `vpn`, `kind`, `would_connect` |
| `vpn KIND stop` | `would_disconnect`; `notes` and `affects` when there are any |
| `remove` of servers, conns, VPNs or saved passwords | `would_remove`: the list of names; for servers and conns also `host_keys_kept`, `secrets_unused` and `note` when there are any |
| `group remove` | `group`, `would_remove`: the list of members that leave |
| `snippet remove` | `would_remove`: the one name, as text |
| `logout aws` | `would_log_out`: the list of profiles |

The text answer of a backup or restore dry run is one sentence made from
`tool`, `runs_on` and `file` (`dry run: would run TOOL on RUNS_ON for FILE`);
the JSON has no sentence field, so a program words it from those three.

## `komando database KIND user add` and `komando database KIND user edit`

`data` of `komando database postgres user add CONN USER --credential NAME`
(MySQL and ClickHouse alike):

| Field | Type | Meaning |
|---|---|---|
| `conn` | text | the conn's name |
| `user` | text | the user's name |
| `sql` | text | the statement, with the password hidden |
| `dry_run` | yes or no | `true` on a dry run; the statement is shown and nothing runs |
| `done` | text | `add` or `edit` after a real run; absent on a dry run |

## Backup and restore

A dry run and a real run of `backup` and `restore` answer with the table
below. `bytes` is the size of the file: for `restore` the size of the file it
reads, for `backup` the size it wrote (0 on a dry run). `tool` is the program
that runs (`["komando"]` when komando dumps or restores itself, else the tool's
command line on the server `runs_on` names); `runs_on` is `local` or a server's
name; `low_priority` is `true` when the tool runs under `nice` and `ionice`.

## The fields of each answer

<!-- answers:begin (made from the Go types by TestAnswersPage) -->

### `komando queue KIND info CONN`

| Field | Type | For | Meaning |
|---|---|---|---|
| `account` | object, optional | nats |  |
| `account.consumers` | number | nats |  |
| `account.max_consumers` | number | nats | -1: no limit, for all four |
| `account.max_memory` | number | nats |  |
| `account.max_storage` | number | nats |  |
| `account.max_streams` | number | nats |  |
| `account.memory` | number | nats | bytes kept in memory streams |
| `account.storage` | number | nats | bytes kept in file streams |
| `account.streams` | number | nats |  |
| `account_id` | text, optional | sqs | the account that owns the queues, from their URLs or ?account= |
| `api_endpoint` | text | pubsub | the server komando talks to (host:port) |
| `brokers` | list | kafka |  |
| `brokers[].address` | text | kafka | as it advertises itself |
| `brokers[].controller` | yes or no, optional | kafka |  |
| `brokers[].id` | number | kafka |  |
| `brokers[].rack` | text, optional | kafka |  |
| `brokers[].version` | text, optional | kafka | a guess from the API versions it takes |
| `cluster` | text, optional | rabbitmq | the cluster's name |
| `cluster_id` | text, optional | kafka |  |
| `cluster_name` | text, optional | nats |  |
| `conn` | text | every engine | the conn's name |
| `connected` | text | nats | the server komando talks to (host:port) |
| `controller` | number | kafka | broker id, -1 when unknown |
| `domain` | text, optional | nats |  |
| `endpoint` | text | sqs | the server komando talks to (host:port) |
| `engine` | text | every engine | kafka / rabbitmq / nats / sqs / pubsub |
| `jetstream` | yes or no | nats | whether the account has JetStream (streams) |
| `management` | yes or no | rabbitmq | whether the management API was asked (?management=PORT) |
| `max_payload` | number | nats | the largest message the server takes, in bytes |
| `nodes` | list, optional | rabbitmq | management: the cluster's nodes |
| `nodes[].name` | text | rabbitmq | the name |
| `nodes[].running` | yes or no | rabbitmq |  |
| `nodes[].type` | text, optional | rabbitmq | disc or ram |
| `platform` | text, optional | rabbitmq | the Erlang version |
| `product` | text, optional | rabbitmq | RabbitMQ, or the name a compatible server gives |
| `project` | text | pubsub |  |
| `queues` | number | sqs |  |
| `region` | text | sqs |  |
| `server_id` | text | nats |  |
| `server_name` | text, optional | nats |  |
| `subscription_count` | number | pubsub |  |
| `topic_count` | number | pubsub |  |
| `topics` | number | kafka | not counting internal ones |
| `totals` | object, optional | rabbitmq | management: counts over the whole cluster |
| `totals.channels` | number | rabbitmq |  |
| `totals.connections` | number | rabbitmq |  |
| `totals.consumers` | number | rabbitmq |  |
| `totals.exchanges` | number | rabbitmq |  |
| `totals.messages` | number | rabbitmq | the number of messages, or the messages read |
| `totals.queues` | number | rabbitmq |  |
| `totals.ready` | number | rabbitmq |  |
| `totals.unacked` | number | rabbitmq |  |
| `user` | text, optional | rabbitmq |  |
| `version` | text, optional | every engine |  |
| `vhost` | text | rabbitmq |  |

### `komando queue KIND topic list CONN`

| Field | Type | For | Meaning |
|---|---|---|---|
| `conn` | text | every engine | the conn's name |
| `count` | number | every engine | how many items the list holds |
| `topics` | list | every engine | rabbitmq: queues; nats: streams |
| `topics[].bytes` | number | nats | size in bytes |
| `topics[].consumer_count` | number | nats |  |
| `topics[].consumers` | number | rabbitmq |  |
| `topics[].dead_letter_queue` | text, optional | sqs |  |
| `topics[].delayed` | number | sqs | sent with a delay that has not passed yet |
| `topics[].durable` | yes or no | rabbitmq |  |
| `topics[].fifo` | yes or no | sqs |  |
| `topics[].first_seq` | number | nats |  |
| `topics[].in_flight` | number | sqs | received by a consumer, not yet deleted (hidden for their visibility timeout) |
| `topics[].internal` | yes or no, optional | kafka |  |
| `topics[].last_seq` | number | nats |  |
| `topics[].max_receive_count` | number, optional | sqs | receives before a message goes to the dead-letter queue |
| `topics[].message_retention` | text, optional | pubsub | how long the topic itself keeps messages (for seek); "": it does not |
| `topics[].messages` | number | every engine | kafka: end minus start offset, an upper bound on compacted topics |
| `topics[].name` | text | every engine | the name |
| `topics[].num_replicas` | number | nats |  |
| `topics[].partitions` | number | kafka |  |
| `topics[].ready` | number | rabbitmq | waiting for a consumer |
| `topics[].replicas` | number | kafka |  |
| `topics[].retention` | text | nats | limits, interest or workqueue |
| `topics[].sealed` | yes or no, optional | nats |  |
| `topics[].state` | text, optional | rabbitmq | running, idle, flow, down ... |
| `topics[].storage` | text | nats | file or memory |
| `topics[].subjects` | list | nats |  |
| `topics[].subscription_count` | number | pubsub |  |
| `topics[].type` | text | rabbitmq | classic, quorum or stream |
| `topics[].unacked` | number | rabbitmq | given to a consumer, not yet acknowledged |
| `truncated` | yes or no, optional | every engine | there are more than --limit |

### `komando queue KIND topic show CONN TOPIC`

| Field | Type | For | Meaning |
|---|---|---|---|
| `ack_deadline_seconds` | number | pubsub | how long a pulled message stays hidden before it is given out again |
| `allowed_regions` | list, optional | pubsub |  |
| `arguments` | object, optional | rabbitmq |  |
| `arn` | text | sqs |  |
| `attributes` | object, optional | sqs | the other settings, as SQS names them |
| `auto_delete` | yes or no, optional | rabbitmq |  |
| `backlog_retention` | text | pubsub | how long a message nobody acknowledged is kept |
| `bytes` | number | nats | size in bytes |
| `cluster` | object, optional | nats |  |
| `cluster.leader` | text, optional | nats |  |
| `cluster.name` | text, optional | nats | the name |
| `cluster.replicas` | list, optional | nats |  |
| `cluster.replicas[].current` | yes or no | nats | caught up with the leader |
| `cluster.replicas[].lag` | number | nats | operations behind the leader |
| `cluster.replicas[].name` | text | nats | the name |
| `cluster.replicas[].offline` | yes or no, optional | nats |  |
| `config` | object | kafka | settings that differ from the broker's defaults |
| `conn` | text | every engine | the conn's name |
| `consumer_count` | number | nats |  |
| `consumer_details` | list, optional | rabbitmq |  |
| `consumer_details[].ack_required` | yes or no | rabbitmq |  |
| `consumer_details[].active` | yes or no | rabbitmq |  |
| `consumer_details[].connection` | text, optional | rabbitmq | the client's address or connection name |
| `consumer_details[].prefetch` | number | rabbitmq |  |
| `consumer_details[].tag` | text | rabbitmq |  |
| `consumer_details[].user` | text, optional | rabbitmq |  |
| `consumer_info` | list | nats |  |
| `consumer_info[].ack_floor_seq` | number | nats | every message up to here is acknowledged |
| `consumer_info[].ack_pending` | number | nats |  |
| `consumer_info[].ack_policy` | text | nats | explicit, all or none |
| `consumer_info[].consumer` | text, optional | nats | describe: its name (groups and lag say it as "name") |
| `consumer_info[].delivered_seq` | number | nats | the last stream sequence it was given |
| `consumer_info[].durable` | yes or no | nats |  |
| `consumer_info[].filter_subjects` | list, optional | nats |  |
| `consumer_info[].kind` | text | nats | pull or push |
| `consumer_info[].last_active` | text, optional | nats |  |
| `consumer_info[].paused` | yes or no, optional | nats |  |
| `consumer_info[].pending` | number | nats |  |
| `consumer_info[].redelivered` | number | nats |  |
| `consumer_info[].stream` | text | nats |  |
| `consumer_info[].waiting` | number | nats | pull requests waiting for messages |
| `consumers` | number | rabbitmq |  |
| `content_dedup` | yes or no | sqs | fifo: the body's hash is the deduplication ID |
| `created` | text | nats |  |
| `created_at` | text, optional | sqs |  |
| `dead_letter_queue` | text, optional | sqs |  |
| `dead_letter_sources` | list | sqs | queues whose dead-letter queue this is |
| `dead_letter_topic` | text, optional | pubsub |  |
| `delay_seconds` | number | sqs |  |
| `delayed` | number | sqs | sent with a delay that has not passed yet |
| `delivery` | text | pubsub | pull, push, bigquery or cloud-storage |
| `deny_delete` | yes or no, optional | nats |  |
| `deny_purge` | yes or no, optional | nats |  |
| `description` | text, optional | nats |  |
| `detached` | yes or no, optional | pubsub |  |
| `discard` | text | nats | old or new: what goes when a limit is reached |
| `durable` | yes or no, optional | rabbitmq |  |
| `encryption` | text | sqs | none, sqs-managed or kms:KEY |
| `exactly_once` | yes or no | pubsub |  |
| `exclusive` | yes or no, optional | rabbitmq |  |
| `fifo` | yes or no | sqs |  |
| `filter` | text, optional | pubsub |  |
| `first_seq` | number | nats |  |
| `first_time` | text, optional | nats |  |
| `full_name` | text | pubsub | projects/P/topics/T or projects/P/subscriptions/S |
| `groups` | list | kafka |  |
| `groups[].group` | text | kafka |  |
| `groups[].lag` | number | kafka |  |
| `groups[].state` | text | kafka |  |
| `id` | text, optional | kafka |  |
| `in_flight` | number | sqs | received by a consumer, not yet deleted (hidden for their visibility timeout) |
| `internal` | yes or no, optional | kafka |  |
| `kms_key_name` | text, optional | pubsub |  |
| `labels` | object, optional | pubsub |  |
| `last_seq` | number | nats |  |
| `last_time` | text, optional | nats |  |
| `limits` | object | nats |  |
| `limits.duplicate_window` | text, optional | nats |  |
| `limits.max_age` | text | nats | a duration, "0s" for no limit |
| `limits.max_bytes` | number | nats |  |
| `limits.max_consumers` | number | nats |  |
| `limits.max_msg_size` | number | nats |  |
| `limits.max_msgs` | number | nats |  |
| `limits.max_msgs_per_subject` | number | nats |  |
| `management` | yes or no | rabbitmq |  |
| `max_delivery_attempts` | number, optional | pubsub | deliveries before a message goes to the dead-letter topic |
| `max_message_size` | number | sqs | bytes |
| `max_receive_count` | number, optional | sqs | receives before a message goes to the dead-letter queue |
| `message_retention` | text, optional | pubsub | topic: how long it keeps messages itself |
| `messages` | number | every engine | the number of messages, or the messages read |
| `mirror` | text, optional | nats |  |
| `modified_at` | text, optional | sqs |  |
| `name` | text | every engine | the name |
| `node` | text, optional | rabbitmq |  |
| `num_deleted` | number | nats | holes between first_seq and last_seq |
| `num_replicas` | number | nats |  |
| `num_subjects` | number | nats |  |
| `ordering` | yes or no | pubsub | messages with the same ordering key arrive in order |
| `partitions` | list | kafka |  |
| `partitions[].end_offset` | number | kafka |  |
| `partitions[].error` | text, optional | kafka |  |
| `partitions[].id` | number | kafka |  |
| `partitions[].in_sync` | list | kafka |  |
| `partitions[].leader` | number | kafka | -1: no leader (offline) |
| `partitions[].messages` | number | kafka | the number of messages, or the messages read |
| `partitions[].replicas` | list | kafka |  |
| `partitions[].start_offset` | number | kafka |  |
| `policy` | text, optional | rabbitmq |  |
| `push_endpoint` | text, optional | pubsub |  |
| `ready` | number | rabbitmq |  |
| `receive_wait` | number | sqs | seconds a receive waits for messages (long polling) |
| `replicas` | number | kafka |  |
| `resource` | text | pubsub | topic or subscription |
| `retain_acked` | yes or no | pubsub | acknowledged messages are kept too (for seek) |
| `retention` | text | nats | limits, interest or workqueue |
| `retention_seconds` | number | sqs | how long SQS keeps a message |
| `schema` | text, optional | pubsub |  |
| `sealed` | yes or no, optional | nats |  |
| `sources` | list, optional | nats |  |
| `state` | text, optional | rabbitmq |  |
| `storage` | text | nats | file or memory |
| `subjects` | list | nats |  |
| `subscription` | text | pubsub | its short name |
| `subscription_info` | list, optional | pubsub | topic: its subscriptions |
| `subscription_info[].ack_deadline_seconds` | number | pubsub | how long a pulled message stays hidden before it is given out again |
| `subscription_info[].backlog_retention` | text | pubsub | how long a message nobody acknowledged is kept |
| `subscription_info[].dead_letter_topic` | text, optional | pubsub |  |
| `subscription_info[].delivery` | text | pubsub | pull, push, bigquery or cloud-storage |
| `subscription_info[].detached` | yes or no, optional | pubsub |  |
| `subscription_info[].exactly_once` | yes or no | pubsub |  |
| `subscription_info[].filter` | text, optional | pubsub |  |
| `subscription_info[].max_delivery_attempts` | number, optional | pubsub | deliveries before a message goes to the dead-letter topic |
| `subscription_info[].ordering` | yes or no | pubsub | messages with the same ordering key arrive in order |
| `subscription_info[].push_endpoint` | text, optional | pubsub |  |
| `subscription_info[].retain_acked` | yes or no | pubsub | acknowledged messages are kept too (for seek) |
| `subscription_info[].subscription` | text | pubsub | its short name |
| `subscription_info[].subscription_state` | text, optional | pubsub | active, or resource_error when it cannot deliver |
| `subscription_info[].topic` | text | pubsub | the topic it gets messages from; _deleted-topic_ when that is gone |
| `subscription_state` | text, optional | pubsub | active, or resource_error when it cannot deliver |
| `tags` | object, optional | sqs |  |
| `topic` | text | pubsub | the topic it gets messages from; _deleted-topic_ when that is gone |
| `type` | text, optional | rabbitmq |  |
| `unacked` | number, optional | rabbitmq |  |
| `url` | text | sqs |  |
| `vhost` | text | rabbitmq |  |
| `visibility_timeout` | number | sqs | seconds a received message stays hidden |

### `komando queue KIND message list CONN TOPIC`

| Field | Type | For | Meaning |
|---|---|---|---|
| `conn` | text | every engine | the conn's name |
| `count` | number | every engine | how many items the list holds |
| `delivery_limit` | number, optional | every engine | rabbitmq quorum queues: after this many deliveries the queue drops (or dead-letters) a message, and every peek counts as one; sqs: the receives after which a message goes to the dead-letter queue; pubsub: the deliveries after which it goes to the dead-letter topic |
| `from` | text | every engine | newest / oldest (kafka, nats) / front (rabbitmq) / sample (sqs) / pulled (pubsub) |
| `messages` | list | every engine | the number of messages, or the messages read |
| `messages[].deduplication_id` | text, optional | sqs | fifo |
| `messages[].deliveries` | number, optional | rabbitmq | quorum queues: times handed out and given back, this peek included |
| `messages[].delivery_attempt` | number, optional | pubsub | only with a dead-letter topic: deliveries so far, this peek included |
| `messages[].encoding` | text, optional | every engine | base64 when the value is not UTF-8 text |
| `messages[].exchange` | text | rabbitmq | "" is the default exchange |
| `messages[].first_received_at` | text, optional | sqs |  |
| `messages[].headers` | object, optional | every engine |  |
| `messages[].id` | text | pubsub |  |
| `messages[].key` | text | kafka | null: no key |
| `messages[].message_group_id` | text, optional | sqs | fifo |
| `messages[].message_id` | text | sqs |  |
| `messages[].offset` | number | kafka |  |
| `messages[].ordering_key` | text, optional | pubsub |  |
| `messages[].partition` | number | kafka |  |
| `messages[].properties` | object, optional | rabbitmq | content_type, message_id, timestamp ... |
| `messages[].publish_time` | text, optional | pubsub |  |
| `messages[].receive_count` | number | sqs | times received, this peek included |
| `messages[].redelivered` | yes or no | rabbitmq | it had been delivered before this peek |
| `messages[].routing_key` | text | rabbitmq |  |
| `messages[].sent_at` | text, optional | sqs |  |
| `messages[].sequence` | number | nats |  |
| `messages[].sequence_number` | text, optional | sqs | fifo |
| `messages[].size` | number | every engine | the value's size in bytes |
| `messages[].subject` | text | nats |  |
| `messages[].time` | text | nats |  |
| `messages[].timestamp` | text | kafka |  |
| `messages[].value` | text | every engine |  |
| `messages[].value_truncated` | yes or no, optional | every engine |  |
| `more` | yes or no | every engine | the topic holds more than these |
| `partial` | yes or no, optional | every engine |  |
| `queue` | text, optional | every engine | rabbitmq, sqs |
| `requeued` | yes or no, optional | every engine | rabbitmq: the messages went back to the queue, marked redelivered; pubsub: given back unacknowledged |
| `stream` | text, optional | every engine | nats |
| `subscription` | text, optional | every engine | pubsub: messages are read from a subscription |
| `topic` | text, optional | every engine | kafka |

### `komando queue KIND consumer list CONN`

| Field | Type | For | Meaning |
|---|---|---|---|
| `conn` | text | every engine | the conn's name |
| `count` | number | every engine | how many items the list holds |
| `groups` | list | every engine |  |
| `groups[].ack_deadline_seconds` | number | pubsub | how long a pulled message stays hidden before it is given out again |
| `groups[].ack_floor_seq` | number | nats | every message up to here is acknowledged |
| `groups[].ack_pending` | number | nats |  |
| `groups[].ack_policy` | text | nats | explicit, all or none |
| `groups[].backlog_retention` | text | pubsub | how long a message nobody acknowledged is kept |
| `groups[].consumer` | text, optional | nats | describe: its name (groups and lag say it as "name") |
| `groups[].dead_letter_topic` | text, optional | pubsub |  |
| `groups[].delivered_seq` | number | nats | the last stream sequence it was given |
| `groups[].delivery` | text | pubsub | pull, push, bigquery or cloud-storage |
| `groups[].detached` | yes or no, optional | pubsub |  |
| `groups[].durable` | yes or no | nats |  |
| `groups[].error` | text, optional | every engine |  |
| `groups[].exactly_once` | yes or no | pubsub |  |
| `groups[].filter` | text, optional | pubsub |  |
| `groups[].filter_subjects` | list, optional | nats |  |
| `groups[].kind` | text | nats | pull or push |
| `groups[].lag` | number | every engine |  |
| `groups[].last_active` | text, optional | nats |  |
| `groups[].max_delivery_attempts` | number, optional | pubsub | deliveries before a message goes to the dead-letter topic |
| `groups[].members` | number | every engine |  |
| `groups[].name` | text | every engine | the name |
| `groups[].ordering` | yes or no | pubsub | messages with the same ordering key arrive in order |
| `groups[].paused` | yes or no, optional | nats |  |
| `groups[].pending` | number | nats |  |
| `groups[].protocol` | text, optional | every engine | range, roundrobin, cooperative-sticky ... |
| `groups[].push_endpoint` | text, optional | pubsub |  |
| `groups[].redelivered` | number | nats |  |
| `groups[].retain_acked` | yes or no | pubsub | acknowledged messages are kept too (for seek) |
| `groups[].state` | text | every engine |  |
| `groups[].stream` | text | nats |  |
| `groups[].subscription` | text | pubsub | its short name |
| `groups[].subscription_state` | text, optional | pubsub | active, or resource_error when it cannot deliver |
| `groups[].topic` | text | pubsub | the topic it gets messages from; _deleted-topic_ when that is gone |
| `groups[].topics` | list | every engine |  |
| `groups[].waiting` | number | nats | pull requests waiting for messages |

### `komando queue KIND consumer show CONN GROUP`

| Field | Type | For | Meaning |
|---|---|---|---|
| `ack_floor_seq` | number | nats | every message up to here is acknowledged |
| `ack_pending` | number | nats |  |
| `ack_policy` | text | nats | explicit, all or none |
| `conn` | text | every engine | the conn's name |
| `consumer` | text, optional | nats | describe: its name (groups and lag say it as "name") |
| `delivered_seq` | number | nats | the last stream sequence it was given |
| `durable` | yes or no | nats |  |
| `filter_subjects` | list, optional | nats |  |
| `group` | text | every engine |  |
| `kind` | text | nats | pull or push |
| `lag` | number | every engine |  |
| `last_active` | text, optional | nats |  |
| `members` | number | every engine |  |
| `partitions` | list | every engine | nats: none, a stream has no partitions |
| `partitions[].client_host` | text, optional | every engine |  |
| `partitions[].client_id` | text, optional | every engine |  |
| `partitions[].committed` | number | every engine | -1: nothing committed yet |
| `partitions[].end_offset` | number | every engine |  |
| `partitions[].error` | text, optional | every engine |  |
| `partitions[].lag` | number | every engine | -1 when it cannot be worked out (see error) |
| `partitions[].member` | text, optional | every engine |  |
| `partitions[].partition` | number | every engine |  |
| `partitions[].topic` | text | every engine | the topic, queue or stream |
| `paused` | yes or no, optional | nats |  |
| `pending` | number | nats |  |
| `redelivered` | number | nats |  |
| `state` | text | every engine |  |
| `stream` | text | nats |  |
| `waiting` | number | nats | pull requests waiting for messages |

### `komando queue KIND message create CONN TOPIC`

| Field | Type | For | Meaning |
|---|---|---|---|
| `conn` | text | every engine | the conn's name |
| `dry_run` | yes or no, optional | every engine | true on a dry run: nothing was sent or changed |
| `duplicate` | yes or no, optional | nats |  |
| `id` | text | pubsub | null on a dry run |
| `message_group_id` | text, optional | sqs |  |
| `message_id` | text | sqs | null on a dry run |
| `offset` | number | kafka | null on a dry run |
| `ordering_key` | text, optional | pubsub |  |
| `partition` | number | kafka | null on a dry run without --partition: chosen when sent |
| `queue` | text, optional | every engine | rabbitmq, sqs |
| `sequence` | number | nats | null on a dry run |
| `sequence_number` | text, optional | sqs | fifo |
| `size` | number | every engine |  |
| `stream` | text | nats |  |
| `subject` | text | nats |  |
| `timestamp` | text, optional | kafka |  |
| `topic` | text, optional | every engine | kafka |

### `komando queue KIND topic create CONN TOPIC`

| Field | Type | For | Meaning |
|---|---|---|---|
| `arguments` | object, optional | rabbitmq |  |
| `attributes` | object, optional | sqs |  |
| `config` | object | kafka |  |
| `conn` | text | every engine | the conn's name |
| `discard` | text | nats |  |
| `dry_run` | yes or no, optional | every engine | true on a dry run: nothing was sent or changed |
| `durable` | yes or no | rabbitmq |  |
| `fifo` | yes or no | sqs |  |
| `full_name` | text | pubsub |  |
| `limits` | object | nats |  |
| `limits.duplicate_window` | text, optional | nats |  |
| `limits.max_age` | text | nats | a duration, "0s" for no limit |
| `limits.max_bytes` | number | nats |  |
| `limits.max_consumers` | number | nats |  |
| `limits.max_msg_size` | number | nats |  |
| `limits.max_msgs` | number | nats |  |
| `limits.max_msgs_per_subject` | number | nats |  |
| `num_replicas` | number | nats |  |
| `of_topic` | text, optional | pubsub | a subscription: its topic |
| `partitions` | number | kafka |  |
| `queue` | text, optional | every engine | rabbitmq, sqs |
| `replicas` | number | kafka |  |
| `retention` | text | nats |  |
| `settings` | object, optional | pubsub |  |
| `storage` | text | nats |  |
| `stream` | text | nats |  |
| `subjects` | list | nats |  |
| `subscription` | text, optional | every engine | pubsub |
| `topic` | text, optional | every engine | kafka |
| `type` | text, optional | rabbitmq | "": the vhost's default type |
| `url` | text, optional | sqs | empty on a dry run |
| `vhost` | text | rabbitmq |  |

### `komando queue KIND topic delete CONN TOPIC...`

| Field | Type | For | Meaning |
|---|---|---|---|
| `conn` | text | every engine | the conn's name |
| `dry_run` | yes or no, optional | every engine | true on a dry run: nothing was sent or changed |
| `topics` | list | every engine |  |
| `topics[].consumers` | number, optional | every engine |  |
| `topics[].exists` | yes or no | every engine |  |
| `topics[].messages` | number | every engine | how many it held; -1: not known (pubsub) |
| `topics[].queue` | text, optional | every engine | rabbitmq, sqs |
| `topics[].stream` | text, optional | every engine | nats |
| `topics[].subscription` | text, optional | every engine | pubsub: a subscription (a topic is in Topic) |
| `topics[].topic` | text, optional | every engine | kafka |

### `komando queue KIND message delete CONN TOPIC`

| Field | Type | For | Meaning |
|---|---|---|---|
| `conn` | text | every engine | the conn's name |
| `dry_run` | yes or no, optional | every engine | true on a dry run: nothing was sent or changed |
| `in_flight` | number, optional | every engine | sqs: received and not yet deleted; purge deletes these too |
| `messages` | number | every engine | -1: not known (pubsub) |
| `partitions` | number, optional | every engine | kafka |
| `queue` | text, optional | every engine | rabbitmq, sqs |
| `stream` | text, optional | every engine | nats |
| `subscription` | text, optional | every engine | pubsub: the subscription emptied |
| `topic` | text, optional | every engine | kafka |

### `komando database KIND backup CONN, and database KIND restore CONN`

| Field | Type | For | Meaning |
|---|---|---|---|
| `bytes` | number | every engine | size in bytes |
| `conn` | text | every engine | the conn's name |
| `dry_run` | yes or no, optional | every engine | true on a dry run: nothing was sent or changed |
| `file` | text | every engine |  |
| `low_priority` | yes or no, optional | every engine | the tool runs under nice and ionice |
| `runs_on` | text | every engine | "local", or the server that runs the tool |
| `tool` | list, optional | every engine |  |

<!-- answers:end -->
