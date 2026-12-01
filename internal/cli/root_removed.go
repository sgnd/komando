package cli

import "slices"

// removedIDs are the commands the cuts of v0.18.0 and v0.19.0 took out of the
// tree (exec carries their jobs: capability.Replacements). Their entries
// leave cmdKeys and every table keyed by command ID, and the rows of their
// keys leave riskRows, so no table names a command that is gone
// (TestSafetyKeys, TestSafetyTablesPinned). The list goes with the fate
// tables after the release.
var removedIDs = []string{
	"cache.get", "cache.info", "cache.keys", "cache.rm", "cache.set",
	"cert", "cert.check",
	"cluster.apply", "cluster.deploy", "cluster.describe", "cluster.events", "cluster.get",
	"cluster.helm", "cluster.helm.history", "cluster.helm.list", "cluster.helm.status", "cluster.helm.values",
	"cluster.history", "cluster.list", "cluster.logs", "cluster.restart", "cluster.rm", "cluster.rollback",
	"cluster.scale", "cluster.status",
	"db", "db.activity", "db.explain", "db.grant", "db.info", "db.kill", "db.locks", "db.revoke", "db.schema", "db.sizes",
	"db.user", "db.user.list", "db.user.rm", "db.user.show",
	"cron", "cron.list", "cron.rm", "cron.set", "environment", "exit-codes", "facts", "help",
	"fs", "fs.cat", "fs.chmod", "fs.list", "fs.mkdir", "fs.mv", "fs.replace", "fs.restore", "fs.rm", "fs.stat", "fs.write",
	"host.ca", "host.ca.revoke", "host.ssh-command",
	"job", "job.kill", "job.list", "job.logs", "job.rm", "job.start", "job.status", "job.wait",
	"net", "net.check", "net.dns", "net.http", "net.ports", "output", "reboot", "rename", "safety",
	"secret", "secret.check", "secret.cp",
	"svc", "svc.daemon-reload", "svc.disable", "svc.enable", "svc.list", "svc.logs", "svc.reload",
	"svc.restart", "svc.start", "svc.status", "svc.stop",
	"user", "user.add", "user.list", "user.lock", "user.rm", "user.unlock",
	"pkg", "pkg.install", "pkg.installed", "pkg.rm", "pkg.security", "pkg.update", "pkg.upgradable", "pkg.upgrade",
	"recipe", // the noun is snippet now (cut step C8)
	// the conn group: its verbs went with the last type that carries them
	// (moveWhere), kinds moved to each provider's --help and schema (C488)
	"conn", "conn.kinds",
	// the logs command and its docker alias (v0.19.0): the logs and
	// docker-logs snippets read what they read
	"logs", "docker.logs",
	// the docker command and its verbs (v0.19.0): the docker-ps, docker-images,
	// docker-stats, docker-prune-preview and docker-logs snippets read what
	// they read; the rest runs through host ssh exec
	"docker", "docker.compose", "docker.exec", "docker.images", "docker.inspect", "docker.prune",
	"docker.ps", "docker.pull", "docker.raw", "docker.restart", "docker.rm", "docker.start", "docker.stats", "docker.stop",
}

func init() { dropRemoved(removedIDs) }

// keepNounEntries keeps the entries the ID of a noun has in the tables keyed
// by ID through moveType: a noun that shares its ID with the command that
// moved under it (audit) is still a command, and moveType takes the
// entries of the old ID to the leaf. Call the returned func after moveType.
func keepNounEntries(id string) func() {
	tables := idTables()
	got := make([]any, len(tables))
	has := make([]bool, len(tables))
	for i, tb := range tables {
		got[i], has[i] = tb.get(id)
	}
	return func() {
		for i, tb := range tables {
			if has[i] {
				tb.set(id, got[i])
			}
		}
	}
}

// dropRemoved takes ids out of cmdKeys and the tables keyed by ID, and the
// rows of the keys no command has any more out of riskRows.
func dropRemoved(ids []string) {
	keys := map[safetyKey]bool{}
	for _, id := range ids {
		if k, ok := cmdKeys[id]; ok {
			keys[k] = true
		}
		delete(cmdKeys, id)
		for _, tb := range idTables() {
			tb.drop(id)
		}
	}
	for _, k := range cmdKeys {
		delete(keys, k) // a key a live command still has keeps its rows
	}
	riskRows = slices.DeleteFunc(riskRows, func(r riskRow) bool { return keys[r.key] })
}
