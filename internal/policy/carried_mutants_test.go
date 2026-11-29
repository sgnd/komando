package policy

import (
	"regexp"
	"slices"
	"testing"
)

// The tests in this file kill mutants that mutation testing (make mutation,
// docs/design/mutation-testing.md) found alive in carried.go: code that
// decides a rule and that no test noticed changing.

// runSteady is runCarried, and a command may not crash the check either: a
// check that panics is turned into a check-failed hit, which a table that only
// looks for the carried rules would take for "nothing found".
func runSteady(t *testing.T, cases []carriedCase) {
	t.Helper()
	runCarried(t, cases)
	for _, c := range cases {
		if slices.Contains(hitIDs(c.cmd), checkFailedID) {
			t.Errorf("%q (%s): the check failed on it", c.cmd, c.name)
		}
	}
}

// find only counts -exec and its kin; a word that looks like a delete is no exec.
func TestRuleRmFilesFindWordIsNoExec(t *testing.T) {
	runSteady(t, []carriedCase{
		{"rm as a plain find word", "find /srv rm /srv/x", ""},
		{"-execdir rm still stops", "find /srv -type f -execdir rm {} ;", "rm-files"},
		{"-ok rm still stops", "find /srv -ok rm {} ;", "rm-files"},
	})
}

// A package manager's install is not a removal, whatever it installs; only
// the verb (or a trailing - on apt) removes.
func TestRulePackagesOnlyRemovalsStop(t *testing.T) {
	runSteady(t, []carriedCase{
		{"apt install essential", "apt-get install sudo", ""},
		{"apt install with a plain name", "apt install openssh-server", ""},
		{"apt trailing minus", "apt install nginx sudo-", "pkg-remove-essential"},
		{"dnf install", "dnf install sudo", ""},
		{"dnf erase", "dnf erase sudo", "pkg-remove-essential"},
		{"yum rm", "yum rm sudo", "pkg-remove-essential"},
		{"apk add", "apk add sudo", ""},
		{"apk del", "apk del sudo", "pkg-remove-essential"},
		{"zypper install", "zypper install sudo", ""},
		{"zypper remove", "zypper remove sudo", "pkg-remove-essential"},
		{"zypper rm", "zypper rm sudo", "pkg-remove-essential"},
		{"dpkg install", "dpkg -i sudo", ""},
		{"dpkg list", "dpkg -l sudo", ""},
		{"dpkg remove", "dpkg -r sudo", "pkg-remove-essential"},
		{"dpkg purge long", "dpkg --purge sudo", "pkg-remove-essential"},
		{"rpm erase short", "rpm -e sudo", "pkg-remove-essential"},
		{"rpm erase long", "rpm --erase sudo", "pkg-remove-essential"},
		{"rpm query", "rpm -q sudo", ""},
		{"rpm install", "rpm -ivh sudo", ""},
		{"pacman remove short", "pacman -Rs sudo", "pkg-remove-essential"},
		{"pacman remove long", "pacman --remove sudo", "pkg-remove-essential"},
		{"pacman sync", "pacman -S sudo", ""},
		{"an option value is not the verb", "apt-get -o APT::Get::Assume-Yes=true remove sudo", "pkg-remove-essential"},
		{"a config option value is not the verb", "apt-get -c /etc/apt/x.conf purge openssh-server", "pkg-remove-essential"},
	})
}

// A name that is only a piece of an essential package name is not essential.
func TestEssentialPackageNeedsTheWholeName(t *testing.T) {
	for _, n := range []string{"as", "ibc", "lib", "nginx", "openssh-client-extra"} {
		if EssentialPackage(n) {
			t.Errorf("EssentialPackage(%q) = true, want false", n)
		}
	}
	for _, n := range []string{"ssh*", "openssh.server", "sudo", "SUDO", "systemd/bookworm", "libc6:amd64"} {
		if !EssentialPackage(n) {
			t.Errorf("EssentialPackage(%q) = false, want true", n)
		}
	}
}

// The pattern the server scripts grep with is the one the rule uses.
func TestEssentialPackagePatternIsTheRuleWords(t *testing.T) {
	re, err := regexp.Compile(EssentialPackagePattern())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range essentialSamples {
		if !re.MatchString(n) {
			t.Errorf("pattern %q does not match %q", EssentialPackagePattern(), n)
		}
	}
	if re.MatchString("nginx") {
		t.Error("pattern matches nginx")
	}
}

// A client that is given its commands is no shell; one that waits for them is.
func TestRuleContainerShellDatabaseClients(t *testing.T) {
	runSteady(t, []carriedCase{
		{"redis-cli bare", "docker exec web redis-cli", "container-shell"},
		{"redis-cli with host and port only", "docker exec web redis-cli -h db -p 6379", "container-shell"},
		{"redis-cli with a command", "docker exec web redis-cli -h db GET key", ""},
		{"sqlite3 bare database", "docker exec web sqlite3 app.db", "container-shell"},
		{"sqlite3 with sql", "docker exec web sqlite3 app.db 'select 1'", ""},
		{"clickhouse-client bare", "docker exec web clickhouse-client", "container-shell"},
		{"clickhouse-client with a query", "docker exec web clickhouse-client -q 'select 1'", ""},
	})
}

// kubectl scale stops only for a count of zero; other kubectl verbs never do.
func TestRuleKubectlScaleZeroOnlyScale(t *testing.T) {
	runSteady(t, []carriedCase{
		{"scale without a count", "kubectl scale deploy web", ""},
		{"another verb with the option", "kubectl rollout restart deploy/web --replicas 0", ""},
		{"scale to zero", "kubectl scale deploy web --replicas=0", "kubectl-scale-zero"},
	})
}

// An account tool komando does not read never locks; a letter that takes no
// value does not swallow the letters after it.
func TestRuleAccountLockOptionReading(t *testing.T) {
	runSteady(t, []carriedCase{
		{"a tool it does not read", "useradd -L alice", ""},
		{"a plain letter before the lock letter", "passwd -dl alice", "account-lock"},
		{"lock after a value letter", "usermod -s /sbin/nologin alice", "account-lock"},
		{"usermod without a lock", "usermod -aG docker alice", ""},
		{"usermod clears an expiry", "usermod -e -1 alice", ""},
		{"passwd of a user", "passwd alice", ""},
		{"chage list", "chage -l alice", ""},
		{"chsh to a real shell", "chsh -s /bin/bash alice", ""},
	})
}
