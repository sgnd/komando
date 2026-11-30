package cli

import (
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/policy"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// Recorded on Ubuntu 22.04 (ubuntu:jammy-20230425 after apt-get update),
// cut to a few packages.
const aptSecList = `#komando:pm
apt
#komando:index-age
2557
#komando:before
pending=61
security=3
#komando:security
apt/jammy-security 2.4.15ubuntu0.1 arm64 [upgradable from: 2.4.9]
bash/jammy-updates,jammy-security 5.1-6ubuntu1.1 arm64 [upgradable from: 5.1-6ubuntu1]
libc6/jammy-updates,jammy-security 2.35-0ubuntu3.15 arm64 [upgradable from: 2.35-0ubuntu3.1]
#komando:removes

`

func TestPkgSecAptList(t *testing.T) {
	r := pkgSecParse("web1", &sshx.RunResult{Stdout: aptSecList}, false)
	if !r.OK || r.PackageManager != "apt" || r.Count != 3 || r.Security[1].Name != "bash" || r.Security[1].From != "5.1-6ubuntu1" || r.Security[1].Version != "5.1-6ubuntu1.1" {
		t.Fatalf("row: %+v", r)
	}
	if r.State == nil || r.State.PendingUpdates != 61 || r.State.PendingSecurity != 3 || r.State.ContainersRunning != nil {
		t.Errorf("state: %+v", r.State)
	}
	if r.IndexAge != "42m" || len(r.Warnings) != 0 {
		t.Errorf("index age %q, warnings %v", r.IndexAge, r.Warnings)
	}
	stale := strings.Replace(aptSecList, "2557", "200000", 1)
	if r := pkgSecParse("web1", &sshx.RunResult{Stdout: stale}, false); len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "pkg-security-refresh") {
		t.Errorf("stale index: %v", r.Warnings)
	}
	withRm := strings.Replace(aptSecList, "#komando:removes\n", "#komando:removes\nopenssh-server\n", 1)
	if r := pkgSecParse("web1", &sshx.RunResult{Stdout: withRm}, false); len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "openssh-server") {
		t.Errorf("essential removal: %v", r.Warnings)
	}
}

func TestPkgSecFailures(t *testing.T) {
	if r := pkgSecParse("web1", &sshx.RunResult{Stdout: "#komando:unsupported\nnone\n"}, false); r.unsupported != "none" {
		t.Errorf("unsupported: %+v", r)
	}
	if r := pkgSecParse("web1", &sshx.RunResult{ExitCode: 1, Stderr: "sudo: a password is required"}, false); r.Error == nil || r.Error.Code != "PKG_FAILED" {
		t.Errorf("no output: %+v", r.Error)
	}
	if r := pkgSecParse("web1", &sshx.RunResult{TimedOut: true}, false); r.Error == nil || r.Error.Code != "TIMEOUT" {
		t.Errorf("timeout before it started: %+v", r.Error)
	}
}

func TestPkgSecDnf(t *testing.T) {
	s := `#komando:pm
dnf
#komando:before
pending=4
security=2
svc=sshd.service
reboot=yes
#komando:security
openssl-libs.x86_64          1:3.0.7-18.el9_2          baseos
curl.x86_64                  7.76.1-26.el9_3.2         baseos
`
	r := pkgSecParse("rh1", &sshx.RunResult{Stdout: s}, false)
	if !r.OK || r.Count != 2 || r.Security[0].Name != "openssl-libs" || !r.RebootRequired || r.IndexAge != "" {
		t.Fatalf("row: %+v", r)
	}
}

func TestPkgSecSnapshotNeedrestart(t *testing.T) {
	s := parseSnapshot("containers=0\nksta=3\nsvc=docker.service\nsvc=docker.service\nsvc=cron.service\nnoise\n")
	if s.ContainersRunning == nil || *s.ContainersRunning != 0 || !s.RebootRequired || s.RebootPackages[0] != "kernel" || len(s.NeedRestart) != 2 {
		t.Errorf("snapshot: %+v", s)
	}
	if s := parseSnapshot("ksta=1\n"); s.RebootRequired || s.FailedUnits == nil || s.NeedRestart == nil {
		t.Errorf("current kernel: %+v", s)
	}
}

// The script only lists: nothing in it installs, removes or restarts, and
// nothing in it trips komando's own destructive-command rules.
func TestPkgSecScript(t *testing.T) {
	s := pkgSecScript(true)
	if !strings.HasPrefix(s, "REFRESH=1\n") || !strings.HasPrefix(pkgSecScript(false), "REFRESH=0\n") {
		t.Error("the refresh setting is in front of the script")
	}
	for _, not := range []string{"ACTION", "GUARD", "ESSENTIAL", "setsid", "nohup", "unattended-upgrade", "--only-upgrade", "rmdir", "mktemp"} {
		if strings.Contains(s, not) {
			t.Errorf("the list script holds %q", not)
		}
	}
	if hits := policy.CheckScript(s, nil); len(hits) != 0 {
		t.Errorf("policy hits: %+v", hits)
	}
}

// Refreshing rewrites the server's package index as root, which is a
// change: on a protected server pkg-security-refresh needs a yes, and
// pkg-security only lists.
func TestPkgRefreshIsAChange(t *testing.T) {
	setCallerEnv(t, "CLAUDECODE", "1")
	startReplayServerWith(t, nil, replayStep{}, replayStep{})
	withSnippets(t, registered()...)
	if err := store.Update(store.Save(), func(st *store.State) error { st.Hosts["dev"].Protected = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, e := snippetData(t, "pkg-security-refresh", "dev"); e == nil || e.Code != "PROTECTED_TARGET" {
		t.Errorf("pkg-security-refresh on a protected server: %+v, want PROTECTED_TARGET", e)
	}
	for _, name := range []string{"pkg-security", "pkg-upgradable"} {
		if _, e := snippetData(t, name, "dev"); e != nil && e.Code == "PROTECTED_TARGET" {
			t.Errorf("%s only lists: %+v", name, e)
		}
	}
}

// recorded from alpine:3.20 (trimmed)
const apkSecList = `#komando:pm
apk
#komando:notices
no
#komando:before
pending=3
security=0
#komando:security
#komando:unclassified
apk-tools-2.14.13-r0 x86_64 {apk-tools} (GPL-2.0-only) [upgradable from: apk-tools-2.14.4-r1]
musl-1.2.5-r4 x86_64 {musl} (MIT) [upgradable from: musl-1.2.5-r3]
ca-certificates-bundle-20261020-r0 x86_64 {ca-certificates} (MPL-2.0 AND MIT) [upgradable from: ca-certificates-bundle-20260413-r0]
`

// Where the repositories keep no security notices, pkg-security says so
// and lists every pending update instead of an empty list.
func TestPkgSecNoNotices(t *testing.T) {
	r := pkgSecParse("a1", &sshx.RunResult{Stdout: apkSecList}, false)
	if !r.OK || r.SecurityNotices || r.Count != 0 || len(r.Unclassified) != 3 || r.Unclassified[1].Name != "musl" || r.Unclassified[1].From != "1.2.5-r3" {
		t.Fatalf("%+v", r)
	}
	if len(r.Warnings) == 0 || !strings.Contains(r.Warnings[0], "all 3 pending updates") {
		t.Errorf("warnings %v", r.Warnings)
	}
	dnf := "#komando:pm\ndnf\n#komando:notices\nno\n#komando:before\npending=1\n#komando:security\n#komando:unclassified\nopenssl.x86_64  1:3.0.7-28.el9  baseos\n"
	if r := pkgSecParse("c1", &sshx.RunResult{Stdout: dnf}, false); r.SecurityNotices || len(r.Unclassified) != 1 || r.Unclassified[0].Name != "openssl" {
		t.Errorf("dnf without notices: %+v", r)
	}
	// zypper: security patches by name; pacman: arch-audit's package names
	zy := "#komando:pm\nzypper\n#komando:notices\nyes\n#komando:before\npending=2\n#komando:security\nopenSUSE-SLE-15.6-2026-4101\nopenSUSE-SLE-15.6-2026-4120\n"
	if r := pkgSecParse("s1", &sshx.RunResult{Stdout: zy}, false); !r.SecurityNotices || r.Count != 2 || r.Security[0].Name != "openSUSE-SLE-15.6-2026-4101" || len(r.Warnings) != 0 {
		t.Errorf("zypper: %+v", r)
	}
}
