package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/policy"
	"github.com/sgnd/komando/internal/snippet"
	"github.com/sgnd/komando/internal/sshx"
)

// The pkg-security snippets list the pending security updates of a server,
// with a look at the server (running containers, failed units, pending
// updates, reboot and service restarts). They only look: installing is done
// with `komando host ssh exec`.

// snapshotShell prints what a server looks like as key=value lines:
// containers=N (only when docker answers), pending=N, security=N and
// hoststate's lines (failed units, reboot, services running old code). It
// needs $PM, the secpkgs function and hoststate's settings; read it with
// parseSnapshot.
const snapshotShell = hostStateShell + `snap() {
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then echo "containers=$(docker ps -q 2>/dev/null | wc -l | tr -d ' ')"; fi
  hoststate
  case $PM in
  apt) echo "pending=$(apt list --upgradable 2>/dev/null | grep -c /)" ;;
  zypper) echo "pending=$(allpkgs | grep -c '^v ')" ;;
  apk) echo "pending=$(allpkgs | grep -c 'upgradable from')" ;;
  pacman) echo "pending=$(allpkgs | grep -c ' -> ')" ;;
  *) echo "pending=$($PM -q $CC check-update 2>/dev/null | awk '/^Obsoleting/{exit} NF == 3 && $1 ~ /\./' | wc -l | tr -d ' ')" ;;
  esac
  echo "security=$(secpkgs | wc -l | tr -d ' ')"
}
`

// pkgSecShell is the whole remote script. $REFRESH (1: refresh the package
// index first) is set in front of it. It always exits 0 once it has started:
// what it found is in its #komando: sections.
const pkgSecShell = `export LC_ALL=C DEBIAN_FRONTEND=noninteractive
unset NEEDRESTART_SUSPEND NEEDRESTART_MODE
if command -v apt-get >/dev/null 2>&1; then PM=apt
elif command -v dnf >/dev/null 2>&1; then PM=dnf
elif command -v yum >/dev/null 2>&1; then PM=yum
elif command -v zypper >/dev/null 2>&1; then PM=zypper
elif command -v apk >/dev/null 2>&1; then PM=apk
elif command -v pacman >/dev/null 2>&1; then PM=pacman
else echo '#komando:unsupported'; echo none; exit 0; fi
echo "# package-manager: $PM" >&2
echo '#komando:pm'; echo $PM
T=""; T20=""; command -v timeout >/dev/null 2>&1 && { T="timeout 60"; T20="timeout 20"; }
S=""; HS_ROOT=""; [ "$(id -u)" = 0 ] && HS_ROOT=1
CC=-C; ZN=--no-refresh; if [ "$REFRESH" = 1 ]; then CC=; ZN=; fi
echo '#komando:os'
` + osShell + `if [ "$REFRESH" = 1 ]; then case $PM in apt) apt-get update -q >&2 ;; zypper) zypper -n -q refresh >&2 ;; apk) apk update -q >&2 ;; pacman) ;; *) $PM -q makecache >&2 ;; esac; fi
case $PM in
apt|zypper) N=yes ;;
dnf|yum) N=no; [ -n "$({ $PM -q $CC updateinfo list --all 2>/dev/null || $PM -q $CC updateinfo list all 2>/dev/null; } | head -n 1)" ] && N=yes ;;
pacman) N=no; command -v arch-audit >/dev/null 2>&1 && N=yes ;;
*) N=no ;;
esac
echo '#komando:notices'; echo $N
if [ $PM = apt ]; then t=$(stat -c %Y /var/lib/apt/lists/*Release 2>/dev/null | sort -n | tail -n 1)
  echo '#komando:index-age'; if [ -n "$t" ]; then echo $(( $(date +%s) - t )); else echo never; fi
elif case $PM in dnf|yum|zypper) true ;; *) false ;; esac; then
  case $PM in zypper) t=$(stat -c %Y ` + zyppRepoMeta + ` 2>/dev/null | sort -n | tail -n 1) ;; *) t=$(stat -c %Y ` + rpmRepoMeta + ` 2>/dev/null | sort -n | tail -n 1) ;; esac
  if [ -n "$t" ]; then echo '#komando:index-age'; echo $(( $(date +%s) - t ))
  elif [ $PM = zypper ] || { [ -n "$CC" ] && $PM -q -C check-update 2>&1 >/dev/null | grep -qiE ` + noCacheWords + `; }; then echo '#komando:index-age'; echo never; fi
fi
secpkgs() { case $PM in
  apt) apt list --upgradable 2>/dev/null | awk -F'[/ ]' '$2 ~ /-security/' ;;
  zypper) zypper -n -q $ZN list-patches --category security 2>/dev/null | awk -F'|' 'NF >= 6 { n = $2; gsub(/^ +| +$/, "", n); if (n != "" && n != "Name") print n }' ;;
  pacman) [ $N = yes ] && arch-audit -u -q 2>/dev/null ;;
  apk) ;;
  *) [ $N = yes ] && $PM -q $CC check-update --security 2>/dev/null | awk '/^Obsoleting/{exit} NF == 3 && $1 ~ /\./' ;;
  esac; }
allpkgs() { case $PM in
  zypper) zypper -n -q $ZN list-updates 2>/dev/null ;;
  apk) apk -u list 2>/dev/null ;;
  pacman) pacman -Qu 2>/dev/null ;;
  *) $PM -q $CC check-update 2>/dev/null | awk '/^Obsoleting/{exit} NF == 3 && $1 ~ /\./' ;;
  esac; }
` + snapshotShell + `B=$(snap)
echo '#komando:before'; printf '%s\n' "$B"
echo '#komando:security'; secpkgs
if [ $N = no ]; then echo '#komando:unclassified'; allpkgs; fi
names=
if [ $PM = apt ]; then
  names=$(secpkgs | cut -d/ -f1 | grep -E '^[a-z0-9][a-z0-9.+-]*$' | tr '\n' ' ')
  gone=
  if [ -n "$names" ]; then gone=$(apt-get -s install --only-upgrade $names 2>/dev/null | awk '$1 == "Remv" {sub(/:.*/, "", $2); print $2}'); fi
  echo '#komando:removes'; printf '%s\n' "$gone"
fi
exit 0`

// pkgSecScript is the script with its setting in front.
func pkgSecScript(refresh bool) string {
	r := "0"
	if refresh {
		r = "1"
	}
	return "REFRESH=" + r + "\n" + pkgSecShell
}

// pkgSecResult is one host's list as the pkg-security snippets give it:
// pkgSecRow's fields before a change, in its order, without host, ok,
// stderr, duration and error, which the snippet's answer carries itself.
type pkgSecResult struct {
	PackageManager  string        `json:"package_manager,omitempty"`
	IndexAge        string        `json:"index_age,omitempty"`
	OSSupport       *osSupport    `json:"os_support,omitempty"`
	Security        []pkgUpgrade  `json:"security_updates"`
	Count           int           `json:"count"`
	SecurityNotices bool          `json:"security_notices"`
	Unclassified    []pkgUpgrade  `json:"unclassified_updates,omitempty"`
	WouldRemove     []string      `json:"would_remove,omitempty"`
	State           *hostSnapshot `json:"state,omitempty"`
	RebootRequired  bool          `json:"reboot_required"`
	Warnings        []string      `json:"warnings,omitempty"`
}

// pkgSecSnippets are the ready-made snippets of pkg security (design 2.1):
// the list at read tier, and with a fresh package index at change tier, as
// today's --refresh is rated. They move with the host commands' package
// (M11).
func pkgSecSnippets() []snippet.Builtin {
	list := func(name, replaces string, tier capability.Tier, refresh bool) snippet.Builtin {
		return snippet.Builtin{
			Name: name, Type: "host", Replaces: replaces, Reader: "UpdatesTab.swift:252,309; KomandoCall+Packages.swift:8-9",
			Tier: tier, Shape: name + "/1", Sudo: true,
			Checks: []string{"TestPkgSecAptList", "TestPkgSecFailures", "TestPkgSecDnf", "TestPkgRefreshIsAChange", "TestSnippetPkgSecurity", "TestSnippetPkgSecurityUnsupported"},
			Text:   map[snippet.Family]string{snippet.Unix: pkgSecScript(refresh)},
			Parse: func(o snippet.Output, _ snippet.Family) (any, error) {
				r := pkgSecParse("", snippetRun(o), refresh) // a list does not read the host
				switch {
				case r.unsupported != "":
					return nil, out.Errf(out.ExitNotFound, "SECURITY_UNSUPPORTED", "komando knows apt, dnf, yum, zypper, apk and pacman; see what the server has with `komando host ssh exec TARGET -- cat /etc/os-release`",
						"no package manager komando knows on %s", "this server (it has "+r.unsupported+")") // the catalog's message
				case r.Error != nil:
					return nil, r.Error
				}
				return pkgSecResult{PackageManager: r.PackageManager, IndexAge: r.IndexAge, OSSupport: r.OSSupport, Security: r.Security, Count: r.Count,
					SecurityNotices: r.SecurityNotices, Unclassified: r.Unclassified, WouldRemove: r.WouldRemove, State: r.State,
					RebootRequired: r.RebootRequired, Warnings: r.Warnings}, nil
			},
		}
	}
	return []snippet.Builtin{
		list("pkg-security", "pkg security", capability.Read, false),
		list("pkg-security-refresh", "pkg security --refresh", capability.Change, true),
	}
}

// hostSnapshot is what a server looked like at one moment.
type hostSnapshot struct {
	ContainersRunning *int     `json:"containers_running"` // null: no docker, or no access to it
	FailedUnits       []string `json:"failed_units"`
	PendingUpdates    int      `json:"pending_updates"`
	PendingSecurity   int      `json:"pending_security"`
	RebootRequired    bool     `json:"reboot_required"`
	RebootPackages    []string `json:"reboot_packages,omitempty"`
	NeedRestart       []string `json:"services_need_restart"`
}

// parseSnapshot reads snapshotShell's key=value lines.
func parseSnapshot(s string) hostSnapshot {
	snap := hostSnapshot{}
	var hs hostState
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if hs.line(k, v) {
			continue
		}
		switch k {
		case "containers":
			if n, err := strconv.Atoi(v); err == nil {
				snap.ContainersRunning = &n
			}
		case "pending":
			snap.PendingUpdates, _ = strconv.Atoi(v)
		case "security":
			snap.PendingSecurity, _ = strconv.Atoi(v)
		}
	}
	snap.FailedUnits = nonNil(hs.Failed)
	snap.RebootRequired = hs.Reboot != nil && *hs.Reboot
	snap.RebootPackages = hs.RebootPackages
	snap.NeedRestart = nonNil(hs.NeedRestart)
	return snap
}

type pkgSecRow struct {
	Host           string       `json:"host"`
	OK             bool         `json:"ok"`
	PackageManager string       `json:"package_manager,omitempty"`
	IndexAge       string       `json:"index_age,omitempty"`
	OSSupport      *osSupport   `json:"os_support,omitempty"`
	Security       []pkgUpgrade `json:"security_updates"`
	Count          int          `json:"count"`
	// SecurityNotices is false where the repositories say nothing about
	// which update fixes what (apk, pacman without arch-audit, dnf/yum
	// repositories without updateinfo): Unclassified then lists every
	// pending update
	SecurityNotices bool          `json:"security_notices"`
	Unclassified    []pkgUpgrade  `json:"unclassified_updates,omitempty"`
	WouldRemove     []string      `json:"would_remove,omitempty"`
	State           *hostSnapshot `json:"state,omitempty"`
	RebootRequired  bool          `json:"reboot_required"`
	Warnings        []string      `json:"warnings,omitempty"`
	Stderr          string        `json:"stderr,omitempty"`
	DurationMS      int64         `json:"duration_ms,omitempty"`
	Error           *out.Error    `json:"error,omitempty"`
	unsupported     string        // the package manager komando does not pick security updates on
}

// pkgSecLists fills in what the script found before any change: the
// package manager, the OS's support, the security updates, what they would
// remove and how old the package index is.
func pkgSecLists(r *pkgSecRow, sec map[string]string, refreshed bool) {
	r.PackageManager = strings.TrimSpace(sec["pm"])
	if o, ok := sec["os"]; ok {
		sup, w := pkgSecSupport(o, time.Now())
		r.OSSupport = &sup
		if w != "" {
			r.Warnings = append(r.Warnings, w)
		}
	}
	switch r.PackageManager {
	case "zypper", "pacman": // patch names (zypper) and package names (arch-audit)
		for _, n := range strings.Fields(sec["security"]) {
			r.Security = append(r.Security, pkgUpgrade{Name: n})
		}
	default:
		r.Security = parseUpgrades(r.PackageManager, sec["security"])
	}
	if r.Security == nil {
		r.Security = []pkgUpgrade{}
	}
	r.Count = len(r.Security)
	r.SecurityNotices = strings.TrimSpace(sec["notices"]) != "no"
	if !r.SecurityNotices {
		r.Unclassified = parseUpgrades(r.PackageManager, sec["unclassified"])
		why := "the repositories publish no security notices"
		switch r.PackageManager {
		case "apk":
			why = "apk keeps no security notices"
		case "pacman":
			why = "pacman keeps no security notices (install arch-audit for them)"
		}
		// with no index at all the notices are unknown, not missing: the
		// never-refreshed warning below says what to do
		if strings.TrimSpace(sec["index-age"]) != "never" {
			r.Warnings = append(r.Warnings, fmt.Sprintf("%s, so komando cannot tell security updates from the others: unclassified_updates lists all %d pending updates; install them with the server's own package manager", why, len(r.Unclassified)))
		}
	}
	if refreshed && r.PackageManager == "pacman" {
		r.Warnings = append(r.Warnings, "refreshing does nothing on pacman: syncing the database without upgrading leads to partial upgrades; `pacman -Syu` syncs and upgrades together")
	}
	r.WouldRemove = strings.Fields(sec["removes"])
	switch age := strings.TrimSpace(sec["index-age"]); {
	case age == "never":
		r.IndexAge = "never"
		r.Warnings = append(r.Warnings, "the package index was never refreshed on this server; refresh it with the pkg-security-refresh snippet")
	case age != "":
		if n, err := strconv.ParseInt(age, 10, 64); err == nil {
			r.IndexAge = humanAge(time.Duration(n) * time.Second)
			if time.Duration(n)*time.Second > staleIndex && !refreshed {
				r.Warnings = append(r.Warnings, "the package index is "+r.IndexAge+" old, so new security updates may be missing; refresh it with the pkg-security-refresh snippet")
			}
		}
	}
}

// pkgSecParse reads one server's script output.
func pkgSecParse(host string, rr *sshx.RunResult, refreshed bool) pkgSecRow {
	r := pkgSecRow{Host: host, Security: []pkgUpgrade{}, DurationMS: rr.DurationMS}
	sec := sections(rr.Stdout)
	fail := func(e *out.Error) pkgSecRow {
		r.Error, r.Stderr = e, strings.TrimSpace(rr.Stderr)
		return r
	}
	if pm, ok := sec["unsupported"]; ok {
		r.unsupported = strings.TrimSpace(pm)
		return r
	}
	if _, ok := sec["pm"]; !ok {
		if rr.TimedOut {
			return fail(out.Errf(out.ExitTimeout, "TIMEOUT", "raise --timeout", "pkg security timed out before it started"))
		}
		return fail(out.Errf(out.ExitRemote, "PKG_FAILED", "read the error output (stderr) for the reason", "pkg security failed (exit %d)", rr.ExitCode))
	}
	pkgSecLists(&r, sec, refreshed)
	var ess []string
	for _, p := range r.WouldRemove {
		if policy.EssentialPackage(p) {
			ess = append(ess, p)
		}
	}
	before := parseSnapshot(sec["before"])
	r.State = &before
	r.RebootRequired = before.RebootRequired
	if len(ess) > 0 {
		r.Warnings = append(r.Warnings, "these updates would remove "+strings.Join(ess, ", ")+"; installing them takes --allow-dangerous")
	}
	r.OK = true
	return r
}

// pkgSecSupport judges the OS support from the script's os section, and
// the warning when the OS gets no (or maybe no) security updates: then an
// empty list does not mean the server is safe.
func pkgSecSupport(section string, now time.Time) (osSupport, string) {
	set := map[string]string{}
	var pro *string
	for _, l := range strings.Split(section, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if k == "pro_json" {
			pro = &v
		}
		set[k] = v
	}
	sup := osSupportFrom(set["os"], set["os_version"], set["os_pretty"], pro, now)
	w, unknown := supportWarning(osName(set["os"], set["os_version"], set["os_pretty"]), sup, now)
	if unknown {
		w += "; the repositories publish no new security fixes for it, so an empty list does not mean the server is safe: upgrade the OS"
	}
	return sup, w
}
