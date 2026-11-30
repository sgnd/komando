package cli

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/snippet"
	"github.com/sgnd/komando/internal/sshx"
)

// What stays of the package area: the ready-made snippets pkg-upgradable,
// pkg-security and pkg-security-refresh (the last two in host_pkg_security.go) and
// the parsers they read their answers with.

// rpmRepoMeta and zyppRepoMeta are the repository metadata files dnf (4 and
// 5), yum and zypper rewrite when they refresh: the newest one's time is the
// index age.
const (
	rpmRepoMeta  = "/var/cache/dnf/*/repodata/repomd.xml /var/cache/libdnf5/*/repodata/repomd.xml /var/cache/yum/*/*/*/repomd.xml"
	zyppRepoMeta = "/var/cache/zypp/raw/*/repodata/repomd.xml"
)

// noCacheWords is how dnf (cache-only) and yum 3 on EL7 (caching) say a -C
// call found no cache, quoted for grep -E.
const noCacheWords = `'cache-only enabled but no cache|caching enabled but no local cache'`

// pkgShell dispatches on the detected package manager. $ACTION and $PKGS
// are set by the caller.
const pkgShell = `export DEBIAN_FRONTEND=noninteractive
if command -v apt-get >/dev/null 2>&1; then PM=apt
elif command -v dnf >/dev/null 2>&1; then PM=dnf
elif command -v yum >/dev/null 2>&1; then PM=yum
elif command -v apk >/dev/null 2>&1; then PM=apk
elif command -v zypper >/dev/null 2>&1; then PM=zypper
elif command -v pacman >/dev/null 2>&1; then PM=pacman
else echo "no supported package manager" >&2; exit 3; fi
echo "# package-manager: $PM" >&2
case "$PM:$ACTION" in
apt:install) apt-get install -y -q $PKGS || { echo "# retrying after apt-get update" >&2; apt-get update -q >&2 && apt-get install -y -q $PKGS; } ;;
apt:remove) apt-get remove -y -q $PKGS ;;
apt:simulate-remove) apt-get -s remove $PKGS | awk '$1 == "Remv" {sub(/:.*/, "", $2); print $2}' ;;
apt:update) apt-get update -q ;;
apt:upgrade) if [ -n "$PKGS" ]; then apt-get install -y -q --only-upgrade $PKGS; else apt-get upgrade -y -q; fi ;;
apt:upgradable) t=$(stat -c %Y /var/lib/apt/lists/*Release 2>/dev/null | sort -n | tail -n 1); echo "# index-age: $([ -n "$t" ] && echo $(( $(date +%s) - t )) || echo never)" >&2
  apt list --upgradable 2>/dev/null | tail -n +2 ;;
apt:simulate) s=$(if [ -n "$PKGS" ]; then apt-get -s install --only-upgrade $PKGS; else apt-get -s upgrade; fi) || exit $?; printf '%s\n' "$s" | grep '^Inst ' || true ;;
dnf:install|yum:install) $PM install -y $PKGS ;;
dnf:remove|yum:remove) $PM remove -y $PKGS ;;
dnf:update|yum:update) $PM makecache -q ;;
dnf:upgrade|yum:upgrade) $PM upgrade -y $PKGS ;;
dnf:upgradable|yum:upgradable|dnf:simulate|yum:simulate) { e=$($PM -q -C check-update $PKGS 2>&1 1>&4); } 4>&1; rc=$?
  if [ "$ACTION" = upgradable ] && { [ $rc -eq 0 ] || [ $rc -eq 100 ]; }; then t=$(stat -c %Y ` + rpmRepoMeta + ` 2>/dev/null | sort -n | tail -n 1); [ -n "$t" ] && echo "# index-age: $(( $(date +%s) - t ))" >&2; fi
  [ $rc -eq 100 ] && exit 0
  if [ $rc -ne 0 ] && [ "$ACTION" = upgradable ] && printf '%s\n' "$e" | grep -qiE ` + noCacheWords + `; then echo "# index-age: never" >&2; exit 0; fi
  [ -n "$e" ] && printf '%s\n' "$e" >&2
  exit $rc ;;
apk:install) apk add $PKGS ;;
apk:remove) apk del $PKGS ;;
apk:update) apk update ;;
apk:upgrade) apk upgrade $PKGS ;;
apk:upgradable) t=$(stat -c %Y /var/cache/apk/APKINDEX* 2>/dev/null | sort -n | tail -n 1); echo "# index-age: $([ -n "$t" ] && echo $(( $(date +%s) - t )) || echo never)" >&2
  apk -u list ;;
apk:simulate) apk upgrade --simulate $PKGS ;;
zypper:install) zypper -n install $PKGS ;;
zypper:remove) zypper -n remove $PKGS ;;
zypper:update) zypper -n refresh ;;
zypper:upgrade) zypper -n update $PKGS ;;
zypper:upgradable) t=$(stat -c %Y ` + zyppRepoMeta + ` 2>/dev/null | sort -n | tail -n 1); echo "# index-age: $([ -n "$t" ] && echo $(( $(date +%s) - t )) || echo never)" >&2
  zypper -n --no-refresh list-updates ;;
zypper:simulate) zypper -n --no-refresh list-updates ;;
pacman:install) pacman -S --noconfirm $PKGS ;;
pacman:remove) pacman -R --noconfirm $PKGS ;;
pacman:update) pacman -Sy ;;
pacman:upgrade) pacman -Syu --noconfirm $PKGS ;;
pacman:upgradable|pacman:simulate) pacman -Qu $PKGS ;;
*:installed)
  case "$PM" in
  apt) ALL=$(dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\n' | awk -F'\t' '$1 ~ /^ii/ {print $2"\t"$3}') ;;
  dnf|yum|zypper) ALL=$(rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n') ;;
  apk) ALL=$(apk list -I 2>/dev/null | awk '{print $1}' | sed -E 's/^(.*)-([^-]+-r[0-9]+)$/\1\t\2/') ;;
  pacman) ALL=$(pacman -Q | tr ' ' '\t') ;;
  esac
  if [ -z "$PKGS" ]; then printf '%s\n' "$ALL"; exit 0; fi
  for p in $PKGS; do
    v=$(printf '%s\n' "$ALL" | awk -F'\t' -v p="$p" '$1 == p {print $2; exit}')
    printf '%s\t%s\n' "$p" "${v:--}"
  done ;;
esac`

// sections splits a script's stdout at komando's "#komando:NAME" lines.
func sections(stdout string) map[string]string {
	res := map[string]string{}
	cur := ""
	for _, l := range strings.Split(stdout, "\n") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(l), "#komando:"); ok {
			cur = name
			res[cur] = ""
			continue
		}
		if cur != "" {
			res[cur] += l + "\n"
		}
	}
	return res
}

// pkgFailure is the error of a package-manager run that failed.
func pkgFailure(rr *sshx.RunResult) *out.Error {
	if strings.Contains(rr.Stderr, "no supported package manager") {
		return out.Errf(out.ExitNotFound, "NO_PACKAGE_MANAGER", "komando knows apt, dnf, yum, apk, zypper and pacman", "no supported package manager on this server")
	}
	return out.Errf(out.ExitRemote, "PKG_FAILED", "read the error output (stderr) for the package manager's message", "pkg upgradable failed (exit %d)", rr.ExitCode)
}

type pkgUpgrade struct {
	Name    string `json:"name"`
	From    string `json:"from,omitempty"`
	Version string `json:"version,omitempty"`
}

var (
	reAptList  = regexp.MustCompile(`^(\S+?)/\S+\s+(\S+)\s+\S+(?:\s+\[upgradable from: ([^\]]+)\])?`)
	reApkList  = regexp.MustCompile(`^(\S+)\s.*\[upgradable from: ([^\]]+)\]`)
	rePacman   = regexp.MustCompile(`^(\S+) (\S+) -> (\S+)$`)
	reApkNameV = regexp.MustCompile(`^(.*)-([^-]+-r[0-9]+)$`)
)

// parseUpgrades reads the pending upgrades out of whatever the package
// manager printed (list or check-update).
func parseUpgrades(pm, s string) []pkgUpgrade {
	rows := []pkgUpgrade{}
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		switch pm {
		case "apt":
			if m := reAptList.FindStringSubmatch(l); m != nil {
				rows = append(rows, pkgUpgrade{Name: m[1], Version: m[2], From: m[3]})
			}
		case "apk":
			if m := reApkList.FindStringSubmatch(l); m != nil {
				r := pkgUpgrade{Name: m[1]}
				if nv := reApkNameV.FindStringSubmatch(m[1]); nv != nil {
					r.Name, r.Version = nv[1], nv[2]
				}
				if nv := reApkNameV.FindStringSubmatch(m[2]); nv != nil {
					r.From = nv[2]
				}
				rows = append(rows, r)
			}
		case "dnf", "yum":
			f := strings.Fields(l)
			if len(f) == 3 && strings.Contains(f[0], ".") && !strings.HasSuffix(f[0], ":") {
				rows = append(rows, pkgUpgrade{Name: f[0][:strings.LastIndex(f[0], ".")], Version: f[1]})
			}
			if strings.HasPrefix(l, "Obsoleting") {
				return rows
			}
		case "zypper":
			f := strings.Split(l, "|")
			if len(f) >= 6 && strings.TrimSpace(f[0]) == "v" {
				rows = append(rows, pkgUpgrade{Name: strings.TrimSpace(f[2]), From: strings.TrimSpace(f[3]), Version: strings.TrimSpace(f[4])})
			}
		case "pacman":
			if m := rePacman.FindStringSubmatch(l); m != nil {
				rows = append(rows, pkgUpgrade{Name: m[1], From: m[2], Version: m[3]})
			}
		}
	}
	return rows
}

// stderrValue reads a "# key: value" line komando's script writes to stderr.
func stderrValue(stderr, key string) string {
	for _, l := range strings.Split(stderr, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "# "+key+": "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

type pkgUpgradable struct {
	PackageManager string       `json:"package_manager,omitempty"`
	IndexAge       string       `json:"index_age,omitempty"` // age of the newest package list: "3d", or "never" (never refreshed)
	IndexAgeS      *int64       `json:"index_age_s,omitempty"`
	Count          int          `json:"count"`
	Packages       []pkgUpgrade `json:"packages"`
}

// staleIndex is when the pending-upgrades list warns about an old package index.
const staleIndex = 24 * time.Hour

func pkgUpgradableResult(rr *sshx.RunResult) (any, *out.Error) {
	pm := stderrValue(rr.Stderr, "package-manager")
	if rr.ExitCode != 0 {
		return nil, pkgFailure(rr)
	}
	d := pkgUpgradable{PackageManager: pm, Packages: parseUpgrades(pm, rr.Stdout)}
	d.Count = len(d.Packages)
	var warn []string
	switch age := stderrValue(rr.Stderr, "index-age"); {
	case age == "never":
		d.IndexAge = "never"
		warn = append(warn, "the package index was never refreshed on this server; refresh it with the pkg-security-refresh snippet for a current list")
	case age != "":
		if n, err := strconv.ParseInt(age, 10, 64); err == nil {
			d.IndexAgeS, d.IndexAge = &n, humanAge(time.Duration(n)*time.Second)
			if time.Duration(n)*time.Second > staleIndex {
				warn = append(warn, "the package index is "+d.IndexAge+" old; refresh it with the pkg-security-refresh snippet for a current list")
			}
		}
	}
	if len(warn) > 0 {
		return opsWarnings{data: d, warnings: warn}, nil
	}
	return d, nil
}

// pkgSnippets are the ready-made snippets of pkg upgradable (design 2.1):
// today's text, which elevates itself when sudo needs no password. They
// move with the host commands' package (M11).
func pkgSnippets() []snippet.Builtin {
	command := "ACTION=upgradable PKGS=" + sshx.Q("") + "; " + pkgShell
	return []snippet.Builtin{{
		Name: "pkg-upgradable", Type: "host", Replaces: "pkg upgradable", Reader: "UpdatesTab.swift:310; KomandoCall+Packages.swift:13",
		Tier: capability.Read, Shape: "pkg-upgradable/1",
		Checks: []string{"TestPkgUpgradableIndexAge", "TestPkgUpgradableReadsAsRootWhenItCan", "TestSnippetSamplesMatchGoldens/pkg-upgradable"},
		Text:   map[snippet.Family]string{snippet.Unix: `if [ "$(id -u)" != 0 ] && sudo -n true 2>/dev/null; then exec sudo -n sh -c ` + sshx.Q(command) + "; fi\n" + command},
		Parse: func(o snippet.Output, _ snippet.Family) (any, error) {
			return pkgUpgradableResult(snippetRun(o))
		},
	}}
}
