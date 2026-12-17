#!/usr/bin/env bash
# Unit tests with coverage, and a floor per package: a package's coverage
# may go up, never below its line in test/coverage-floor.txt. After raising
# it, write the new number there (a floor only moves up).
#
#   test/coverage.sh                  every package, in one run (make cover)
#   test/coverage.sh rest             every package but internal/cli (make cover-rest)
#   test/coverage.sh gate-cli P...    internal/cli's floor, from the cover
#                                     profiles of its parts (make cover-cli PROFILES="P ...")
#
# CI runs internal/cli in three jobs, each writing a cover profile, because
# the package alone takes 10 to 16 minutes there (C1168). The profiles are
# merged here (a block counts as covered when any part covered it), so the
# floor is read from the whole package's coverage, not from one part's.
set -euo pipefail
cd "$(dirname "$0")/.."
FLOORS=test/coverage-floor.txt
mod=$(go list -m)
cli=internal/cli
mode=${1:-all}
fail=0

# check PKG FLOOR GOT: one package against its floor. GOT is empty when
# nothing was reported for it.
check() {
  local pkg=$1 floor=$2 got=$3
  if [ -z "$got" ]; then
    echo "FAIL $pkg: no coverage reported (renamed or moved? update $FLOORS)"
    fail=1
  elif awk -v g="$got" -v f="$floor" 'BEGIN { exit !(g < f) }'; then
    echo "FAIL $pkg: coverage $got% is below its floor of $floor%: add tests for the new code"
    fail=1
  fi
}

# from_report: every floor but internal/cli's, read from go test's output
from_report() {
  local report=$1 pkg floor got
  while read -r pkg floor; do
    case "$pkg" in "" | \#*) continue ;; esac
    if [ "$mode" = rest ] && [ "$pkg" = "$cli" ]; then continue; fi
    got=$(echo "$report" | awk -v p="$mod/$pkg" '$2 == p { for (i = 1; i <= NF; i++) if ($i == "coverage:") { sub("%", "", $(i+1)); print $(i+1) } }')
    check "$pkg" "$floor" "$got"
  done <"$FLOORS"
}

case "$mode" in
all | rest)
  pkgs=./...
  # -timeout: internal/cli takes minutes, near Go's default 10m limit on a
  # slow runner; without it the rest takes about 3 minutes, so 12m only
  # ends a hang (with the goroutines printed) well before the job's limit
  limit=20m
  if [ "$mode" = rest ]; then
    pkgs=$(go list ./... | grep -vx "$mod/$cli")
    limit=12m
  fi
  # shellcheck disable=SC2086 # one word per package
  report=$(go test -timeout "$limit" -cover $pkgs 2>&1) || { echo "$report"; exit 1; }
  echo "$report"
  from_report "$report"
  ;;
gate-cli)
  shift
  [ $# -ge 1 ] || { echo "usage: test/coverage.sh gate-cli PROFILE..."; exit 2; }
  for p in "$@"; do
    [ -s "$p" ] || { echo "FAIL $cli: cover profile $p is missing or empty"; exit 1; }
    [ "$(head -n 1 "$p")" = "mode: set" ] || { echo "FAIL $cli: $p is not a set-mode profile"; exit 1; }
  done
  merged=$(mktemp)
  trap 'rm -f "$merged"' EXIT
  # a block line is "file:from,to statements count": keep each block once,
  # with the highest count any part gave it
  awk 'FNR == 1 { next }
       { key = $1 " " $2; if (!(key in c)) { order[++n] = key; c[key] = 0 }; if ($3 + 0 > c[key]) c[key] = $3 + 0 }
       END { print "mode: set"; for (i = 1; i <= n; i++) print order[i], c[order[i]] }' "$@" >"$merged"
  # the percentage go test prints: covered statements over all statements
  # (not `go tool cover -func`, which leaves out the statements that are
  # not in a function, so reads higher)
  got=$(awk 'NR > 1 { t += $2; if ($3 > 0) c += $2 } END { if (t > 0) printf "%.1f", 100 * c / t }' "$merged")
  floor=$(awk -v p="$cli" '$1 == p { print $2 }' "$FLOORS")
  [ -n "$floor" ] || { echo "FAIL $cli: no floor line in $FLOORS"; exit 1; }
  echo "$cli (merged from $# profiles) coverage: $got% of statements, floor $floor%"
  check "$cli" "$floor" "$got"
  ;;
*)
  echo "usage: test/coverage.sh [rest | gate-cli PROFILE...]"
  exit 2
  ;;
esac

[ "$fail" = 0 ] && echo "coverage floors: ok"
exit "$fail"
