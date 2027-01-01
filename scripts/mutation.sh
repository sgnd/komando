#!/usr/bin/env bash
# Mutation testing of the guard, approval, policy, risk, ssh-gate, vault, sealed-store and import code.
#
#   scripts/mutation.sh                  every file in test/mutation/targets.txt
#   scripts/mutation.sh FILE...          only these files (paths from the repo root)
#   MUTATION_FAMILY=guard-1 scripts/mutation.sh   only the files of one line of targets.txt
#                                        (the CI workflow mutation.yml runs one job per line)
#   MUTATION_PLAN=1 scripts/mutation.sh  print FAMILY, mutation slugs and file of every entry, then stop
#                                        (needs neither mewt, jq, go nor a scratch copy; TestMutationPlan runs it)
#
# A line of targets.txt may end with a fifth field, the mutation slugs of that line (for example
# IF or ER,NR). The line then runs only those slugs on its files, so one big file can be split over
# several lines (every slug on exactly one line: TestMutationCoverage). Without the field a line runs
# every slug of MUTATION_SLUGS. A run that has lines with different slugs makes one mewt run, config
# (mewt-SLUGS.toml) and database (mewt-SLUGS.sqlite) for each set; a run with one set keeps mewt.toml and
# mewt.sqlite.
#
# A mutant that no test kills is a survivor. A survivor that is not listed in
# test/mutation/accepted.txt fails the run (exit 1). The tool is mewt
# (trailofbits/mewt, Go support); it is not installed by this script.
#
# Exit codes: 0 every mutant was killed or accepted; 1 a mutant survived; 2 bad input or a missing tool;
# 3 the run was stopped by MUTATION_LIMIT; 4 mewt itself failed. `make mutation` reports each non-zero code
# as its own exit code 2 and names the real one in its log line ("Error 3"), so a CI step reads the log
# line or the stop marker below, not the exit code of make.
#
# Environment:
#   MUTATION_DIR    scratch copy of the tree, kept after the run (default: a new folder under $TMPDIR, removed when the
#                   script ends; the mewt configs and databases, which `mewt print mutant` reads, move next to
#                   MUTATION_OUT first)
#   MUTATION_OUT    survivors file (default: dist/mutation-survivors.tsv)
#   MUTATION_SLUGS  mutation slugs to run (default ER,IF,IT,NR: every statement replaced by an error, every
#                   condition forced both ways, every negation dropped; CR,DR,BL,LOS,COS are 17000 more mutants).
#                   When set, it replaces the fifth field of every line.
#   MUTATION_WRAP   command put before the mewt run (for a heavy-run wrapper)
#   MUTATION_QUIET  1: print counts per file, never a survivor's line or text (CI on a public repo: the list is a
#                   map of what no test notices; it goes to the artifact only). Sets the mewt log to warn.
#   MUTATION_FAMILY one family of targets.txt only (default: all)
#   MUTATION_PLAN   1: print the plan and stop (see above)
#   MUTATION_LIMIT  minutes (a number, 0.5 is allowed) after which the mewt run is stopped. The survivor list of the
#                   mutants that finished is still written, the log says "family X stopped after N minutes: D of T
#                   mutants done", and the script exits 3 (a stopped run proves nothing about the mutants it did not
#                   reach). The clock starts when the first mewt run starts, after the scratch copy and the baseline test run. Needs timeout (or
#                   gtimeout on a Mac). Default: no limit.
#                   A stopped run also writes a stop marker next to the survivor list (MUTATION_OUT with .stopped
#                   in place of .tsv), one line: "D of T" (mutants with an outcome of mutants made) or "unknown"
#                   when the counts cannot be read. The CI job uploads it with the list, and the report marks the
#                   family as stopped, so a stopped family never reads as a clean one. Every other run removes an
#                   old marker.
#   MUTATION_SQLITE the sqlite3 command that reads the counts of the stop message (default sqlite3; without it
#                   the message and the marker say "unknown")
#   MUTATION_TIMEOUT seconds one mutant may take before it counts as a Timeout survivor (default 120)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

SLUGS=${MUTATION_SLUGS:-ER,IF,IT,NR}
OVERRIDE=${MUTATION_SLUGS:-}
PLAN=${MUTATION_PLAN:-}
LIMIT=${MUTATION_LIMIT:-}
OUT=${MUTATION_OUT:-$ROOT/dist/mutation-survivors.tsv}
MARKER="${OUT%.tsv}.stopped"
SQLITE=${MUTATION_SQLITE:-sqlite3}
ONLY_FAMILY=${MUTATION_FAMILY:-}
QUIET=${MUTATION_QUIET:-}
LOGLEVEL=info
[ -z "$QUIET" ] || LOGLEVEL=warn
TIMEOUT=${MUTATION_TIMEOUT:-120}
WRAP=${MUTATION_WRAP:-}
TARGETS=test/mutation/targets.txt
ACCEPTED=test/mutation/accepted.txt

die() { echo "mutation: $*" >&2; exit 2; }

# MUTATION_LIMIT: a positive number of minutes, and a timeout command to enforce it
LIMIT_SECONDS=
TIMEOUT_CMD=
if [ -n "$LIMIT" ]; then
  [[ "$LIMIT" =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "MUTATION_LIMIT must be a number of minutes, got: $LIMIT"
  LIMIT_SECONDS=$(awk -v m="$LIMIT" 'BEGIN{printf "%d", m * 60}')
  [ "$LIMIT_SECONDS" -gt 0 ] || die "MUTATION_LIMIT must be more than 0: $LIMIT"
  if command -v timeout >/dev/null; then TIMEOUT_CMD=timeout
  elif command -v gtimeout >/dev/null; then TIMEOUT_CMD=gtimeout
  else die "MUTATION_LIMIT needs timeout (on a Mac: brew install coreutils, which gives gtimeout)"
  fi
fi

if [ -z "$PLAN" ]; then
  command -v mewt >/dev/null || die "mewt is not on PATH. Install it only after review and approval (see docs/design/mutation-testing.md)."
  command -v jq >/dev/null || die "jq is not on PATH"
  command -v go >/dev/null || die "go is not on PATH"
fi

# drop_scratch: the end of a run whose scratch copy the script made itself
drop_scratch() {
  mkdir -p "$(dirname "$OUT")"
  mv -f "$SCRATCH"/mewt*.toml "$SCRATCH"/mewt*.sqlite "$(dirname "$OUT")/" 2>/dev/null || true
  rm -rf -- "$SCRATCH"
}

# One regex of the Test functions in the test files of a family, for go test -run.
test_regex() {
  local files="$1" names
  # shellcheck disable=SC2086
  names=$(grep -h -o -E '^func (Test[A-Za-z0-9_]*)\(' $files | sed -E 's/^func //; s/\($//' | sort -u | paste -sd'|' -)
  [ -n "$names" ] || die "no Test functions in: $files"
  printf '^(%s)$' "$names"
}

# targets.txt: FAMILY|SOURCE GLOB|TEST FILE GLOB|PACKAGE[|SLUGS] (# lines and empty lines skipped)
want=" $* "
if [ -n "$PLAN" ]; then
  SCRATCH=$ROOT
else
  if [ -n "${MUTATION_DIR:-}" ]; then
    SCRATCH=$MUTATION_DIR
    mkdir -p "$SCRATCH"
  else
    SCRATCH=$(mktemp -d "${TMPDIR:-/tmp}/mutation.XXXXXX")
    trap drop_scratch EXIT
  fi
  rsync -a --delete --exclude .git --exclude bin --exclude dist --exclude mewt.sqlite --exclude 'mewt-*.sqlite' ./ "$SCRATCH/"
fi

# one entry per file of a line: its slugs, the file and the test command of its line
E_KINDS=()
E_FILE=()
E_CMD=()
checked='|'
while IFS='|' read -r family srcglob testglob pkg kinds; do
  case "$family" in ''|'#'*) continue ;; esac
  if [ -n "$ONLY_FAMILY" ] && [ "$family" != "$ONLY_FAMILY" ]; then continue; fi
  if [ -n "$OVERRIDE" ]; then kinds=$OVERRIDE; else kinds=${kinds:-$SLUGS}; fi
  # shellcheck disable=SC2086
  srcs=$(cd "$SCRATCH" && ls $srcglob 2>/dev/null | grep -v '_test\.go$' || true)
  [ -n "$srcs" ] || die "family $family: no source files for $srcglob"
  picked=
  for f in $srcs; do
    if [ "$want" != "  " ] && ! echo "$want" | grep -q " $f "; then continue; fi
    picked="$picked $f"
  done
  [ -n "$picked" ] || continue
  if [ -n "$PLAN" ]; then
    for f in $picked; do printf '%s\t%s\t%s\n' "$family" "$kinds" "$f"; done
    continue
  fi
  # shellcheck disable=SC2086
  regex=$(cd "$SCRATCH" && test_regex "$(ls $testglob)")
  cmd="go test $pkg -run '$regex' -count=1 -vet=off -timeout 5m"
  # A red baseline kills every mutant, so check the unmutated code first (once per test command: the
  # lines of a split file share it). Its output is kept and the last 40 lines are printed when it is red,
  # so the failure explains itself (test output holds only what the repo's own tests say, not a survivor).
  case "$checked" in
    *"|$cmd|"*) ;;
    *)
      base_out="$SCRATCH/baseline-$family.log"
      if ! (cd "$SCRATCH" && sh -c "$cmd") >"$base_out" 2>&1; then
        echo "mutation: family $family: last 40 lines of the baseline output ($base_out):" >&2
        tail -n 40 "$base_out" >&2
        die "family $family: its tests fail without any mutation"
      fi
      checked="$checked$cmd|"
      ;;
  esac
  for f in $picked; do
    E_KINDS+=("$kinds")
    E_FILE+=("$f")
    E_CMD+=("$cmd")
  done
done <"$TARGETS"

[ -z "$PLAN" ] || exit 0
[ "${#E_FILE[@]}" -gt 0 ] || die "no file selected"
# a marker of an earlier run must never describe this one
rm -f "$MARKER"

# One mewt run for each distinct set of slugs.
groups=
for ((i = 0; i < ${#E_FILE[@]}; i++)); do
  case " $groups " in *" ${E_KINDS[$i]} "*) ;; *) groups="$groups ${E_KINDS[$i]}" ;; esac
done
ngroups=$(echo "$groups" | wc -w | tr -d ' ')
# the name of a group's config and database: mewt when there is one group (the CI artifact paths), mewt-SLUGS otherwise
conf_name() { if [ "$ngroups" -eq 1 ]; then echo mewt; else echo "mewt-${1//,/_}"; fi; }

cd "$SCRATCH"
START=$(date +%s)
RAW="$SCRATCH/survivors-raw.tsv"
: >"$RAW"
stopped=
done_count=0
total_count=0
not_started=0
counts_known=1
for g in $groups; do
  name=$(conf_name "$g")
  CONF="$SCRATCH/$name.toml"
  {
    echo "db = \"$name.sqlite\""
    echo '[log]'
    echo "level = \"$LOGLEVEL\""
    echo '[run]'
    printf 'mutations = ['
    echo "$g" | awk -F, '{for(i=1;i<=NF;i++){printf "%s\"%s\"", (i>1?", ":""), $i}}'
    echo ']'
    echo '[test]'
    echo "timeout = $TIMEOUT"
  } >"$CONF"
  gfiles=
  for ((i = 0; i < ${#E_FILE[@]}; i++)); do
    [ "${E_KINDS[$i]}" = "$g" ] || continue
    f=${E_FILE[$i]}
    case " $gfiles " in *" $f "*) continue ;; esac
    {
      echo '[[per_target]]'
      echo "glob = \"$f\""
      echo "test.cmd = \"$(printf '%s' "${E_CMD[$i]}" | sed 's/\\/\\\\/g; s/"/\\"/g')\""
    } >>"$CONF"
    gfiles="$gfiles $f"
  done
  echo "mutation: slugs $g: $(echo "$gfiles" | wc -w | tr -d ' ') files, scratch $SCRATCH, config $name.toml" >&2
  rc=0
  started=1
  if [ -z "$LIMIT_SECONDS" ]; then
    # shellcheck disable=SC2086
    $WRAP mewt run --config "$CONF" $gfiles || rc=$?
  else
    left=$((START + LIMIT_SECONDS - $(date +%s)))
    if [ "$left" -lt 1 ]; then
      rc=124
      started=
      not_started=$((not_started + 1))
    else
      # TERM at the limit, KILL 30 seconds later
      # shellcheck disable=SC2086
      $TIMEOUT_CMD -k 30 "${left}s" $WRAP mewt run --config "$CONF" $gfiles || rc=$?
    fi
  fi
  case "$rc" in
    0) ;;
    124 | 137) [ -n "$LIMIT_SECONDS" ] || { echo "mutation: mewt run failed with exit code $rc (config $name.toml)" >&2; exit 4; }; stopped=1 ;;
    *) echo "mutation: mewt run failed with exit code $rc (config $name.toml)" >&2; exit 4 ;;
  esac
  # mutants and finished outcomes of this group, from its database (D of T in the stop message); a set of slugs
  # that was never started has no mutants to count. When the counts cannot be read they are unknown, never 0 of 0.
  if [ -n "$started" ] && [ -n "$LIMIT_SECONDS" ]; then
    if command -v "$SQLITE" >/dev/null && [ -f "$SCRATCH/$name.sqlite" ] &&
      d=$("$SQLITE" "$SCRATCH/$name.sqlite" 'select count(*) from outcomes' 2>/dev/null) &&
      t=$("$SQLITE" "$SCRATCH/$name.sqlite" 'select count(*) from mutants' 2>/dev/null); then
      done_count=$((done_count + d))
      total_count=$((total_count + t))
    else
      counts_known=
    fi
  fi
  mewt results --config "$CONF" --all --format json |
    jq -r --arg cfg "$name.toml" '.results[] | select(.outcome.status != "TestFail" and .outcome.status != "Skipped")
      | [.target.path, (.mutant.line_offset + 1), .mutant.mutation_slug, .outcome.status,
         (.mutant.old_text | gsub("\n"; "\\n")), (.mutant.new_text | gsub("\n"; "\\n")), .mutant.id, $cfg] | @tsv' >>"$RAW"
done

mkdir -p "$(dirname "$OUT")"
sort -t$'\t' -k1,1 -k2,2n -k3,3 "$RAW" >"$OUT"

echo "mutation: survivors written to $OUT" >&2

# accepted.txt: path:line:SLUG<TAB>reason. Anything else that survived fails the run.
BAD="$SCRATCH/survivors-not-accepted.tsv"
: >"$BAD"
while IFS=$'\t' read -r path line slug status old new id cfg; do
  if grep -q -E "^${path//./\\.}:${line}:${slug}[[:space:]]" "$ROOT/$ACCEPTED" 2>/dev/null; then continue; fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$path" "$line" "$slug" "$status" "$old" "$new" "$id" "$cfg" >>"$BAD"
done <"$OUT"
fail=0
if [ -s "$BAD" ]; then
  fail=1
  if [ -n "$QUIET" ]; then
    cut -f1 "$BAD" | sort | uniq -c | awk '{print "survivors in " $2 ": " $1}'
  else
    awk -F'\t' '{printf "SURVIVOR %s:%s %s (%s) \047%s\047 -> \047%s\047 (mutant %s in %s)\n", $1, $2, $3, $4, $5, $6, $7, $8}' "$BAD"
  fi
fi

if [ -n "$stopped" ]; then
  [ "$not_started" -eq 0 ] || note=", $not_started set(s) of slugs not started"
  if [ -n "$counts_known" ]; then
    progress="$done_count of $total_count mutants done"
    echo "$done_count of $total_count" >"$MARKER"
  else
    progress="mutants done: unknown (no sqlite3, or no database)"
    echo unknown >"$MARKER"
  fi
  echo "mutation: family ${ONLY_FAMILY:-all} stopped after $LIMIT minutes: $progress${note:-} (MUTATION_LIMIT; the survivor list holds the mutants that finished; split the line or raise the limit)" >&2
  exit 3
fi

if [ "$fail" -ne 0 ]; then
  echo "mutation: FAILED: a mutant survived. Add a test that kills it, or list it in $ACCEPTED with the reason it is equivalent." >&2
  exit 1
fi
echo "mutation: OK, every mutant was killed or accepted" >&2
