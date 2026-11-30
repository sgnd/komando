#!/usr/bin/env bash
# Mutation testing of the guard, approval, policy, risk, ssh-gate, vault, sealed-store and import code (row C691).
#
#   scripts/mutation.sh                  every file in test/mutation/targets.txt
#   scripts/mutation.sh FILE...          only these files (paths from the repo root)
#   MUTATION_FAMILY=guard-1 scripts/mutation.sh   only the files of one line of targets.txt
#                                        (the CI workflow mutation.yml runs one job per line)
#
# A mutant that no test kills is a survivor. A survivor that is not listed in
# test/mutation/accepted.txt fails the run (exit 1). The tool is mewt
# (trailofbits/mewt, Go support); it is not installed by this script.
#
# Environment:
#   MUTATION_DIR    scratch copy of the tree (default: a new folder under $TMPDIR; kept)
#   MUTATION_OUT    survivors file (default: dist/mutation-survivors.tsv)
#   MUTATION_SLUGS  mutation slugs to run (default ER,IF,IT,NR: every statement replaced by an error, every
#                   condition forced both ways, every negation dropped; CR,DR,BL,LOS,COS are 17000 more mutants)
#   MUTATION_WRAP   command put before the mewt run (for a heavy-run wrapper)
#   MUTATION_QUIET  1: print counts per file, never a survivor's line or text (CI on a public repo: the list is a
#                   map of what no test notices; it goes to the artifact only). Sets the mewt log to warn.
#   MUTATION_FAMILY one family of targets.txt only (default: all)
#   MUTATION_TIMEOUT seconds one mutant may take before it counts as a Timeout survivor (default 120)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

SLUGS=${MUTATION_SLUGS:-ER,IF,IT,NR}
OUT=${MUTATION_OUT:-$ROOT/dist/mutation-survivors.tsv}
ONLY_FAMILY=${MUTATION_FAMILY:-}
QUIET=${MUTATION_QUIET:-}
LOGLEVEL=info
[ -z "$QUIET" ] || LOGLEVEL=warn
TIMEOUT=${MUTATION_TIMEOUT:-120}
WRAP=${MUTATION_WRAP:-}
TARGETS=test/mutation/targets.txt
ACCEPTED=test/mutation/accepted.txt

die() { echo "mutation: $*" >&2; exit 2; }

command -v mewt >/dev/null || die "mewt is not on PATH. Install it only after review and the owner's yes (see docs/design/mutation-testing.md)."
command -v jq >/dev/null || die "jq is not on PATH"
command -v go >/dev/null || die "go is not on PATH"

# One regex of the Test functions in the test files of a family, for go test -run.
test_regex() {
  local files="$1" names
  # shellcheck disable=SC2086
  names=$(grep -h -o -E '^func (Test[A-Za-z0-9_]*)\(' $files | sed -E 's/^func //; s/\($//' | sort -u | paste -sd'|' -)
  [ -n "$names" ] || die "no Test functions in: $files"
  printf '^(%s)$' "$names"
}

# targets.txt: FAMILY|SOURCE GLOB|TEST FILE GLOB|PACKAGE (| and # lines skipped)
want=" $* "
SCRATCH=${MUTATION_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/mutation.XXXXXX")}
mkdir -p "$SCRATCH"
rsync -a --delete --exclude .git --exclude bin --exclude dist --exclude mewt.sqlite ./ "$SCRATCH/"

CONF="$SCRATCH/mewt.toml"
{
  echo 'db = "mewt.sqlite"'
  echo '[log]'
  echo "level = \"$LOGLEVEL\""
  echo '[run]'
  printf 'mutations = ['
  echo "$SLUGS" | awk -F, '{for(i=1;i<=NF;i++){printf "%s\"%s\"", (i>1?", ":""), $i}}'
  echo ']'
  echo '[test]'
  echo "timeout = $TIMEOUT"
} >"$CONF"

files=()
while IFS='|' read -r family srcglob testglob pkg; do
  case "$family" in ''|'#'*) continue ;; esac
  if [ -n "$ONLY_FAMILY" ] && [ "$family" != "$ONLY_FAMILY" ]; then continue; fi
  # shellcheck disable=SC2086
  srcs=$(cd "$SCRATCH" && ls $srcglob 2>/dev/null | grep -v '_test\.go$' || true)
  [ -n "$srcs" ] || die "family $family: no source files for $srcglob"
  picked=
  for f in $srcs; do
    if [ "$want" != "  " ] && ! echo "$want" | grep -q " $f "; then continue; fi
    picked="$picked $f"
  done
  [ -n "$picked" ] || continue
  # shellcheck disable=SC2086
  regex=$(cd "$SCRATCH" && test_regex "$(ls $testglob)")
  cmd="go test $pkg -run '$regex' -count=1 -vet=off -timeout 5m"
  # A red baseline kills every mutant, so check the unmutated code first.
  # Its output is kept and the last 40 lines are printed when it is red, so the failure explains itself
  # (test output holds only what the repo's own tests say, not a survivor).
  base_out="$SCRATCH/baseline-$family.log"
  if ! (cd "$SCRATCH" && sh -c "$cmd") >"$base_out" 2>&1; then
    echo "mutation: family $family: last 40 lines of the baseline output ($base_out):" >&2
    tail -n 40 "$base_out" >&2
    die "family $family: its tests fail without any mutation"
  fi
  for f in $picked; do
    {
      echo '[[per_target]]'
      echo "glob = \"$f\""
      echo "test.cmd = \"$(printf '%s' "$cmd" | sed 's/\\/\\\\/g; s/"/\\"/g')\""
    } >>"$CONF"
    files+=("$f")
  done
done <"$TARGETS"

[ "${#files[@]}" -gt 0 ] || die "no file selected"

cd "$SCRATCH"
echo "mutation: ${#files[@]} files, slugs $SLUGS, scratch $SCRATCH" >&2
# shellcheck disable=SC2086
$WRAP mewt run --config "$CONF" "${files[@]}"

mkdir -p "$(dirname "$OUT")"
mewt results --config "$CONF" --all --format json |
  jq -r '.results[] | select(.outcome.status != "TestFail" and .outcome.status != "Skipped")
    | [.target.path, (.mutant.line_offset + 1), .mutant.mutation_slug, .outcome.status,
       (.mutant.old_text | gsub("\n"; "\\n")), (.mutant.new_text | gsub("\n"; "\\n")), .mutant.id] | @tsv' |
  sort -t$'\t' -k1,1 -k2,2n >"$OUT"

echo "mutation: survivors written to $OUT" >&2

# accepted.txt: path:line:SLUG<TAB>reason. Anything else that survived fails the run.
BAD="$SCRATCH/survivors-not-accepted.tsv"
: >"$BAD"
while IFS=$'\t' read -r path line slug status old new id; do
  if grep -q -E "^${path//./\\.}:${line}:${slug}[[:space:]]" "$ROOT/$ACCEPTED" 2>/dev/null; then continue; fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$path" "$line" "$slug" "$status" "$old" "$new" "$id" >>"$BAD"
done <"$OUT"
fail=0
if [ -s "$BAD" ]; then
  fail=1
  if [ -n "$QUIET" ]; then
    cut -f1 "$BAD" | sort | uniq -c | awk '{print "survivors in " $2 ": " $1}'
  else
    awk -F'\t' '{printf "SURVIVOR %s:%s %s (%s) \047%s\047 -> \047%s\047 (mutant %s)\n", $1, $2, $3, $4, $5, $6, $7}' "$BAD"
  fi
fi

if [ "$fail" -ne 0 ]; then
  echo "mutation: FAILED: a mutant survived. Add a test that kills it, or list it in $ACCEPTED with the reason it is equivalent." >&2
  exit 1
fi
echo "mutation: OK, every mutant was killed or accepted" >&2
