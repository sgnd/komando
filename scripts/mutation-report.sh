#!/usr/bin/env bash
# The report of a mutation campaign (the last job of .github/workflows/mutation.yml).
#
#   FAMILIES=JSON CAMPAIGN_RESULT=RESULT scripts/mutation-report.sh PARTS REPORT_DIR
#
# PARTS is the folder the survivor-list artifacts were downloaded into. Every family has its list
# (mutation-survivors-FAMILY.tsv) and, when scripts/mutation.sh stopped it at its time limit, a stop marker
# (mutation-survivors-FAMILY.stopped, holding "D of T" or "unknown"). The script
#   - joins the lists into REPORT_DIR/mutation-survivors.tsv,
#   - prints the job summary on stdout (counts only: the list is a map of what no test notices),
#   - exits 1 when a job was red, a family was stopped, or a family of FAMILIES has no list.
# A stopped family is never a pass, even with 0 survivors: its row says how far it got.
#
# Environment:
#   FAMILIES         JSON array of the family names that were planned (default: only the lists found)
#   CAMPAIGN_RESULT  result of the campaign jobs (success, failure, cancelled, skipped)
set -Eeuo pipefail

PARTS=${1:?usage: mutation-report.sh PARTS REPORT_DIR}
REPORT=${2:?usage: mutation-report.sh PARTS REPORT_DIR}
RESULT=${CAMPAIGN_RESULT:-unknown}

mkdir -p "$REPORT"
JOINED="$REPORT/mutation-survivors.tsv"
find "$PARTS" -name 'mutation-survivors-*.tsv' -print0 | sort -z | xargs -0 -r cat | sort -t$'\t' -k1,1 -k2,2n >"$JOINED"

# planned families first, then any list that is not among them
planned=
if [ -n "${FAMILIES:-}" ]; then planned=$(jq -r '.[]' <<<"$FAMILIES"); fi
found=
for f in $(find "$PARTS" -name 'mutation-survivors-*.tsv' | sort); do
  fam=${f##*/mutation-survivors-}
  found="$found ${fam%.tsv}"
done
families=$(printf '%s\n%s\n' "$planned" "${found// /$'\n'}" | grep -v '^$' | sort -u || true)

bad=0
{
  echo "## Mutation survivors"
  echo
  echo "Jobs: $RESULT. Survivors (before the list in test/mutation/accepted.txt): $(wc -l <"$JOINED" | tr -d ' ')"
  echo
  echo '| Family | Survivors | State |'
  echo '|---|---|---|'
  for fam in $families; do
    list=$(find "$PARTS" -name "mutation-survivors-$fam.tsv" | head -n 1)
    if [ -z "$list" ]; then
      printf '| %s | - | no list (the job failed before it wrote one) |\n' "$fam"
      bad=1
      continue
    fi
    n=$(wc -l <"$list" | tr -d ' ')
    marker="${list%.tsv}.stopped"
    if [ -f "$marker" ]; then
      done_of=$(tr -d '\r\n' <"$marker")
      if [ "$done_of" = "unknown" ] || ! [[ "$done_of" =~ ^[0-9]+\ of\ [0-9]+$ ]]; then
        printf '| %s | %s | stopped: how many mutants are done is unknown |\n' "$fam" "$n"
      else
        printf '| %s | %s | stopped: %s mutants done |\n' "$fam" "$n" "$done_of"
      fi
      bad=1
    else
      printf '| %s | %s | finished |\n' "$fam" "$n"
    fi
  done
  echo
  echo '| File | Survivors |'
  echo '|---|---|'
  cut -f1 "$JOINED" | sort | uniq -c | awk '{printf "| %s | %s |\n", $2, $1}'
}

[ "$RESULT" = "success" ] || bad=1
exit "$bad"
