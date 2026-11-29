#!/usr/bin/env bash
# Records the goldens, the pinned tables and the generated docs again from the
# code as it is now, and writes what changed as one patch. It changes the
# working tree and nothing else: no commit, no push. The workflow
# .github/workflows/regenerate.yml runs it on a GitHub runner, so the Mac does
# not carry the heavy run; a session can run the same command in a worktree.
#
#   scripts/regenerate.sh [OUT_DIR]     (OUT_DIR defaults to a new temporary folder)
#
# Writes OUT_DIR/regenerate.patch (`git diff --binary`, empty when nothing
# changed) and OUT_DIR/changed.txt (status and path of every changed file).
# Apply the patch with `git apply`, read the diff, then commit it yourself.
#
# What it records, and what it leaves out on purpose:
#   records:  every test that has KOMANDO_GOLDEN_UPDATE=1, KOMANDO_UPDATE_TIERS=1,
#             KOMANDO_UPDATE_ERRCODES=1, KOMANDO_RECORD_GOLDENS=1 or a -update flag
#   skipped:  KOMANDO_UPDATE_SEALVECTORS (a format change; the iPhone app's copy
#             must change with it), sync/ -update (same reason), KOMANDO_UPDATE_JSONTAGS
#             and internal/codesize -update (allow-lists that may only shrink, by hand)
set -euo pipefail
out=${1:-$(mktemp -d)}
mkdir -p "$out"
out=$(cd "$out" && pwd) # absolute, before the cd below
cd "$(dirname "$0")/.."

# the patch must hold only what the regeneration changed
if [ -n "$(git status --porcelain)" ]; then
  echo "the working tree has changes: commit or stash them first, so the patch holds only the regeneration" >&2
  git status --short >&2
  exit 1
fi

# -count=1: a cached pass would not write the files again
# -timeout: as the unit tests in ci.yml
gotest() { go test -count=1 -timeout 20m "$@"; }

# 1. The error catalog (internal/cli/errcodes.go) is made from the source. The
#    next step compiles it, so it must be written first.
KOMANDO_UPDATE_ERRCODES=1 gotest ./internal/cli -run '^TestErrorCodeCatalog$'

# 2. Everything else in internal/cli, compiled with the new catalog: the
#    recordings in testdata/ (every command's --help, `komando schema`, the
#    questions, the agent answers, the guard, the approval windows, the
#    ready-made snippets' replays, the pinned tables, the command IDs, the
#    output shapes) and the docs made from the code (docs/features/safety.md
#    tiers, docs/features/error-codes.md).
golden='TestHelpGolden|TestSchemaGolden|TestQuestionsGolden|TestAgentGolden|TestGuardGolden'
golden+='|TestSafetyTablesPinned|TestRiskTiersPinned|TestGateAnswersPinned|TestTierRunsNeverShrink|TestCommandIDsStable'
golden+='|TestApprovalWindowGolden|TestApprovalShotCasesGolden|TestApprovalWindowGoldenIndonesian'
golden+='|TestSnippetGoldens|TestOutputShapes|TestTiersDoc|TestErrorCodesDoc'
KOMANDO_GOLDEN_UPDATE=1 KOMANDO_UPDATE_TIERS=1 KOMANDO_UPDATE_ERRCODES=1 KOMANDO_RECORD_GOLDENS=1 \
  gotest ./internal/cli -run "^($golden)\$" -update-shapes

# 3. The terminal drawings (internal/interactive/testdata/draw).
gotest ./internal/interactive -run '^(TestDrawGolden|TestDrawGoldenASCII|TestDrawFormGolden)$' -update

# The patch comes from a private copy of the index: the caller's own index and
# files stay as the run left them. `add -A` includes new files (a new
# recording) and deleted ones; files the .gitignore names stay out.
idx=$(mktemp -u)
trap 'rm -f "$idx"' EXIT
export GIT_INDEX_FILE=$idx
git read-tree HEAD
git add -A
git diff --cached --binary HEAD >"$out/regenerate.patch"
git diff --cached --name-status HEAD >"$out/changed.txt"
unset GIT_INDEX_FILE

if [ -s "$out/regenerate.patch" ]; then
  echo "changed: $(wc -l <"$out/changed.txt" | tr -d ' ') file(s), patch in $out/regenerate.patch"
else
  echo "nothing changed: the recordings and generated docs match the code"
fi
