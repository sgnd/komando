#!/bin/sh
# fuzz.sh: fuzz the parsers that see untrusted text (make fuzz), each target
# for FUZZ_TIME (default 30s). Every target runs, also after one failed; a
# failure ends with exit 1.
# FUZZ_QUIET=1 (CI): of a failed target print its name only. The run log of a
# public repository is public, and the input that broke a parser is worked on
# before it is shown. `make fuzz` on your own computer prints it, and go keeps
# it under the package's testdata/fuzz.
set -eu
cd "$(dirname "$0")/.."

targets='
./internal/out FuzzMaskJSON
./internal/out FuzzMaskSecrets
./internal/policy FuzzCheck
./internal/cli FuzzGuard
./internal/cli FuzzHiddenPattern
./internal/cli FuzzCleanText
./internal/openvpn FuzzParse
./internal/openvpn FuzzPackets
./internal/cloud FuzzSSMMessage
./internal/cloud FuzzBitwardenCipherString
./internal/dbx FuzzSQLScanner
./internal/cli FuzzReadOnly
./internal/policy FuzzPSReadOnly
./internal/out FuzzView
./internal/ipsec FuzzParsers
./internal/l2tp FuzzHandle
./internal/sslvpn FuzzPulseParsers
'

log=$(mktemp)
trap 'rm -f "$log"' EXIT
failed=0
while read -r pkg name; do
  [ -n "$name" ] || continue
  echo "$name in $pkg"
  rc=0
  if [ "${FUZZ_QUIET:-}" = 1 ]; then
    go test "$pkg" -run '^$' -fuzz "^$name\$" -fuzztime "${FUZZ_TIME:-30s}" >"$log" 2>&1 </dev/null || rc=$?
  else
    go test "$pkg" -run '^$' -fuzz "^$name\$" -fuzztime "${FUZZ_TIME:-30s}" </dev/null || rc=$?
  fi
  if [ "$rc" -ne 0 ]; then
    echo "FAILED: $name in $pkg (run make fuzz on your own computer to see the input)" >&2
    failed=1
  fi
done <<EOF
$targets
EOF
exit $failed
