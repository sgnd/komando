#!/bin/sh
# fuzz.sh: fuzz the parsers that see untrusted text (make fuzz), each target
# for FUZZ_TIME (default 30s). Every target runs, also after one failed; a
# failure ends with exit 1.
# FUZZ_QUIET=1 (CI): of a failed target print its name and the kind of failure
# only. The run log of a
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
./internal/ipsec FuzzParsers
./internal/l2tp FuzzHandle
./internal/sslvpn FuzzPulseParsers
./internal/sslvpn FuzzPulseESP
./internal/sslvpn FuzzGlobalProtectParsers
./internal/sslvpn FuzzPPP
./internal/ppp FuzzPeer
./internal/openvpn FuzzPush
./internal/driver FuzzOriginIsStable
./internal/sealfile FuzzOpen
./internal/sealrow FuzzOpen
./internal/cli FuzzImportExportShape
./internal/cli/kit/term FuzzDecode
'

# kind LOG: what kind of failure go test's output shows, never the output
kind() {
  if grep -q -e 'Failing input written to' -e 'failure while testing seed corpus' "$1"; then
    echo "an input breaks it"
  elif grep -q -E '(Get|reading|read) "?https?://|dial tcp|proxy\.golang\.org' "$1"; then
    echo "a module download failed"
  elif grep -q -E '\[(build|setup) failed\]' "$1"; then
    echo "it does not build"
  elif grep -q 'context deadline exceeded' "$1"; then
    echo "go stopped at the time limit, with no input"
  else
    echo "go test ended for another reason"
  fi
}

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
    why="see above"
    [ "${FUZZ_QUIET:-}" != 1 ] || why="$(kind "$log"); make fuzz on your own computer shows the output"
    echo "FAILED: $name in $pkg ($why)" >&2
    failed=1
  fi
done <<EOF
$targets
EOF
exit $failed
