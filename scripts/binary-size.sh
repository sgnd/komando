#!/bin/sh
# binary-size.sh OS/ARCH FILE [LIMITS]: fail when the release binary FILE is
# larger than its line in LIMITS (default test/binary-size-limits.txt), or
# has no line there.
set -eu
platform=$1 file=$2
limits=${3:-$(dirname "$0")/../test/binary-size-limits.txt}
limit=$(awk -v p="$platform" '$1 == p { print $2 }' "$limits")
[ -n "$limit" ] || { echo "$limits has no line for $platform" >&2; exit 1; }
size=$(wc -c <"$file" | tr -d ' ')
echo "$platform: $size bytes, limit $limit"
if [ "$size" -gt "$limit" ]; then
  echo "the $platform binary is $((size - limit)) bytes over its limit: find what grew, or raise the limit on purpose" >&2
  exit 1
fi
