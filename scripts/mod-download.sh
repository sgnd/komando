#!/bin/sh
# mod-download.sh: download the Go modules of go.mod into the module cache,
# trying up to 3 times, so one dropped connection to the module proxy does
# not fail a CI job. go checks every module against go.sum each time.
# MOD_DOWNLOAD_WAIT: seconds before a new try (default 5).
set -eu
try=1
until go mod download; do
  if [ $try -ge 3 ]; then
    echo "go mod download failed $try times" >&2
    exit 1
  fi
  echo "go mod download failed (try $try of 3), trying again" >&2
  try=$((try + 1))
  sleep "${MOD_DOWNLOAD_WAIT:-5}"
done
