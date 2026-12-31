#!/bin/sh
# clean-checkout.sh: fail when git status prints anything, an untracked file
# too. Go writes +dirty into the version of a binary built then, so the
# release workflow runs this before each build.
set -eu
changed=$(git status --porcelain)
if [ -n "$changed" ]; then
  echo "::error::the checkout has changes, so the binaries would say +dirty:"
  echo "$changed"
  exit 1
fi
