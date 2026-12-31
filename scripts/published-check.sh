#!/bin/sh
# published-check.sh TAG: install the published release TAG with its own
# installer, as a person does, run it, then go back to the release before it
# (the rollback the release notes name) and run that. The two share one
# throwaway home, so a release that leaves a store the one before cannot
# read fails here. The checkout needs the tags.
set -eu
cd "$(dirname "$0")/.."
tag=$1
older=$(git tag --list 'v*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' |
  awk -v t="$tag" 'found { print } $0 == t { found = 1 }')
# a tag may have no release: the one before is the newest older tag with one
before=
for v in $older; do
  code=$(curl --proto '=https' --tlsv1.2 -sSL --retry 5 --retry-all-errors -o /dev/null -w '%{http_code}' \
    "https://github.com/sgnd/komando/releases/download/$v/checksums.txt")
  case "$code" in
    200) before=$v; break ;;
    404) echo "$v has no release" ;;
    *) echo "cannot tell whether $v has a release: HTTP $code" >&2; exit 1 ;;
  esac
done
[ -n "$before" ] || { echo "no release before $tag" >&2; exit 1; }

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir "$T/home" "$T/bin"
export HOME="$T/home" KOMANDO_HOME="$T/home/.komando" KOMANDO_KEYCHAIN=off KOMANDO_INSTALL_DIR="$T/bin"

for v in "$tag" "$before"; do
  echo "==> install $v"
  curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-all-errors -o "$T/install.sh" \
    "https://raw.githubusercontent.com/sgnd/komando/$v/install.sh"
  KOMANDO_VERSION="$v" sh "$T/install.sh"
  got=$("$T/bin/komando" --version)
  [ "$got" = "$v" ] || { echo "the installed komando says $got, not $v" >&2; exit 1; }
  "$T/bin/komando" list -o json >/dev/null || { echo "komando $v cannot list its store" >&2; exit 1; }
done
echo "$tag installs and runs, and so does $before after it"
