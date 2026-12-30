# shellcheck shell=bash
# install.sh and `komando update` on a clean Linux computer
# (test/e2e/cleanhost), against a release site that answers as github.com
# (test/e2e/releasesite). The releases are this checkout, packed as
# `make dist` packs them and signed by scripts/releasesig with a key made
# for this run: the only key the lab's komando trusts
# (internal/releasesig/keys_lab.go), and the one install.sh is given in
# place of the project's key. install.sh installs the newest release, then
# `komando update` moves to the next. A tampered archive, a signature by
# another key, no signature, and an older release under a newer tag are
# refused by both, and the komando that was there stays as it was.
R="${ROOT:-$(pwd)}"
IU="$PROJECT-install"
ARCH=$(go env GOARCH)
ARCHIVE="komando_linux_$ARCH.tar.gz"
SITE="$TMP/site"
OLD=v0.99.0 NEW=v0.99.1
TAMPERED=v0.99.2 OTHER_KEY=v0.99.3 UNSIGNED=v0.99.4 REPLAYED=v0.99.5
PK=/home/person/.local/bin/komando
iu_down() {
  docker rm -f "$IU-box" "$IU-site" >/dev/null 2>&1 || true
  docker network rm "$IU" >/dev/null 2>&1 || true
}
iu_down
at_area_end iu_down
mkdir -p "$SITE" "$TMP/ca"

(cd "$R" && go build -tags e2elab -o "$TMP/releasesig" ./scripts/releasesig)
"$TMP/releasesig" new "$TMP/lab.key" >/dev/null
"$TMP/releasesig" new "$TMP/other.key" >/dev/null
LAB_PUB=$("$TMP/releasesig" public "$TMP/lab.key")

# sums DIR TAG: DIR/checksums.txt for release TAG, as `make dist` writes it
sums() { (cd "$1" && { echo "komando-release $2 $(date -u +%Y-%m-%d)"; sha256sum "$ARCHIVE"; } >checksums.txt); }
# sign DIR TAG KEYFILE: DIR/checksums.txt.sig, as the release workflow signs it
sign() {
  RELEASE_SIGNING_KEY=$(cat "$3") KOMANDO_E2E_RELEASE_KEY=$("$TMP/releasesig" public "$3") \
    "$TMP/releasesig" sign "$1/checksums.txt" "$2"
}
# release TAG: komando TAG built from this checkout for this computer's
# Linux, packed and signed with the lab's key
release() {
  local b="$TMP/build-$1"
  mkdir -p "$b" "$SITE/$1"
  (cd "$R" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -tags e2elab -trimpath \
    -ldflags "-s -w -X github.com/sgnd/komando/internal/version.Version=$1" -o "$b/komando" ./cmd/komando)
  cp "$R/LICENSE" "$R/README.md" "$b/"
  tar -czf "$SITE/$1/$ARCHIVE" -C "$b" .
  sums "$SITE/$1" "$1"
  sign "$SITE/$1" "$1" "$TMP/lab.key"
}
release "$OLD"
release "$NEW"
# the bad releases: NEW's archive under another tag, broken one way each
mkdir -p "$SITE/$TAMPERED" "$SITE/$OTHER_KEY" "$SITE/$UNSIGNED" "$SITE/$REPLAYED"
for t in "$TAMPERED" "$OTHER_KEY" "$UNSIGNED"; do cp "$SITE/$NEW/$ARCHIVE" "$SITE/$t/"; sums "$SITE/$t" "$t"; done
sign "$SITE/$TAMPERED" "$TAMPERED" "$TMP/lab.key"
printf x >>"$SITE/$TAMPERED/$ARCHIVE" # changed after it was signed
sign "$SITE/$OTHER_KEY" "$OTHER_KEY" "$TMP/other.key"
cp "$SITE/$OLD/"* "$SITE/$REPLAYED/" # OLD's signed files, as if they were a newer release
echo "$OLD" >"$SITE/latest"

# install.sh with the lab's key in place of the project's: that line only
sed "s|^KEYS=.*|KEYS=\"$LAB_PUB\"|" "$R/install.sh" >"$TMP/install.sh"
check "install.sh: only its KEYS line is changed for the lab" 1 "$(diff "$R/install.sh" "$TMP/install.sh" | grep -c '^>' || true)"

(cd "$R" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$TMP/releasesite" ./test/e2e/releasesite)
docker build -q -t komando-e2e-cleanhost "$R/test/e2e/cleanhost" >/dev/null
docker network create "$IU" >/dev/null
docker run -d --name "$IU-site" --network "$IU" \
  --network-alias github.com --network-alias release-assets.githubusercontent.com \
  -v "$SITE:/site:ro" -v "$TMP/ca:/ca" -v "$TMP/releasesite:/releasesite:ro" \
  komando-e2e-cleanhost /releasesite >/dev/null
docker run -d --name "$IU-box" --network "$IU" komando-e2e-cleanhost sleep infinity >/dev/null
for _ in $(seq 1 30); do [ -s "$TMP/ca/lab-ca.crt" ] && break; sleep 1; done
# the one change to the clean computer: it trusts the site's CA
docker cp "$TMP/ca/lab-ca.crt" "$IU-box:/usr/local/share/ca-certificates/komando-e2e-lab.crt"
docker exec "$IU-box" update-ca-certificates >/dev/null 2>&1
# box CMD...: CMD as the person on the clean computer; komando there
# trusts the lab's key only
box() {
  docker exec -i -u person -e HOME=/home/person -e KOMANDO_KEYCHAIN=off \
    -e KOMANDO_E2E_RELEASE_KEY="$LAB_PUB" "$IU-box" "$@"
}
for _ in $(seq 1 30); do box curl -fsS -o /dev/null https://github.com/sgnd/komando/releases/latest 2>/dev/null && break; sleep 1; done

# the bad releases: their tag, the words install.sh and update both refuse
# them with, and update's error code (OTHER_KEY and REPLAYED share one, so
# the words tell the signature check from the version check)
BAD_TAG=("$TAMPERED" "$OTHER_KEY" "$UNSIGNED" "$REPLAYED")
BAD_WHY=("does not match checksums.txt" "is not signed with the komando project's key" "has no signature" "holds komando $OLD")
BAD_CODE=(CHECKSUM_MISMATCH RELEASE_SIGNATURE_INVALID RELEASE_SIGNATURE_NOT_FOUND RELEASE_SIGNATURE_INVALID)
# bin_files: what the person's ~/.local/bin holds, on one line
bin_files() { box ls -A /home/person/.local/bin </dev/null | paste -sd' ' -; }

# a refused install into an empty folder leaves no komando behind
for i in 0 1 2 3; do
  t=${BAD_TAG[$i]} why=${BAD_WHY[$i]}
  o=$(box env KOMANDO_VERSION="$t" KOMANDO_INSTALL_DIR="/home/person/try-$t" sh <"$TMP/install.sh" 2>&1) && rc=0 || rc=$?
  check "install.sh refuses $t ($why)" "1 1 no" \
    "$rc $(grep -c -F "$why" <<<"$o") $(box test -e "/home/person/try-$t/komando" && echo yes || echo no)"
done

o=$(box sh <"$TMP/install.sh" 2>&1) && rc=0 || rc=$?
check "install.sh installs the newest release on a clean computer" "0 1" "$rc $(grep -c -F "Installed: $PK" <<<"$o")"
[ "$rc" = 0 ] || echo "$o" | tail -n 20
check "install.sh says what to do next, with commands this komando has" "1 1 1" \
  "$(grep -c '^  komando host ssh add ' <<<"$o") $(grep -c '^  komando test ' <<<"$o") $(grep -c -x '  komando agent skill install' <<<"$o")"
check "the installed komando --version is the newest release" "$OLD" "$(box "$PK" --version 2>/dev/null)"
before=$(box sha256sum "$PK")

# a refused install over an installed komando leaves it as it was
for i in 0 1 2 3; do
  t=${BAD_TAG[$i]} why=${BAD_WHY[$i]}
  o=$(box env KOMANDO_VERSION="$t" sh <"$TMP/install.sh" 2>&1) && rc=0 || rc=$?
  check "install.sh over komando $OLD refuses $t ($why)" "1 1" "$rc $(grep -c -F "$why" <<<"$o")"
  check "install.sh refusing $t leaves komando and its folder as they were" "$before komando" "$(box sha256sum "$PK") $(bin_files)"
done

# a refused update changes nothing and leaves no temporary file
for i in 0 1 2 3; do
  t=${BAD_TAG[$i]} why=${BAD_WHY[$i]} code=${BAD_CODE[$i]}
  o=$(box "$PK" -o json update "$t" 2>/dev/null) && rc=0 || rc=$?
  check "update to $t is refused: $code ($why)" "failed $code 1" \
    "$([ "$rc" -ne 0 ] && echo failed || echo "exit 0") $(jget 'd["error"]["code"]' <<<"$o" || true) $(jget 'd["error"]["message"]' <<<"$o" 2>/dev/null | grep -c -F "$why" || true)"
  check "update to $t leaves komando and its folder as they were" "$before komando" "$(box sha256sum "$PK") $(bin_files)"
done

# with no run key set, the lab's komando trusts the project's keys only, as
# the real install.sh does: neither takes a release signed with the run's key
o=$(box env -u KOMANDO_E2E_RELEASE_KEY "$PK" -o json update "$NEW" 2>/dev/null) && rc=0 || rc=$?
check "update with no run key set refuses $NEW, signed with the run's key" "failed RELEASE_SIGNATURE_INVALID 1" \
  "$([ "$rc" -ne 0 ] && echo failed || echo "exit 0") $(jget 'd["error"]["code"]' <<<"$o" || true) $(jget 'd["error"]["message"]' <<<"$o" 2>/dev/null | grep -c -F "is not signed with the komando project's key" || true)"
check "update with no run key set leaves komando and its folder as they were" "$before komando" "$(box sha256sum "$PK") $(bin_files)"
o=$(box env KOMANDO_VERSION="$NEW" KOMANDO_INSTALL_DIR=/home/person/try-project-key sh <"$R/install.sh" 2>&1) && rc=0 || rc=$?
check "the project's install.sh refuses $NEW, signed with the run's key" "1 1 no" \
  "$rc $(grep -c -F "is not signed with the komando project's key" <<<"$o") $(box test -e /home/person/try-project-key/komando && echo yes || echo no)"

echo "$NEW" >"$SITE/latest"
check "update --dry-run sees the next release" "updated $OLD $NEW" \
  "$(box "$PK" -o json update --dry-run | jget '" ".join([d["data"]["action"], d["data"]["from"], d["data"]["to"]])' || true)"
check "update --dry-run changes nothing" "$before" "$(box sha256sum "$PK")"
check "update installs the next release" "True updated $OLD $NEW" \
  "$(box "$PK" -o json update | jget '" ".join([str(d["ok"]), d["data"]["action"], d["data"]["from"], d["data"]["to"]])' || true)"
check "komando --version after the update is the next release" "$NEW" "$(box "$PK" --version 2>/dev/null)"
check "update again changes nothing" unchanged "$(box "$PK" -o json update | jget 'd["data"]["action"]' || true)"

if [ "$FAIL" -gt 0 ]; then
  echo "==> the release site's log"
  docker logs "$IU-site" 2>&1 | tail -n 60
fi
iu_down
