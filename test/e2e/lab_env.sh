# shellcheck shell=bash
# Sourced by run.sh and lib.sh: the lab runs komando on this computer, and
# must never reach the person's home folder, login keychain, desktop
# keyring or ssh-agent (gaps C117).

# lab_refuse_here stops the lab where komando cannot be kept off the login
# keychain: on macOS an AI agent's call keeps the store's change count in
# the default keychain whatever KOMANDO_KEYCHAIN says
# (internal/vault/keychain.go, countOff), so the agent checks would write to
# the person's login keychain. CI runs the lab on Linux.
lab_refuse_here() {
  if [ "$(uname)" = Darwin ]; then
    echo "the e2e lab does not run on macOS: its AI-agent checks would read and write this Mac's login keychain (komando keeps an agent's store change count there). Run it in CI or on a Linux machine." >&2
    return 1
  fi
}

# lab_env gives every komando call of this run its own empty home: a fresh
# HOME (and USERPROFILE and the XDG folders), no desktop keyring bus, and
# no ssh-agent, so nothing of the person's is read or written. komando's
# run folder (a restore's copy, the approval window's file) lies in the
# account's home from the user database, which no variable moves: the
# lab's komando (e2elab tag) takes that home from KOMANDO_E2E_ACCOUNT_HOME,
# set here for every call (A in lib.sh sets its own). Go's module and build
# caches stay the ones of this computer: under the new HOME they would be
# empty, and a check that runs go would download every module again.
lab_env() {
  GOMODCACHE="$(go env GOMODCACHE)" && GOCACHE="$(go env GOCACHE)" || return 1
  export GOMODCACHE GOCACHE
  LAB_HOME="$(mktemp -d)" || return 1
  export HOME="$LAB_HOME" USERPROFILE="$LAB_HOME" KOMANDO_E2E_ACCOUNT_HOME="$LAB_HOME"
  export XDG_CONFIG_HOME="$LAB_HOME/.config" XDG_DATA_HOME="$LAB_HOME/.local/share" XDG_CACHE_HOME="$LAB_HOME/.cache" XDG_STATE_HOME="$LAB_HOME/.local/state"
  unset DBUS_SESSION_BUS_ADDRESS SSH_AUTH_SOCK
}
