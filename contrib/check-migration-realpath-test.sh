#!/bin/sh
# A realpath failure while resolving a preserved live symlink must stop
# the Debian migration instead of taking the preserve-and-succeed path.
# Run this script with no arguments: it sources the maintainer script
# without triggering its case dispatch.
set -eu
if [ "${0##*/}" = realpath ]; then
  if [ "$#" -eq 3 ] && [ "$3" = "$MOCK_FAIL_PATH" ]; then
    printf 'mock migration realpath failure\n' >&2
    # Passed by the parent process for this controlled failure.
    # shellcheck disable=SC2153
    exit "$MOCK_STATUS"
  fi
  exec "$REAL_REALPATH" "$@"
fi
REAL_REALPATH=$(command -v realpath)
export REAL_REALPATH
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
sandbox=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-migration-realpath.XXXXXXXX")
trap 'rm -rf -- "$sandbox"' EXIT HUP INT TERM
mkdir -p "$sandbox/bin"
cp "$0" "$sandbox/bin/realpath"
chmod 0755 "$sandbox/bin/realpath"
# Source without running the configure branch: the case dispatch reads
# $1, so bind an empty first positional parameter.
set -- ''
. "$repo/contrib/postinstall-deb.sh"
# Re-point the maintainer script's fixed paths into the sandbox.
config_dir=$sandbox/etc/wirelogd
live=$config_dir/wirelogd.json
state=$sandbox/var/lib/.wirelogd-config-migration-v1
pending=$state/pending.tar
mkdir -p "$config_dir" "$state"
printf 'staged migration archive bytes\n' > "$pending"
chmod 0600 "$pending"
failed=0
run_migration() {
  status=0
  output=$(publish_migration 2>&1) || status=$?
}
# A live symlink resolving to the removed legacy file must stop the
# migration, also when the resolution query itself fails.
system_path=$PATH
ln -s "$config_dir/config.json" "$live"
for mock_status in 1 42; do
  PATH="$sandbox/bin:$system_path"
  export PATH MOCK_FAIL_PATH="$live" MOCK_STATUS="$mock_status"
  run_migration
  PATH=$system_path
  unset MOCK_FAIL_PATH MOCK_STATUS
  if [ "$status" -eq 0 ]; then
    printf 'FAIL realpath status %s taken as preservable live configuration: %s\n' "$mock_status" "$output" >&2
    failed=1
  fi
  case "$output" in
    *'wirelogd: cannot resolve '*) ;;
    *) printf 'FAIL realpath status %s produced an unclear diagnostic: %s\n' "$mock_status" "$output" >&2; failed=1 ;;
  esac
  if [ ! -f "$pending" ]; then
    printf 'FAIL realpath status %s consumed the migration archive\n' "$mock_status" >&2
    failed=1
  fi
done
# Control: a resolvable symlink to the removed legacy file still stops
# the migration (existing behavior).
PATH=$PATH run_migration
if [ "$status" -eq 0 ]; then
  printf 'FAIL resolvable legacy symlink no longer stops the migration: %s\n' "$output" >&2
  failed=1
fi
if [ ! -f "$pending" ]; then
  printf 'FAIL resolvable legacy symlink consumed the migration archive\n' >&2
  failed=1
fi
# Control: an unrelated symlink target keeps the preserve-and-succeed
# path (existing behavior).
rm -- "$live"
ln -s "$sandbox/somewhere-else" "$live"
PATH=$PATH run_migration
if [ "$status" -ne 0 ]; then
  printf 'FAIL unrelated symlink no longer follows the preserve path: %s\n' "$output" >&2
  failed=1
fi
if [ ! -f "$pending" ]; then
  printf 'FAIL unrelated symlink consumed the migration archive\n' >&2
  failed=1
fi
if [ "$failed" -eq 0 ]; then
  printf 'PASS migration stops on legacy symlinks and realpath failures, preserves the archive\n'
fi
exit "$failed"
