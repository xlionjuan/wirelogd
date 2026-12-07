#!/bin/sh
# The Debian configure gate detects a unit override or drop-in whose
# text still references the removed legacy configuration. Exercise the
# detection function with a mocked systemctl; run with no arguments.
set -eu
if [ "${0##*/}" = systemctl ]; then
  # $* is '--system cat wirelogd.service'.
  printf '%s\n' "$MOCK_UNIT_TEXT"
  exit "$MOCK_SYSTEMCTL_STATUS"
fi
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-legacy-override.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin"
cp "$0" "$work/bin/systemctl"
chmod 0755 "$work/bin/systemctl"
# Source without running the configure branch: the case dispatch reads
# $1, so bind an empty first positional parameter.
set -- ''
. "$repo/contrib/postinstall-deb.sh"
failed=0
run_detect() {
  status=0
  PATH="$work/bin:$system_path"
  export PATH MOCK_SYSTEMCTL_STATUS="$1" MOCK_UNIT_TEXT="$2"
  if check_legacy_unit_override; then
    output=detected
    status=0
  else
    output=clean
    status=1
  fi
  PATH=$system_path
  unset MOCK_SYSTEMCTL_STATUS MOCK_UNIT_TEXT
}
system_path=$PATH
# An override carrying the legacy ExecStart must be detected.
run_detect 0 'ExecStart=/usr/bin/wirelogd -config /etc/wirelogd/config.json'
if [ "$status" -ne 0 ] || [ "$output" != detected ]; then
  printf 'FAIL legacy override not detected: %s\n' "$output" >&2
  failed=1
fi
# The migrated unit text must not trip the detection.
run_detect 0 'ExecStart=/usr/bin/wirelogd -config /etc/wirelogd/wirelogd.json'
if [ "$status" -eq 0 ]; then
  printf 'FAIL migrated unit text falsely detected: %s\n' "$output" >&2
  failed=1
fi
# A manager that cannot print the unit must not falsely detect.
run_detect 7 'ignored'
if [ "$status" -eq 0 ]; then
  printf 'FAIL failing systemctl falsely detected: %s\n' "$output" >&2
  failed=1
fi
if [ "$failed" -eq 0 ]; then
  printf 'PASS legacy unit override detection\n'
fi
exit "$failed"
