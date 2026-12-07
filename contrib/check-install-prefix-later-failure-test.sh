#!/bin/sh
# Fail individual later realpath calls without modifying the host filesystem.
set -eu
if [ "${0##*/}" = realpath ]; then
  if [ "$#" -eq 3 ] && [ "$3" = "$MOCK_FAIL_PATH" ]; then
    printf 'mock later realpath failure\n' >&2
    # Passed by the parent process for this controlled failure.
    # shellcheck disable=SC2153
    exit "$MOCK_STATUS"
  fi
  exec "$REAL_REALPATH" "$@"
fi
REAL_REALPATH=$(command -v realpath)
export REAL_REALPATH
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-realpath-later.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
cp "$0" "$work/realpath"
chmod +x "$work/realpath"
for operation in install uninstall; do
  for fail_path in /usr/bin /opt/wirelogd-probe/share/man /opt; do
    for mock_status in 1 42; do
      status=0
      output=$(PATH="$work:$PATH" MOCK_FAIL_PATH="$fail_path" MOCK_STATUS="$mock_status" \
        sh contrib/check-install-prefix.sh /opt/wirelogd-probe "$operation" 2>&1) || status=$?
      if [ "$status" -ne "$mock_status" ] || [ "$output" != 'mock later realpath failure' ]; then
        printf 'FAIL %s %s status %s: got %s %s\n' "$operation" "$fail_path" "$mock_status" "$status" "$output" >&2
        exit 1
      fi
      printf 'PASS %s %s: exit %s propagated\n' "$operation" "$fail_path" "$status"
    done
  done
done
