#!/bin/sh
# Regression test: a failing realpath must not count as a guard rejection.
set -eu
if [ "${0##*/}" = realpath ]; then
  printf 'mock realpath failure\n' >&2
  exit "$MOCK_REALPATH_STATUS"
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-prefix-failure.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
cp "$0" "$work/realpath"
chmod +x "$work/realpath"
failed=0
# The first realpath failure must propagate unchanged for both operations.
for operation in install uninstall; do
  for mock_status in 1 42; do
    status=0
    output=$(PATH="$work:$PATH" MOCK_REALPATH_STATUS="$mock_status" \
      sh contrib/check-install-prefix.sh /opt/wl "$operation" 2>&1) || status=$?
    if [ "$status" -ne "$mock_status" ] || [ "$output" != 'mock realpath failure' ]; then
      printf 'FAIL %s mock exit %s: got %s %s\n' "$operation" "$mock_status" "$status" "$output" >&2
      failed=1
    else
      printf 'PASS %s mock exit %s propagated\n' "$operation" "$status"
    fi
  done
done
for mock_status in 1 42; do
  status=0
  output=$(PATH="$work:$PATH" MOCK_REALPATH_STATUS="$mock_status" \
    sh contrib/check-install-prefix-test.sh 2>&1) || status=$?
  printf 'mock realpath exit %s: suite exit %s\n%s\n' "$mock_status" "$status" "$output"
  case "$output" in
    *'PASS install /bin/..: reject'*)
      printf 'FAIL: realpath exit %s was misclassified as a rejection\n' "$mock_status" >&2
      failed=1
      ;;
    *'FAIL install /bin/..:'*)
      if [ "$status" -eq 0 ]; then
        printf 'FAIL: suite unexpectedly succeeded\n' >&2
        failed=1
      fi
      ;;
    *)
      printf 'FAIL: suite did not report the first unexpected guard failure\n' >&2
      failed=1
      ;;
  esac
done
exit "$failed"
