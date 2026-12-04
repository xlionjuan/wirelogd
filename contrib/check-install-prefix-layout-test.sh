#!/bin/sh
# Simulate a real /bin directory while retaining realpath for other paths.
set -eu
if [ "${0##*/}" = realpath ]; then
  if [ "$#" -eq 3 ] && [ "$1" = -m ] && [ "$2" = -- ] && [ "$3" = /bin/.. ]; then
    printf '/\n'
    exit 0
  fi
  exec "$REAL_REALPATH" "$@"
fi
REAL_REALPATH=$(command -v realpath)
export REAL_REALPATH
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-prefix-layout.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
cp "$0" "$work/realpath"
chmod +x "$work/realpath"
PATH="$work:$PATH"
export PATH
for operation in install uninstall; do
  status=0
  output=$(sh contrib/check-install-prefix.sh /bin/.. "$operation" 2>&1) || status=$?
  expected="error: invalid prefix '/bin/..': resolves to /"
  if [ "$status" -ne 1 ] || [ "$output" != "$expected" ]; then
    printf 'FAIL mocked guard %s: exit %s; output: %s\n' "$operation" "$status" "$output" >&2
    exit 1
  fi
  printf 'PASS mocked guard %s: exit %s; %s\n' "$operation" "$status" "$output"
done
status=0
output=$(sh contrib/check-install-prefix-test.sh 2>&1) || status=$?
printf 'mocked layout suite exit %s\n%s\n' "$status" "$output"
if [ "$status" -ne 0 ]; then
  exit 1
fi
case "$output" in
  *'PASS install /bin/..: reject'*'PASS uninstall /bin/..: reject'*) ;;
  *) printf 'FAIL: missing /bin/.. checks\n' >&2; exit 1 ;;
esac
