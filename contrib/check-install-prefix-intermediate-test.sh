#!/bin/sh
# Probe missing components before ..; all filesystem writes stay in TMPDIR.
set -eu
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-intermediate.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
mkdir -p "$work/usr/bin" "$work/usr/local"
install -d "$work/usr/bin/missing/../../local/bin"
[ -d "$work/usr/bin/missing" ] || exit 1
printf 'isolated install -d created a component eliminated by ..\n'
name=wirelogd-probe-nonexistent-927341
[ ! -e "/usr/bin/$name" ] && [ ! -L "/usr/bin/$name" ] || exit 1
prefix="/usr/bin/$name/../../local"
ln -s /usr/bin "$work/bin-alias"
for operation in install uninstall; do
  for candidate in "$prefix" "$work/bin-alias/$name/../../local"; do
    status=0
    output=$(sh contrib/check-install-prefix.sh "$candidate" "$operation" 2>&1) || status=$?
    expected="error: invalid prefix '$candidate': missing path component within /usr/bin; pass /usr explicitly"
    if [ "$status" -ne 1 ] || [ "$output" != "$expected" ]; then
      printf 'FAIL %s: exit %s; output %s\n' "$operation" "$status" "$output" >&2
      exit 1
    fi
    printf 'PASS %s: blocked missing /usr/bin component\n' "$operation"
  done
done
for operation in install uninstall; do
  sh contrib/check-install-prefix.sh /usr/bin/../local "$operation"
  sh contrib/check-install-prefix.sh "$work/usr/local/missing/../other" "$operation"
  printf 'PASS %s: safe existing and non-system aliases allowed\n' "$operation"
done
