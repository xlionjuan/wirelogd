#!/bin/sh
# Probe prefix-derived destinations without deploying anything.
set -eu
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-prefix-destinations.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
mkdir -p "$work/share" "$work/man/share" "$work/man1/share/man" "$work/sample/share" "$work/sibling" "$work/bin-deep"
ln -s /usr/bin/deep "$work/bin-deep/bin"
ln -s /usr/bin "$work/share/share"
ln -s /usr/bin "$work/man/share/man"
ln -s /usr/bin/deep "$work/man1/share/man/man1"
ln -s /usr/bin/deep "$work/sample/share/wirelogd"
ln -s /usr/bin-sibling "$work/sibling/bin"
failed=0
check() {
  expected=$1; prefix=$2; operation=$3
  status=0
  output=$(sh contrib/check-install-prefix.sh "$prefix" "$operation" 2>&1) || status=$?
  if [ "$expected" = reject ]; then
    expected_output="error: invalid prefix '$prefix': destination resolves within /usr/bin; pass /usr explicitly"
    if [ "$status" -ne 1 ] || [ "$output" != "$expected_output" ]; then
      printf 'FAIL %s %s: exit %s, output %s\n' "$operation" "$prefix" "$status" "$output" >&2
      failed=1
    else
      printf 'PASS %s %s rejected\n' "$operation" "$prefix"
    fi
  elif [ "$status" -ne 0 ] || [ -n "$output" ]; then
    printf 'FAIL %s %s: exit %s, output %s\n' "$operation" "$prefix" "$status" "$output" >&2
    failed=1
  else
    printf 'PASS %s %s allowed\n' "$operation" "$prefix"
  fi
}
for operation in install uninstall; do
  check reject /usr/bin "$operation"
  check reject /usr/bin/wirelogd-local "$operation"
  check reject "$work/bin-deep" "$operation"
  check reject "$work/share" "$operation"
  check reject "$work/man" "$operation"
  check reject "$work/man1" "$operation"
  check reject "$work/sample" "$operation"
  check allow /usr "$operation"
  check allow /usr/local "$operation"
  check allow /usr/bin-sibling "$operation"
  check allow "$work/sibling" "$operation"
  check allow "$work/normal" "$operation"
done
exit "$failed"
