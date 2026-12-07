#!/bin/sh
# The source-install executable publication must be atomic: a write
# failure at the final destination (simulated with a file-size limit)
# must not truncate the existing installed executable.
set -eu
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-binary-publish.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
script=$(just --dry-run install /opt/wl 2>&1 >/dev/null)
[ -n "$script" ]
publish=$(printf '%s\n' "$script" | grep -F -- "\"\$binary_tmp\" \"\$prefix/bin/wirelogd\"")
case "$publish" in
  "mv -fT -- \"\$binary_tmp\" \"\$prefix/bin/wirelogd\"") ;;
  *) printf 'unexpected publication command: %s\n' "$publish" >&2; exit 1 ;;
esac
prefix=$work/prefix
mkdir -p "$prefix/bin"
binary_tmp=$prefix/bin/.wirelogd-binary-staged
dest=$prefix/bin/wirelogd
head -c 4096 /dev/urandom > "$binary_tmp"
head -c 4096 /dev/urandom > "$dest"
staged_digest=$(sha256sum < "$binary_tmp")
failed=0
status=0
( ulimit -f 1; eval "$publish" ) >/dev/null 2>&1 || status=$?
if [ "$status" -ne 0 ]; then
  printf 'FAIL publication under size limit exited %s\n' "$status" >&2
  failed=1
fi
if [ ! -f "$dest" ] || [ "$(sha256sum < "$dest")" != "$staged_digest" ]; then
  printf 'FAIL destination truncated or differs from the staged executable\n' >&2
  failed=1
fi
if [ -e "$binary_tmp" ]; then
  printf 'FAIL staged executable was copied, not moved\n' >&2
  failed=1
fi
if [ "$failed" -eq 0 ]; then
  printf 'PASS publication is atomic and moves the staged executable\n'
fi
exit "$failed"
