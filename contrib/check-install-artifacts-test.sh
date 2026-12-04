#!/bin/sh
# Exercise only the three rendered artifact install commands in /tmp.
set -eu
work=$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-artifact-destinations.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
script=$(just --dry-run install /opt/wl 2>&1 >/dev/null)
[ -n "$script" ]
prefix=$work/prefix
binary_tmp=$work/staging/wirelogd
mkdir -p "$work/staging" "$work/protected" "$prefix/bin" "$prefix/share/man/man1" "$prefix/share/wirelogd"
cp contrib/config.json "$binary_tmp"
failed=0
check() {
  source_pattern=$1; destination=$2; name=$3
  command=$(printf '%s\n' "$script" | grep -F "$source_pattern")
  # Execute only known artifact commands, never arbitrary recipe text.
  case "$command" in
    "install -Dm644 man/wirelogd.1 \"\$prefix/share/man/man1/wirelogd.1\""|\
    "install -D -T -m 0644 man/wirelogd.1 \"\$prefix/share/man/man1/wirelogd.1\""|\
    "install -Dm644 contrib/config.json \"\$prefix/share/wirelogd/config.json\""|\
    "install -D -T -m 0644 contrib/config.json \"\$prefix/share/wirelogd/config.json\""|\
    "install -Dm755 \"\$binary_tmp\" \"\$prefix/bin/wirelogd\""|\
    "install -D -T -m 0755 \"\$binary_tmp\" \"\$prefix/bin/wirelogd\"") ;;
    *) printf 'unexpected artifact command: %s\n' "$command" >&2; exit 1 ;;
  esac
  cp justfile "$work/protected/$name"
  ln -s "$work/protected" "$destination"
  status=0
  eval "$command" || status=$?
  if [ "$status" -ne 0 ] || ! cmp -s justfile "$work/protected/$name" || [ -L "$destination" ] || [ ! -f "$destination" ]; then
    printf 'FAIL directory symlink %s: command exit %s or protected file changed\n' "$name" "$status" >&2
    failed=1
  else
    printf 'PASS directory symlink %s replaced without entering target\n' "$name"
  fi
  rm -f "$destination"
  cp justfile "$work/protected/$name"
  ln -s "$work/protected/$name" "$destination"
  status=0
  eval "$command" || status=$?
  if [ "$status" -ne 0 ] || ! cmp -s justfile "$work/protected/$name" || [ -L "$destination" ] || [ ! -f "$destination" ]; then
    printf 'FAIL file symlink %s: command exit %s or protected file changed\n' "$name" "$status" >&2
    failed=1
  else
    printf 'PASS file symlink %s replaced without changing target\n' "$name"
  fi
  rm -f "$destination"
}
check "man/wirelogd.1 \"\$prefix/share/man/man1/wirelogd.1\"" "$prefix/share/man/man1/wirelogd.1" wirelogd.1
check "contrib/config.json \"\$prefix/share/wirelogd/config.json\"" "$prefix/share/wirelogd/config.json" config.json
check "\"\$binary_tmp\" \"\$prefix/bin/wirelogd\"" "$prefix/bin/wirelogd" wirelogd
exit "$failed"
