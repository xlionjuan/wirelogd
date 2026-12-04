#!/bin/sh
# Shared guard for the positional install/uninstall prefix.
set -e
prefix=$1
operation=$2
case "$prefix" in
  *=*)
    echo "error: pass the prefix positionally, not name=value:" \
      "just $operation /usr (got '$prefix')" >&2
    exit 1
    ;;
esac
case "$prefix" in
  ''|*[!A-Za-z0-9/._+-]*)
    echo "error: invalid prefix '$prefix': use a non-empty" \
      "absolute path of letters, digits and / . _ + -" >&2
    exit 1
    ;;
esac
case "$prefix" in
  /*) ;;
  *)
    echo "error: invalid prefix '$prefix': it must start with /" >&2
    exit 1
    ;;
esac
case "$prefix" in
  /|//*)
    echo "error: invalid prefix '$prefix': refusing / and" \
      "//-leading prefixes, which resolve into the" \
      "distribution's merged /usr tree (//bin is /usr/bin)" >&2
    exit 1
    ;;
esac
resolved_prefix=$(realpath -m -- "$prefix")
if [ "$resolved_prefix" = / ]; then
  echo "error: invalid prefix '$prefix': resolves to /" >&2
  exit 1
fi
# Only the literal /usr opts into distribution-managed /usr/bin.
# Check each prefix-derived directory touched by install or uninstall,
# including ancestors that uninstall may remove and existing symlinks.
if [ "$prefix" != /usr ]; then
  system_bin=$(realpath -m -- /usr/bin)
  for destination in "$prefix" "$prefix/bin" "$prefix/share" \
    "$prefix/share/man" "$prefix/share/man/man1" "$prefix/share/wirelogd"; do
    resolved=$(realpath -m -- "$destination")
    case "$resolved" in
      "$system_bin"|"$system_bin"/*)
        echo "error: invalid prefix '$prefix': destination resolves within /usr/bin; pass /usr explicitly" >&2
        exit 1
        ;;
    esac
  done
  # install -d creates missing components even if a later .. cancels them.
  remaining=${prefix#/}
  traversed=
  while [ -n "$remaining" ]; do
    component=${remaining%%/*}
    traversed=$traversed/$component
    resolved=$(realpath -m -- "$traversed")
    case "$resolved" in
      "$system_bin"|"$system_bin"/*)
        if [ ! -d "$traversed" ]; then
          echo "error: invalid prefix '$prefix': missing path component within /usr/bin; pass /usr explicitly" >&2
          exit 1
        fi
        ;;
    esac
    case "$remaining" in
      */*) remaining=${remaining#*/} ;;
      *) remaining= ;;
    esac
  done
fi
