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
