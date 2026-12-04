#!/bin/sh
# Debian postrm for wirelogd, wired as the nfpm postremove script.
# It manages the private migration stage under /var/lib and
# clears deb-systemd-helper state on purge. The live configuration
# under /etc/wirelogd is the administrator's and is never touched.
set -e
unset TAR_OPTIONS

state=/var/lib/.wirelogd-config-migration-v1

exists() {
  [ -e "$1" ] || [ -L "$1" ]
}

case "$1" in
abort-upgrade)
  # An earlier unpack may already have removed the legacy file.
  ;;
purge)
  # Purge does not read or modify migration state. In particular, damaged
  # or unrecognized state must not prevent independent helper cleanup.
  if exists "$state"; then
    printf 'wirelogd: preserving migration state %s after purge; inspect it securely\n' "$state" >&2
  fi
  deb-systemd-helper purge wirelogd.service >/dev/null || true
  ;;
esac
