#!/bin/sh
set -e

case "$1" in
  remove)
    if [ -d /run/systemd/system ] && command -v deb-systemd-invoke >/dev/null 2>&1; then
      deb-systemd-invoke stop wirelogd.service >/dev/null 2>&1 || true
    fi
    ;;
esac
