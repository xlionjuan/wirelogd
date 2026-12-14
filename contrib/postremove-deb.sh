#!/bin/sh
set -e

case "$1" in
  remove)
    if command -v deb-systemd-helper >/dev/null 2>&1; then
      deb-systemd-helper mask wirelogd.service >/dev/null 2>&1 || true
    fi
    if [ -d /run/systemd/system ]; then
      systemctl --system daemon-reload >/dev/null 2>&1 || true
    fi
    ;;
  purge)
    if command -v deb-systemd-helper >/dev/null 2>&1; then
      deb-systemd-helper purge wirelogd.service >/dev/null 2>&1 || true
      deb-systemd-helper unmask wirelogd.service >/dev/null 2>&1 || true
    fi
    ;;
esac
