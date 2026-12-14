#!/bin/sh
set -e

case "$1" in
  configure)
    getent group wirelogd >/dev/null || groupadd --system wirelogd
    getent passwd wirelogd >/dev/null || useradd \
      --system \
      --gid wirelogd \
      --home-dir /run/wirelogd \
      --no-create-home \
      --shell /usr/sbin/nologin \
      wirelogd

    if command -v deb-systemd-helper >/dev/null 2>&1; then
      deb-systemd-helper unmask wirelogd.service >/dev/null 2>&1 || true
      if [ -z "$2" ]; then
        deb-systemd-helper enable wirelogd.service >/dev/null 2>&1 || true
      else
        deb-systemd-helper update-state wirelogd.service >/dev/null 2>&1 || true
      fi
    fi

    if [ -d /run/systemd/system ]; then
      systemctl --system daemon-reload >/dev/null 2>&1 || true
      if command -v deb-systemd-invoke >/dev/null 2>&1; then
        if [ -z "$2" ]; then
          deb-systemd-invoke start wirelogd.service >/dev/null 2>&1 || true
        else
          deb-systemd-invoke try-restart wirelogd.service >/dev/null 2>&1 || true
        fi
      fi
    fi
    ;;
esac
