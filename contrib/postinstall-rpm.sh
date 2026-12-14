#!/bin/sh
set -e

/usr/bin/systemd-sysusers wirelogd.conf
getent group wirelogd >/dev/null
getent passwd wirelogd >/dev/null

if [ -d /run/systemd/system ] && [ -r /proc/1/comm ] && [ "$(cat /proc/1/comm)" = "systemd" ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
  if [ "${1:-0}" -gt 1 ]; then
    systemctl try-restart wirelogd.service >/dev/null 2>&1 || :
  fi
fi
