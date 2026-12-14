#!/bin/sh
set -e

if [ "${1:-1}" -eq 0 ] && [ -d /run/systemd/system ] && [ -r /proc/1/comm ] && [ "$(cat /proc/1/comm)" = "systemd" ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
fi
