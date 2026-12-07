#!/bin/sh
# RPM %post: 1 is a first install; greater values are upgrades.
set -e

# This explicit invocation is required even on RPM versions that only emit
# sysusers virtual provides. The package must require systemd-sysusers.
# A basename lets sysusers honor an administrator's same-name override.
/usr/bin/systemd-sysusers wirelogd.conf
getent passwd wirelogd >/dev/null
getent group wirelogd >/dev/null

# Never invoke systemctl when systemd is not the active PID 1.
if [ -d /run/systemd/system ] && read -r init </proc/1/comm && [ "$init" = systemd ]; then
  systemctl daemon-reload || :
  # Do not enable or start on first install. On upgrade preserve enablement
  # and restart only an already-running service.
  if [ "$1" -gt 1 ]; then
    systemctl try-restart wirelogd.service || :
  fi
fi
