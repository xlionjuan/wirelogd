#!/bin/sh
# RPM %preun: 0 is final removal; positive values include upgrades.
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ] &&
   read -r init </proc/1/comm && [ "$init" = systemd ]; then
  systemctl stop wirelogd.service || :
  systemctl disable wirelogd.service || :
fi
exit 0
