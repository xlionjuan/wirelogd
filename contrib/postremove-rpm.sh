#!/bin/sh
# RPM %postun: reload only after final removal. Upgrades are handled by %post.
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ] &&
   read -r init </proc/1/comm && [ "$init" = systemd ]; then
  systemctl daemon-reload || :
fi
exit 0
