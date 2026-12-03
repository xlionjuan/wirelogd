#!/bin/sh
# RPM %pre runs before the new config(noreplace) payload is unpacked.
set -e

legacy=/etc/wirelogd/config.json
live=/etc/wirelogd/wirelogd.json
if { [ -e "$legacy" ] || [ -L "$legacy" ]; } &&
   ! { [ -e "$live" ] || [ -L "$live" ]; }; then
  printf 'wirelogd: legacy configuration %s exists but %s does not; securely reconcile the configuration before installing the RPM\n' "$legacy" "$live" >&2
  exit 1
fi
