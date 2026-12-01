#!/bin/sh
# Debian preinst for wirelogd, wired as the nfpm preinstall script.
# dpkg runs it before unpacking, so it is the only maintainer script
# that can still observe state owned by the previous version.
set -e

case "$1" in
upgrade)
    # Legacy configuration migration. Old packages ship the sample as
    # /etc/wirelogd/config.json and the old unit reads that file as
    # its live configuration. It is a regular package file (not a
    # conffile), so unpacking this version would overwrite it, and
    # dpkg then removes the path entirely because the new package no
    # longer lists it. Copy it to the live path while the
    # administrator's settings are still on disk. An existing live
    # configuration always wins: this is an upgrade, not a restore.
    if [ -f /etc/wirelogd/config.json ] \
        && [ ! -e /etc/wirelogd/wirelogd.json ]; then
        install -m 0644 /etc/wirelogd/config.json \
            /etc/wirelogd/wirelogd.json
    fi

    # Enable-state snapshot. The old package enables the unit through
    # systemctl directly, so deb-systemd-helper has never recorded a
    # state for it. Running the helper's enable on first contact would
    # instead apply the preset policy, which could re-enable a unit the
    # administrator deliberately disabled. Record the actual state for
    # the postinst to reproduce; the unit's only [Install] target is
    # multi-user.target, so the wants symlink is the enable state,
    # whether or not a manager is running.
    if [ -e /etc/systemd/system/multi-user.target.wants/wirelogd.service ]; then
        was=enabled
    else
        was=disabled
    fi
    install -d -m 0755 /var/lib/wirelogd
    printf '%s\n' "$was" > /var/lib/wirelogd/was-enabled
    ;;
esac
