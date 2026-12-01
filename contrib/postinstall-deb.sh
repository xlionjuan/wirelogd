#!/bin/sh
# Debian postinst for wirelogd, wired as the nfpm postinstall script.
#
# Design:
#   - The dedicated service account and its group are created on
#     demand, and a pre-existing account or group of the same name is
#     adopted rather than breaking the install: a lone group would
#     make useradd --user-group fail, a lone account would leave the
#     unit's Group= unresolved. Nothing depends on /etc/wireguard,
#     setfacl, or a sudoers rule: kernel WireGuard queries only need
#     CAP_NET_ADMIN, which the systemd unit grants the account through
#     ambient capabilities.
#   - /usr/share/wirelogd/config.json is the package-managed sample.
#     The live configuration the service reads is
#     /etc/wirelogd/wirelogd.json: the preinst migrates a legacy
#     /etc/wirelogd/config.json (the old package's live configuration)
#     when one is present, and this script bootstraps the live file
#     from the sample otherwise. The live file is never touched again,
#     so upgrades preserve local configuration.
#   - A first install enables the unit through deb-systemd-helper
#     (which applies the preset policy, records its state and works
#     without a running manager) and starts it through
#     deb-systemd-invoke, which honours policy-rc.d and requires a
#     running manager. An upgrade reproduces the enable state the
#     preinst snapshotted instead of applying presets, and restarts
#     the service only while it is running: a stopped service stays
#     stopped.
set -e

case "$1" in
configure)
    if ! getent group wirelogd >/dev/null 2>&1; then
        groupadd --system wirelogd
    fi
    if ! getent passwd wirelogd >/dev/null 2>&1; then
        useradd --system --gid wirelogd --home-dir /run/wirelogd \
            --shell /usr/sbin/nologin wirelogd
    fi

    if [ ! -e /etc/wirelogd/wirelogd.json ]; then
        install -d -m 0755 /etc/wirelogd
        # A preinst upgrade from the old layout has already migrated
        # the legacy live configuration; bootstrap from the packaged
        # sample only when no live file exists at all.
        if [ -f /usr/share/wirelogd/config.json ]; then
            install -m 0644 /usr/share/wirelogd/config.json \
                /etc/wirelogd/wirelogd.json
        else
            printf '%s\n' \
                '{' \
                '  "debug": false,' \
                '  "log_destination": "stdout",' \
                '  "log_format": "json",' \
                '  "refresh": 5,' \
                '  "timeout": 300' \
                '}' > /etc/wirelogd/wirelogd.json
            chmod 0644 /etc/wirelogd/wirelogd.json
        fi
    fi

    if [ -d /run/systemd/system ]; then
        systemctl --system daemon-reload >/dev/null || true
    fi

    if [ -z "$2" ]; then
        # First install: the helper applies the preset policy and
        # records its state, and works without a running manager. The
        # start goes through deb-systemd-invoke, so policy-rc.d can
        # veto it and a manager must be running.
        deb-systemd-helper enable wirelogd.service >/dev/null || true
        if [ -d /run/systemd/system ]; then
            deb-systemd-invoke start wirelogd.service >/dev/null || true
        fi
    elif [ -f /var/lib/wirelogd/was-enabled ]; then
        # Upgrade the preinst snapshotted (the old package enabled the
        # unit through systemctl, so the helper carries no state to
        # honour): reproduce the snapshotted state instead of letting
        # the preset policy decide.
        if grep -qx enabled /var/lib/wirelogd/was-enabled; then
            deb-systemd-helper enable wirelogd.service >/dev/null || true
        fi
        rm -f /var/lib/wirelogd/was-enabled
        rmdir /var/lib/wirelogd 2>/dev/null || true
        # A running service picks up the new binary and unit; a
        # stopped service stays stopped, enabled or not.
        if [ -d /run/systemd/system ]; then
            deb-systemd-invoke try-restart wirelogd.service \
                >/dev/null || true
        fi
    else
        # Upgrade between versions that already carry helper state:
        # the helper honours the recorded state, and try-restart only
        # acts on a running service.
        deb-systemd-helper enable wirelogd.service >/dev/null || true
        if [ -d /run/systemd/system ]; then
            deb-systemd-invoke try-restart wirelogd.service \
                >/dev/null || true
        fi
    fi
    ;;
esac
