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
#     /etc/wirelogd/wirelogd.json: on an upgrade from the old layout
#     the preinst stages the legacy /etc/wirelogd/config.json (the
#     old package's live configuration, a regular file the unpack
#     deletes) under /var/lib/wirelogd, and this script lands the
#     staged copy -- preserving its mode and ownership -- only when
#     no live configuration exists (a dangling symlink counts as
#     existing and is never replaced). Otherwise the live file is
#     bootstrapped from the sample. The live file is never touched
#     again, so upgrades preserve local configuration.
#   - A first install enables the unit through deb-systemd-helper
#     (which applies the preset policy when a systemctl is available,
#     otherwise enables unconditionally; it records its state and
#     works without a running manager) and starts it through
#     deb-systemd-invoke, which honours policy-rc.d and requires a
#     running manager. An upgrade never re-applies the preset policy:
#     the enable state the administrator left on disk -- the wants
#     symlink, the unit's only [Install] target -- is kept as-is and
#     only registered with deb-systemd-helper update-state, so a
#     later helper run honours the disk state instead of the preset
#     (the old package enabled the unit through systemctl directly,
#     so without the registration the helper's next enable would
#     fall back to the preset policy). The service is restarted
#     through deb-systemd-invoke try-restart only while it is
#     running: a stopped service stays stopped.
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

    # Never relax an existing directory's permissions: only create
    # /etc/wirelogd when it is missing.
    [ -d /etc/wirelogd ] || install -d -m 0755 /etc/wirelogd
    if [ ! -e /etc/wirelogd/wirelogd.json ] \
        && [ ! -L /etc/wirelogd/wirelogd.json ]; then
        if [ -f /var/lib/wirelogd/pending-config.json ]; then
            # Land the copy the preinst staged, keeping the legacy
            # file's own mode and ownership; then drop the stage so
            # retries and purges never see it again.
            cp -p /var/lib/wirelogd/pending-config.json \
                /etc/wirelogd/wirelogd.json
            rm -f /var/lib/wirelogd/pending-config.json
        elif [ -f /usr/share/wirelogd/config.json ]; then
            # No legacy configuration to migrate: bootstrap the live
            # file from the packaged sample.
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
    else
        # A live configuration already exists (a dangling symlink
        # counts): any pending stage is stale and must not survive
        # into a later upgrade.
        rm -f /var/lib/wirelogd/pending-config.json
    fi
    rmdir /var/lib/wirelogd 2>/dev/null || true

    if [ -d /run/systemd/system ]; then
        systemctl --system daemon-reload >/dev/null || true
    fi

    if [ -z "$2" ]; then
        # First install: the helper applies the preset policy (or
        # enables unconditionally when no systemctl is available) and
        # records its state, and works without a running manager. The
        # start goes through deb-systemd-invoke, so policy-rc.d can
        # veto it and a manager must be running.
        deb-systemd-helper enable wirelogd.service >/dev/null || true
        if [ -d /run/systemd/system ]; then
            deb-systemd-invoke start wirelogd.service >/dev/null || true
        fi
    else
        # Upgrade: never re-apply the preset policy. Keep the enable
        # state the administrator left on disk and register it with
        # the helper, so a later helper run honours the disk state
        # instead of the preset: the old package enabled the unit
        # through systemctl directly, so the helper carries no state
        # for it, and its enable would fall back to the preset
        # policy, which can flip a unit disabled between the unpack
        # and this configure.
        deb-systemd-helper update-state wirelogd.service \
            >/dev/null || true
        # A running service picks up the new binary and unit; a
        # stopped service stays stopped, enabled or not.
        if [ -d /run/systemd/system ]; then
            deb-systemd-invoke try-restart wirelogd.service \
                >/dev/null || true
        fi
    fi
    ;;
esac
