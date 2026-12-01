#!/bin/sh
# Debian postinst for wirelogd, wired as the nfpm postinstall script.
#
# Design:
#   - The dedicated service account is created on demand. Nothing depends
#     on /etc/wireguard, setfacl, or a sudoers rule: kernel WireGuard
#     queries only need CAP_NET_ADMIN, which the systemd unit grants the
#     account through ambient capabilities.
#   - /etc/wirelogd/config.json is the package-managed sample that dpkg
#     refreshes on every upgrade. The live configuration the service
#     reads is /etc/wirelogd/wirelogd.json: it is created from the sample
#     once and never touched again, so upgrades preserve local
#     configuration.
#   - First install enables and starts the service; an upgrade reloads
#     the manager and restarts the service only while it is running.
set -e

case "$1" in
configure)
    if ! getent passwd wirelogd >/dev/null 2>&1; then
        useradd --system --user-group --home-dir /run/wirelogd \
            --shell /usr/sbin/nologin wirelogd
    fi

    if [ ! -e /etc/wirelogd/wirelogd.json ]; then
        install -d -m 0755 /etc/wirelogd
        if [ -f /etc/wirelogd/config.json ]; then
            install -m 0644 /etc/wirelogd/config.json \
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

    # deb-systemd-helper is idempotent and honours the administrator's
    # disable state; deb-systemd-invoke starts the service through
    # policy-rc.d.
    deb-systemd-helper enable wirelogd.service >/dev/null || true

    if [ -z "$2" ]; then
        # First install.
        if [ -d /run/systemd/system ]; then
            deb-systemd-invoke start wirelogd.service >/dev/null || true
        fi
    else
        # Upgrade: a running service picks up the new binary and unit; a
        # stopped or disabled service is left exactly as it is.
        if [ -d /run/systemd/system ]; then
            deb-systemd-invoke try-restart wirelogd.service \
                >/dev/null || true
        fi
    fi
    ;;
esac
