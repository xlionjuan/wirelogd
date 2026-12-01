#!/bin/sh
# Debian preinst for wirelogd, wired as the nfpm preinstall script.
# dpkg runs it before unpacking, so it is the only maintainer script
# that can still observe state owned by the previous version.
set -e

case "$1" in
upgrade)
    # Legacy configuration migration. The old package ships its live
    # configuration as /etc/wirelogd/config.json, a regular package
    # file (not a conffile). The new package no longer lists that
    # path -- the sample moved to /usr/share/wirelogd/config.json --
    # so unpacking this version deletes the old file outright, with
    # no new package file written in its place. Capture it here,
    # while it still exists and the old version still reads it.
    #
    # The copy is staged under /var/lib/wirelogd rather than written
    # straight to the live path: if the unpack fails, dpkg leaves the
    # old version installed and a retry re-runs this script, and a
    # copy already landed at /etc/wirelogd/wirelogd.json would survive
    # as a stale snapshot, shadowing edits the administrator made to
    # the still-running old configuration in between. Staging keeps
    # the migration retryable: every attempt re-captures the old file
    # as it is then, the postinst lands the staged copy only when no
    # live configuration exists, and the postrm abort-upgrade
    # discards a stage that will never be landed.
    #
    # cp -p keeps the file's own mode and ownership: the migration
    # must not relax (or tighten) the administrator's permissions.
    if [ -f /etc/wirelogd/config.json ]; then
        [ -d /var/lib/wirelogd ] \
            || install -d -m 0755 /var/lib/wirelogd
        cp -p /etc/wirelogd/config.json \
            /var/lib/wirelogd/pending-config.json
    fi
    ;;
esac
