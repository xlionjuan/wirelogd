#!/bin/sh
# Debian postrm for wirelogd, wired as the nfpm postremove script.
# It only manages the transient migration staging area under
# /var/lib/wirelogd: the live configuration under /etc/wirelogd is
# the administrator's and is never touched by package scripts.
set -e

case "$1" in
abort-upgrade)
    # The new preinst staged the legacy configuration for migration,
    # but the unpack failed and the old version stays installed: the
    # stage is not needed any more, and a retry re-captures the old
    # file (which the failed unpack left in place) on its own.
    rm -f /var/lib/wirelogd/pending-config.json
    rmdir /var/lib/wirelogd 2>/dev/null || true
    ;;
purge)
    # Purging drops the staging area outright, covering a package
    # that was removed while unpacked-but-unconfigured (no postinst
    # ever consumed the stage) as well as any aborted attempt. The
    # live configuration under /etc/wirelogd survives the purge by
    # design.
    rm -rf /var/lib/wirelogd
    ;;
esac
