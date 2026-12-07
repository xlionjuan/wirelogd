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
#     deletes) under /var/lib, and this script lands the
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
unset TAR_OPTIONS

# Debian hooks run serially under dpkg. Each hook must carry these checks
# because preinst runs before the new package payload is available.
state=/var/lib/.wirelogd-config-migration-v1
pending=$state/pending.tar
marker=wirelogd-debian-migration-v1

fail() {
  printf 'wirelogd: %s\n' "$*" >&2
  exit 1
}

exists() {
  [ -e "$1" ] || [ -L "$1" ]
}

trusted_dir() {
  [ ! -L "$1" ] && [ -d "$1" ] || fail "expected a real directory at $1; inspect the path and retry"
  dir_mode=$(stat -c %a -- "$1")
  [ "$(stat -c %u -- "$1")" = 0 ] && [ "$((0$dir_mode & 022))" = 0 ] \
    || fail "$1 must be root-owned and writable only by root; correct its ownership or permissions and retry"
}

private_dir() {
  trusted_dir "$1"
  [ "$dir_mode" = 700 ] && [ ! -L "$1/$marker" ] && [ -f "$1/$marker" ] \
    && [ "$(stat -c '%u:%a:%h:%s' -- "$1/$marker")" = 0:600:1:0 ] \
    || fail "unrecognized migration directory $1; inspect it and move it aside securely before retrying"
}

check_archive() {
  [ ! -L "$1" ] && [ -f "$1" ] \
    && [ "$(stat -c '%u:%a:%h' -- "$1")" = 0:600:1 ] \
    || fail "unrecognized migration archive $1; inspect it securely before retrying"
  members=$(tar -tf "$1") \
    || fail "cannot read migration archive $1; recover it securely before retrying"
  [ "$members" = 'wirelogd/
wirelogd/config.json' ] \
    || fail "incomplete or unrecognized migration archive $1; recover it securely before retrying"
}

check_stage() {
  trusted_dir /
  trusted_dir /var
  trusted_dir /var/lib
  if exists "$state"; then
    private_dir "$state"
  fi
  if exists "$pending"; then
    check_archive "$pending"
  fi
}

check_legacy_stage() {
  legacy_stage=/var/lib/wirelogd/pending-config.json
  if exists "$legacy_stage"; then
    fail "unrecognized legacy stage $legacy_stage; reconcile it with your configuration and move it aside securely before retrying"
  fi
}

trusted_file() {
  [ ! -L "$1" ] && [ -f "$1" ] \
    || fail "expected a regular configuration file at $1; inspect it and retry"
  file_mode=$(stat -c %a -- "$1")
  [ "$(stat -c %u -- "$1")" = 0 ] && [ "$((0$file_mode & 022))" = 0 ] \
    || fail "$1 must be root-owned and writable only by root; inspect its ownership and permissions before retrying"
}

config_dir=/etc/wirelogd
legacy=$config_dir/config.json
live=$config_dir/wirelogd.json

unpack_stage() {
  destination=$1
  shift
  tar --acls --numeric-owner --same-owner --same-permissions --no-recursion \
    -xf "$pending" -C "$destination" "$@" \
    || fail "cannot extract migration archive $pending; recover it securely before retrying"
}

restore_config_dir() (
  # Prepare the restored directory inside a private directory on /etc's
  # filesystem. A visible directory has its final metadata from the start.
  work=$(mktemp -d /etc/.wirelogd-restore.XXXXXXXXXX)
  trap 'rmdir -- "$work/wirelogd" "$work" 2>/dev/null || true' 0
  unpack_stage "$work" wirelogd
  trusted_dir "$work/wirelogd"
  sync -- "$work/wirelogd"
  if ! mv -nT -- "$work/wirelogd" "$config_dir" || [ -d "$work/wirelogd" ]; then
    fail "cannot restore $config_dir; inspect the path and retry"
  fi
  sync -- /etc
)

directory_access() {
  # Compare owner, group, mode and access/default ACLs without requiring
  # a separate ACL tool. Exclude timestamps and process-specific pax names.
  tar --format=pax --acls --numeric-owner --mtime=@0 \
    --pax-option='exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime' \
    --no-recursion -cf "$2" -C "$1" .
}

# Reject unknown members before publishing or consuming the archive.
check_publication_members() {
  publication=$1
  for member in "$publication"/* "$publication"/.[!.]* "$publication"/..?*; do
    if exists "$member"; then
      case "$member" in
        "$publication/$marker"|"$publication/wirelogd") ;;
        *) fail "unrecognized migration publication member $member; inspect it securely" ;;
      esac
    fi
  done
  for member in "$publication/wirelogd"/* "$publication/wirelogd"/.[!.]* "$publication/wirelogd"/..?*; do
    if exists "$member" && [ "$member" != "$publication/wirelogd/config.json" ]; then
      fail "unrecognized migration publication member $member; inspect it securely"
    fi
  done
}

prepare_publication() (
  work=$(mktemp -d "$config_dir/.wirelogd-publish.XXXXXXXXXX")
  trap 'rm -f -- "$work/$marker" "$work/wirelogd/config.json"; rmdir -- "$work/wirelogd" "$work" 2>/dev/null || true' 0
  chmod 00700 -- "$work"
  unpack_stage "$work" wirelogd wirelogd/config.json
  trusted_dir "$work/wirelogd"
  trusted_file "$work/wirelogd/config.json"
  : > "$work/$marker"
  chmod 0600 -- "$work/$marker"
  check_publication_members "$work"
  sync -- "$work/wirelogd/config.json" "$work/wirelogd" "$work/$marker" "$work"
  if ! mv -nT -- "$work" "$ready" || [ -d "$work" ]; then
    fail "cannot prepare publication at $ready; inspect the path and retry"
  fi
  sync -- "$config_dir"
)

publish_migration() (
  umask 077
  # A prepared file lives on the destination filesystem. Its hard link
  # witnesses publication on retry and is tied to this archive generation.
  digest=$(sha256sum < "$pending")
  ready=$config_dir/.wirelogd-publish-v1.${digest%% *}
  candidate=$ready/wirelogd/config.json
  # A preserved symlink into the old package's removed file cannot serve
  # the configuration. Keep both the symlink and archive for recovery.
  # The resolution status is explicit: a failing realpath must not be
  # mistaken for an unrelated target that the preserve path may keep.
  if [ -L "$live" ]; then
    if ! target=$(realpath -m -- "$live"); then
      fail "cannot resolve $live; recover it securely before retrying"
    fi
    if [ "$target" = "$config_dir/config.json" ] && [ ! -f "$live" ]; then
      fail "$live points to the removed legacy configuration; restore its target or reconcile $pending securely before retrying"
    fi
  fi
  if ! exists "$ready"; then
    if exists "$live"; then
      printf 'wirelogd: preserving %s and the legacy archive %s; reconcile them securely\n' "$live" "$pending" >&2
      exit 0
    fi
    prepare_publication
  fi
  private_dir "$ready"
  trusted_dir "$ready/wirelogd"
  trusted_file "$candidate"
  check_publication_members "$ready"

  if ! exists "$live"; then
    access=$(mktemp -d "$config_dir/.wirelogd-access.XXXXXXXXXX")
    trap 'rm -f -- "$access/old" "$access/current"; rmdir -- "$access"' 0
    directory_access "$ready/wirelogd" "$access/old"
    directory_access "$config_dir" "$access/current"
    cmp -s -- "$access/old" "$access/current" \
      || fail "$config_dir access differs from the archived directory; review it and $pending securely before retrying"
    ln -T -- "$candidate" "$live" \
      || fail "cannot publish at $live; inspect the destination and retry with $pending retained"
  fi
  if [ -L "$live" ] || [ ! "$live" -ef "$candidate" ]; then
    printf 'wirelogd: preserving %s and the legacy archive %s; reconcile them securely\n' "$live" "$pending" >&2
    exit 0
  fi

  # Flush the link and the directory (including a recreated directory's
  # entry in /etc) before deleting the only portable copy.
  sync -- "$live" "$config_dir" /etc
  rm -- "$pending"
  sync -- "$state"
  rm -- "$candidate" "$ready/$marker"
  rmdir -- "$ready/wirelogd" "$ready"
)

# An administrator's full override or drop-in whose ExecStart still
# references the legacy configuration makes the restart fail with a
# missing file once the legacy path is gone: detect it so configure can
# stop before enabling, starting or restarting the service.
check_legacy_unit_override() {
  systemctl --system cat wirelogd.service 2>/dev/null |
    grep -qF -- "$legacy"
}

bootstrap_config() (
  umask 077
  work=$(mktemp -d "$config_dir/.wirelogd-publish.XXXXXXXXXX")
  config_tmp=$work/config
  trap 'rm -f -- "$config_tmp"; rmdir -- "$work"' 0
  if [ -f /usr/share/wirelogd/config.json ]; then
    install -m 0644 /usr/share/wirelogd/config.json "$config_tmp"
  else
    printf '%s\n' \
      '{' \
      '  "debug": false,' \
      '  "log_destination": "stdout",' \
      '  "log_format": "json",' \
      '  "refresh": 5,' \
      '  "timeout": 300' \
      '}' > "$config_tmp"
    chmod 0644 "$config_tmp"
  fi
  sync -- "$config_tmp"
  ln -T -- "$config_tmp" "$live" \
    || fail "cannot publish at $live; inspect the destination and retry"
  sync -- "$config_dir" /etc
)

case "$1" in
configure)
  if ! getent group wirelogd >/dev/null 2>&1; then
    groupadd --system wirelogd
  fi
  if ! getent passwd wirelogd >/dev/null 2>&1; then
    useradd --system --gid wirelogd --home-dir /run/wirelogd \
      --shell /usr/sbin/nologin wirelogd
  fi

  check_stage
  check_legacy_stage
  trusted_dir /etc
  if exists "$config_dir"; then
    trusted_dir "$config_dir"
  elif exists "$pending"; then
    restore_config_dir
  else
    mkdir -m 0755 -- "$config_dir"
  fi
  if exists "$pending"; then
    publish_migration
  elif ! exists "$live"; then
    if exists "$config_dir/config.json"; then
      fail "legacy configuration $config_dir/config.json has no migration archive; recover it at $live before retrying"
    fi
    for orphan in "$config_dir"/.wirelogd-publish-v1.*; do
      if exists "$orphan"; then
        fail "found publication state at $orphan with no archive or live file; inspect it securely before retrying"
      fi
    done
    bootstrap_config
  fi

  if [ -d /run/systemd/system ]; then
    systemctl --system daemon-reload >/dev/null || true
  fi

  # The legacy file is normally gone by now: dpkg's unpack removed it
  # after the preinst staged it. A unit override or drop-in that still
  # reads it would make the next restart fail with a missing
  # configuration and drop the audit service, so stop configure and let
  # the administrator repoint the override before any start or restart.
  if [ -d /run/systemd/system ] && [ ! -e "$legacy" ] \
    && check_legacy_unit_override; then
    fail "a wirelogd.service override or drop-in still references the removed $legacy; repoint it to $live, then run 'dpkg --configure wirelogd' to retry"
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
