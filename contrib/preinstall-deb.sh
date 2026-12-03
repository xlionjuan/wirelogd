#!/bin/sh
# Debian preinst for wirelogd, wired as the nfpm preinstall script.
# dpkg runs it before unpacking, so it is the only maintainer script
# that can still observe state owned by the previous version.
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

case "$1" in
upgrade)
  # Unpack can remove the old regular package file and its directory.
  # Commit one private archive containing the file and directory metadata
  # before allowing dpkg to proceed. A failed refresh leaves the earlier
  # archive intact.
  check_stage
  check_legacy_stage
  trusted_dir /etc
  legacy_dir=/etc/wirelogd
  legacy=$legacy_dir/config.json
  if exists "$legacy_dir"; then
    trusted_dir "$legacy_dir"
  fi
  if ! exists "$legacy"; then
    exit 0
  fi
  trusted_file "$legacy"
  # Recapture the current legacy file even when a live path exists.
  # An aborted unpack can leave all three paths present; refreshing the
  # private archive preserves intervening legacy edits without replacing
  # the administrator's live configuration or any publication witness.

  umask 077
  work_parent=/var/lib
  if exists "$state"; then
    work_parent=$state
  fi
  work=$(mktemp -d "$work_parent/.wirelogd-stage.XXXXXXXXXX")
  trap 'rm -f -- "$work/$marker" "$work/pending.tar" "$work/previous.tar"; rmdir -- "$work" 2>/dev/null || true' 0
  chmod 00700 -- "$work"
  tar --format=pax --acls --numeric-owner \
    --pax-option='exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime' \
    --no-recursion -cf "$work/pending.tar" -C /etc wirelogd wirelogd/config.json
  chmod 0600 -- "$work/pending.tar"
  check_archive "$work/pending.tar"
  sync -- "$work/pending.tar"
  if exists "$state"; then
    if exists "$pending" && ! cmp -s -- "$pending" "$work/pending.tar"; then
      # Preserve the earlier generation before replacing the active archive.
      # A deterministic name permits retry without overwriting unknown data.
      digest=$(sha256sum < "$pending")
      previous=$state/previous-${digest%% *}.tar
      if exists "$previous"; then
        check_archive "$previous"
        cmp -s -- "$pending" "$previous" \
          || fail "conflicting migration archive $previous; inspect it securely before retrying"
      else
        cp -p -- "$pending" "$work/previous.tar"
        check_archive "$work/previous.tar"
        sync -- "$work/previous.tar"
        if ! mv -nT -- "$work/previous.tar" "$previous" || exists "$work/previous.tar"; then
          fail "cannot preserve migration archive at $previous; inspect it securely before retrying"
        fi
        sync -- "$state"
      fi
    fi
    mv -fT -- "$work/pending.tar" "$pending"
    sync -- "$state"
  else
    : > "$work/$marker"
    chmod 0600 -- "$work/$marker"
    sync -- "$work/$marker" "$work"
    if ! mv -nT -- "$work" "$state" || [ -d "$work" ]; then
      fail "cannot create migration directory $state; inspect it and retry"
    fi
    sync -- /var/lib
  fi
  ;;
esac
