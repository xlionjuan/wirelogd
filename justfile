# justfile for wirelogd
#
# Common commands:
#   just           - run the default recipe (test)
#   just verify    - full pipeline: mod-tidy, deps, fmt-check, vet, lint,
#                    build, test, vulncheck
#   just clean     - remove build artifacts
#
# CI jobs (.github/workflows/ci.yml and e2e.yml) call these recipes
# directly, so local and CI checks are the same commands. See
# docs/agents/verification.md for the recipe-to-job mapping.

binary := "wirelogd"
version := `git describe --always --dirty`

# Installation prefix for the install and uninstall recipes. /usr/local
# keeps a source install separate from distribution-managed files; /usr
# matches the Debian package layout.
prefix := "/usr/local"

# Run tests (default)
default: test

# Build the binary with the version from git
build:
    go build -ldflags="-s -w -X 'main.version={{ version }}'" -o {{ binary }} .

# Run unit tests with the race detector
test:
    go test -race -shuffle=on ./...

# Run E2E tests (build tag `e2e`; privileged environment, manual only)
test-e2e:
    go test -race -tags=e2e -count=1 ./...

# Run golangci-lint
lint:
    golangci-lint run --timeout 5m

# Check formatting without rewriting files
fmt-check:
    golangci-lint fmt --diff

# Apply formatting (mutating; do not use in CI or verification)
format:
    golangci-lint fmt

# Run go vet
vet:
    go vet ./...

# Run govulncheck
vulncheck:
    go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

# Download and verify module dependencies
deps: mod-download mod-verify

# Download module dependencies
mod-download:
    go mod download

# Verify module checksums
mod-verify:
    go mod verify

# Check that go.mod and go.sum are tidy without rewriting them
mod-tidy:
    go mod tidy -diff

# Full verification pipeline (completion gate). mod-tidy runs before deps so
# that dependency downloads cannot mask an untidy go.mod/go.sum.
verify: mod-tidy deps fmt-check vet lint build test vulncheck

# Remove build artifacts
clean:
    rm -f {{ binary }}

# Install the built executable, manual page and sample configuration
# under the given prefix; the systemd unit always goes to
# /etc/systemd/system/wirelogd.service, independently of the prefix.
# The prefix is positional:
# `just install` uses /usr/local, `just install /usr` installs elsewhere.
# The recipe references the existing build artifact: run `just build`
# first, then run this recipe as root when the target paths need it
# (for example `sudo just install`).
install prefix=prefix:
    #!/bin/sh
    set -e
    # quote() protects the shell; the shared guard protects ExecStart,
    # sed and the root boundary before any installation side effects.
    prefix={{ quote(prefix) }}
    sh contrib/check-install-prefix.sh "$prefix" install
    if [ ! -x {{ binary }} ]; then
        echo "error: {{ binary }} not found; run 'just build' first" >&2
        exit 1
    fi
    # Compare content and access metadata (numeric owner/group, mode and
    # POSIX ACL), without depending on getfacl. Normalize archive names and
    # volatile timestamps; the temporary archives remain private.
    same_source_config() (
        umask 077
        unset TAR_OPTIONS
        compare_dir=$(mktemp -d "$(dirname -- "$1")/.wirelogd-compare.XXXXXXXXXX") || exit 1
        trap 'rm -f -- "$compare_dir/legacy.tar" "$compare_dir/candidate.tar"; rmdir -- "$compare_dir" 2>/dev/null || true' 0
        for item in legacy candidate; do
            if [ "$item" = legacy ]; then file=$1; else file=$2; fi
            tar --format=pax --acls --numeric-owner --mtime=@0 \
                --pax-option='exthdr.name=PaxHeaders/config,delete=atime,delete=ctime' \
                --transform='s|.*|config|' -cf "$compare_dir/$item.tar" \
                -C "$(dirname -- "$file")" "$(basename -- "$file")" || exit 1
        done
        cmp -s -- "$compare_dir/legacy.tar" "$compare_dir/candidate.tar"
    )
    # The live configuration is created only when absent: upgrades and
    # re-installs preserve it, and a legacy /etc/wirelogd/config.json
    # (the old installation's live configuration) is adopted before the
    # packaged sample, mirroring the Debian preinst migration. A
    # dangling symlink in its place counts as present and is never
    # replaced, and the migration keeps the old file's own mode and
    # ownership (cp -p) instead of relaxing it, just as it leaves the
    # mode of an existing /etc/wirelogd directory untouched.
    (
        fail() {
            printf 'wirelogd: %s\n' "$*" >&2
            exit 1
        }
        trusted_path() {
            mode=$(stat -c %a -- "$1")
            [ "$(stat -c %u -- "$1")" = 0 ] && [ "$((0$mode & 022))" = 0 ] \
                || fail "$1 must be root-owned and writable only by root; inspect it before retrying"
        }
        check_source_members() {
            for member in "$1"/* "$1"/.[!.]* "$1"/..?*; do
                if [ -e "$member" ] || [ -L "$member" ]; then
                    case "$member" in
                        "$1/config"|"$1/wirelogd-source-migration-v1") ;;
                        *) fail "unrecognized source migration member $member; inspect it securely" ;;
                    esac
                fi
            done
        }
        config_dir=/etc/wirelogd
        legacy=$config_dir/config.json
        live=$config_dir/wirelogd.json
        [ ! -L /etc ] && [ -d /etc ] || fail "inspect /etc before retrying; a real directory is required"
        trusted_path /
        trusted_path /etc
        # Check before creating /etc/wirelogd: its old access metadata may
        # still need to be restored by Debian configure.
        if [ ! -e "$live" ] && [ ! -L "$live" ]; then
            migration_state=/var/lib/.wirelogd-config-migration-v1
            if [ -L "$migration_state" ] || [ -e "$migration_state/pending.tar" ] \
                || [ -L "$migration_state/pending.tar" ] \
                || [ -e /var/lib/wirelogd/pending-config.json ] \
                || [ -L /var/lib/wirelogd/pending-config.json ]; then
                fail "Debian migration state is pending; complete or reconcile it before source installation"
            fi
        fi
        if [ -e "$config_dir" ] || [ -L "$config_dir" ]; then
            [ ! -L "$config_dir" ] && [ -d "$config_dir" ] \
                || fail "inspect $config_dir before retrying; a real directory is required"
        else
            mkdir -m 0755 -- "$config_dir"
        fi
        trusted_path "$config_dir"
        # Retirements are checked before touching them. A marked private
        # directory is ours only when it contains no unknown members and,
        # if its candidate remains, that candidate is the live inode.
        # An empty unmarked directory is inert: it may be an interrupted
        # final rmdir, but cannot safely be distinguished from admin data.
        for retired in "$config_dir"/.wirelogd-source-retired.*; do
            if [ ! -e "$retired" ] && [ ! -L "$retired" ]; then
                continue
            fi
            [ ! -L "$retired" ] && [ -d "$retired" ] \
                || fail "unrecognized source retirement $retired; inspect it securely"
            retirement_marker=$retired/wirelogd-source-migration-v1
            retirement_candidate=$retired/config
            retirement_has_member=false
            for member in "$retired"/* "$retired"/.[!.]* "$retired"/..?*; do
                if [ -e "$member" ] || [ -L "$member" ]; then
                    retirement_has_member=true
                    case "$member" in
                        "$retirement_marker"|"$retirement_candidate") ;;
                        *) fail "unrecognized source retirement member $member; inspect it securely" ;;
                    esac
                fi
            done
            if [ "$retirement_has_member" = false ]; then
                continue
            fi
            trusted_path "$retired"
            [ "$(stat -c %a -- "$retired")" = 700 ] \
                && [ ! -L "$retirement_marker" ] && [ -f "$retirement_marker" ] \
                && [ "$(stat -c '%u:%a:%h:%s' -- "$retirement_marker")" = 0:600:1:0 ] \
                || fail "unrecognized source retirement $retired; inspect it securely"
            if [ -L "$legacy" ] || [ ! -f "$legacy" ] || [ -L "$live" ] || [ ! -f "$live" ] \
                || ! same_source_config "$legacy" "$live"; then
                fail "retired source migration state $retired needs secure reconciliation with $legacy and $live"
            fi
            if [ -e "$retirement_candidate" ] || [ -L "$retirement_candidate" ]; then
                [ ! -L "$retirement_candidate" ] && [ -f "$retirement_candidate" ] \
                    && [ "$live" -ef "$retirement_candidate" ] \
                    || fail "unrecognized source retirement candidate $retirement_candidate; inspect it securely"
                trusted_path "$retirement_candidate"
                rm -- "$retirement_candidate"
            fi
            rm -- "$retirement_marker"
            rmdir -- "$retired"
        done
        # A private hard-link witness distinguishes our interrupted legacy
        # publication from an administrator-provided live path.
        ready=$config_dir/.wirelogd-source-publish-v1
        candidate=$ready/config
        marker=$ready/wirelogd-source-migration-v1
        if [ -e "$ready" ] || [ -L "$ready" ]; then
            [ ! -L "$ready" ] && [ -d "$ready" ] \
                || fail "unrecognized source migration state $ready; inspect it securely"
            trusted_path "$ready"
            [ "$(stat -c %a -- "$ready")" = 700 ] \
                && [ ! -L "$marker" ] && [ -f "$marker" ] \
                && [ "$(stat -c '%u:%a:%h:%s' -- "$marker")" = 0:600:1:0 ] \
                && [ ! -L "$candidate" ] && [ -f "$candidate" ] \
                || fail "unrecognized source migration state $ready; inspect it securely"
            trusted_path "$candidate"
            check_source_members "$ready"
        fi
        if [ -e "$live" ] || [ -L "$live" ]; then
            if [ ! -L "$live" ] && [ -f "$candidate" ] && [ "$live" -ef "$candidate" ]; then
                if [ -L "$legacy" ] || [ ! -f "$legacy" ] || ! same_source_config "$legacy" "$candidate"; then
                    fail "interrupted source migration differs from $legacy; reconcile $live and $ready securely before retrying"
                fi
            fi
            exit 0
        fi
        umask 077
        # A private directory prevents partially copied, permissive
        # legacy files from being exposed after an interrupted install.
        work=$(mktemp -d "$config_dir/.wirelogd-publish.XXXXXXXXXX")
        config_tmp=$work/config
        trap 'rm -f -- "$config_tmp" "$work/wirelogd-source-migration-v1"; rmdir -- "$work" 2>/dev/null || true' 0
        chmod 00700 -- "$work"
        if [ -e "$legacy" ] || [ -L "$legacy" ]; then
            [ ! -L "$legacy" ] && [ -f "$legacy" ] \
                || fail "inspect $legacy before retrying; a regular file is required"
            trusted_path "$legacy"
            if [ -d "$ready" ]; then
                same_source_config "$legacy" "$candidate" \
                    || fail "interrupted source migration differs from $legacy; reconcile $ready securely before retrying"
            else
                cp --preserve=mode,ownership,timestamps -- "$legacy" "$config_tmp"
                : > "$work/wirelogd-source-migration-v1"
                chmod 0600 -- "$work/wirelogd-source-migration-v1"
                check_source_members "$work"
                sync -- "$config_tmp" "$work/wirelogd-source-migration-v1" "$work"
                if ! mv -nT -- "$work" "$ready" || [ -d "$work" ]; then
                    fail "cannot prepare source migration at $ready; inspect it securely"
                fi
                sync -- "$config_dir"
            fi
            if [ -L "$legacy" ] || [ ! -f "$legacy" ] || ! same_source_config "$legacy" "$candidate"; then
                fail "legacy configuration changed before publication; reconcile $legacy and $ready securely before retrying"
            fi
            check_source_members "$ready"
            ln -T -- "$candidate" "$live" \
                || fail "cannot publish at $live; inspect the destination and retry"
        else
            [ ! -d "$ready" ] || fail "interrupted source migration has no legacy file; reconcile $ready securely"
            install -m 0644 contrib/config.json "$config_tmp"
            sync -- "$config_tmp"
            ln -T -- "$config_tmp" "$live" \
                || fail "cannot publish at $live; inspect the destination and retry"
        fi
        sync -- "$config_dir" /etc
    )
    # Do not replace the executable or unit until configuration validation
    # and publication have succeeded.
    # Prepare the executable privately before the late configuration check.
    # Treat final destinations as files, never as target directories.
    # Publication is a same-filesystem rename, so a failed or partial
    # write can only leave the staged copy behind, never a truncated
    # executable for the existing unit to point at.
    if [ ! -d "$prefix/bin" ]; then
        install -d -m 0755 "$prefix/bin"
    fi
    binary_work=$(mktemp -d "$prefix/bin/.wirelogd-binary.XXXXXXXXXX")
    binary_tmp=$binary_work/$(basename -- {{ quote(binary) }})
    trap 'rm -f -- "$binary_tmp"; rmdir -- "$binary_work" 2>/dev/null || true' 0
    chmod 00700 -- "$binary_work"
    install -Dm755 {{ binary }} "$binary_tmp"
    install -D -T -m 0644 man/wirelogd.1 "$prefix/share/man/man1/wirelogd.1"
    install -D -T -m 0644 contrib/config.json "$prefix/share/wirelogd/config.json"
    # The old unit may still read the legacy file. Recheck immediately
    # before changing it, including edits made during artifact installs.
    source_ready=/etc/wirelogd/.wirelogd-source-publish-v1
    source_candidate=$source_ready/config
    source_live=/etc/wirelogd/wirelogd.json
    source_legacy=/etc/wirelogd/config.json
    if [ ! -L "$source_live" ] && [ -f "$source_candidate" ] \
        && [ "$source_live" -ef "$source_candidate" ]; then
        if [ -L "$source_legacy" ] || [ ! -f "$source_legacy" ] \
            || ! same_source_config "$source_legacy" "$source_candidate"; then
            echo "wirelogd: legacy configuration changed during source install; reconcile $source_live and $source_ready securely" >&2
            exit 1
        fi
    fi
    # Flush the staged copy before the rename; the rename itself carries
    # the same executable and mode (0755 from the staging install).
    sync -- "$binary_tmp"
    mv -fT -- "$binary_tmp" "$prefix/bin/{{ binary }}"
    rmdir -- "$binary_work"
    trap - 0
    # Render and validate privately on the unit's filesystem before the
    # atomic single-file replacement. A failed render leaves the old unit.
    (
        umask 077
        mkdir -p -- /etc/systemd/system
        unit_work=$(mktemp -d /etc/systemd/system/.wirelogd-unit.XXXXXXXXXX)
        unit_tmp=$unit_work/wirelogd.service
        trap 'rm -f -- "$unit_tmp"; rmdir -- "$unit_work" 2>/dev/null || true' 0
        chmod 0700 -- "$unit_work"
        install -m 0644 contrib/wirelogd.service "$unit_tmp"
        sed -i "s|^ExecStart=.*|ExecStart=$prefix/bin/{{ binary }} -config /etc/wirelogd/wirelogd.json|" "$unit_tmp"
        grep -qx "ExecStart=$prefix/bin/{{ binary }} -config /etc/wirelogd/wirelogd.json" "$unit_tmp"
        mv -fT -- "$unit_tmp" /etc/systemd/system/wirelogd.service
    )
    # Only remove our recognized witness after the unit uses the new
    # live path. Never remove an independently supplied live file.
    if [ ! -L "$source_live" ] && [ -f "$source_candidate" ] \
        && [ "$source_live" -ef "$source_candidate" ]; then
        source_marker=$source_ready/wirelogd-source-migration-v1
        [ ! -L "$source_ready" ] && [ -d "$source_ready" ] \
            && [ ! -L "$source_marker" ] && [ -f "$source_marker" ] \
            && [ "$(stat -c '%u:%a:%h:%s' -- "$source_marker")" = 0:600:1:0 ] \
            || { echo "wirelogd: unrecognized source migration state $source_ready; inspect it securely" >&2; exit 1; }
        # Retire the complete witness atomically before deleting either
        # member. An interrupted cleanup leaves a private scratch copy,
        # not a half-recognizable active witness that blocks retries.
        retired=$(mktemp -d /etc/wirelogd/.wirelogd-source-retired.XXXXXXXXXX)
        rmdir -- "$retired"
        if ! mv -nT -- "$source_ready" "$retired" || [ -d "$source_ready" ]; then
            echo "wirelogd: cannot retire source migration state $source_ready; inspect it securely" >&2
            exit 1
        fi
        rm -- "$retired/config" "$retired/wirelogd-source-migration-v1"
        rmdir -- "$retired"
    fi
    # A pre-existing wirelogd group or account must not break the
    # install: ensure both halves exist independently. A lone group
    # would make useradd --user-group fail, a lone account would leave
    # the unit's Group= unresolved.
    if ! getent group wirelogd >/dev/null 2>&1; then
        groupadd --system wirelogd
    fi
    if ! getent passwd wirelogd >/dev/null 2>&1; then
        useradd --system --gid wirelogd --home-dir /run/wirelogd \
            --shell /usr/sbin/nologin wirelogd
    fi
    # Mirror contrib/postinstall-deb.sh: /run/systemd/system exists only
    # when systemd runs as PID 1. systemctl may be installed while no
    # manager is running (containers, chroots); skip the manager steps
    # instead of failing under set -e.
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        systemctl enable --now wirelogd.service
    else
        echo "note: systemd not available; the unit is installed but not enabled" >&2
    fi

# Uninstall the files installed by `install` under the given prefix
# (positional: `just uninstall /opt/wl`; pass the same prefix you
# installed with). The service account and the live configuration
# under /etc/wirelogd are preserved.
uninstall prefix=prefix:
    #!/bin/sh
    set -e
    prefix={{ quote(prefix) }}
    sh contrib/check-install-prefix.sh "$prefix" uninstall
    # Mirror contrib/postinstall-deb.sh: only talk to the manager when
    # systemd runs as PID 1 (see the install recipe).
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now wirelogd.service >/dev/null 2>&1 || true
    fi
    # The unit file ends up as a plain regular file (the install recipe
    # stages it privately and places it with mv -fT): remove it whether
    # or not a manager is running. rm needs no manager, and leaving the
    # unit behind would keep a stale service definition on systems
    # without one. File cleanup completes before talking to the manager
    # again: a failing daemon-reload then leaves a fully uninstalled
    # prefix behind instead of a half-removed result, and its error is
    # still what fails the recipe.
    rm -f /etc/systemd/system/wirelogd.service
    rm -f "$prefix/bin/{{ binary }}"
    rm -f "$prefix/share/man/man1/wirelogd.1"
    rm -f "$prefix/share/wirelogd/config.json"
    rmdir --ignore-fail-on-non-empty "$prefix/share/wirelogd" \
        "$prefix/share/man/man1" "$prefix/share/man" \
        "$prefix/share" "$prefix/bin" "$prefix" || true
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        systemctl reset-failed wirelogd.service >/dev/null 2>&1 || true
    fi
