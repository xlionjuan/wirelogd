# justfile for wirelogd
#
# Common commands:
#   just           - run the default recipe (test)
#   just verify    - full pipeline: deps, fmt-check, vet, lint, mod-tidy,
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

# Install the built executable, manual page, sample configuration and
# systemd unit under the given prefix. The prefix is positional:
# `just install` uses /usr/local, `just install /usr` installs elsewhere.
# The recipe references the existing build artifact: run `just build`
# first, then run this recipe as root when the target paths need it
# (for example `sudo just install`).
install prefix=prefix:
    #!/bin/sh
    set -e
    # The prefix reaches shell code, a sed replacement and the unit's
    # ExecStart line; only a non-empty absolute path of plain
    # characters is safe at all three layers. quote() makes the
    # assignment inert for the shell; the whitelist then rejects
    # anything another layer could reinterpret ('wire log' would split
    # ExecStart, 'a&b' would repeat the sed match, '' would aim rm at
    # /bin, 'opt/wl' is not a path systemd accepts), and the root
    # boundary below rejects / and //-leading prefixes, which resolve
    # into the distribution's merged /usr tree (//bin is /usr/bin).
    prefix={{ quote(prefix) }}
    case "$prefix" in
        *=*)
            echo "error: pass the prefix positionally, not name=value:" \
                "just install /usr (got '$prefix')" >&2
            exit 1
            ;;
    esac
    case "$prefix" in
        ''|*[!A-Za-z0-9/._+-]*)
            echo "error: invalid prefix '$prefix': use a non-empty" \
                "absolute path of letters, digits and / . _ + -" >&2
            exit 1
            ;;
    esac
    case "$prefix" in
        /*) ;;
        *)
            echo "error: invalid prefix '$prefix': it must start with /" >&2
            exit 1
            ;;
    esac
    case "$prefix" in
        /|//*)
            echo "error: invalid prefix '$prefix': refusing / and" \
                "//-leading prefixes, which resolve into the" \
                "distribution's merged /usr tree (//bin is /usr/bin)" >&2
            exit 1
            ;;
    esac
    if [ ! -x {{ binary }} ]; then
        echo "error: {{ binary }} not found; run 'just build' first" >&2
        exit 1
    fi
    install -Dm755 {{ binary }} "$prefix/bin/{{ binary }}"
    install -Dm644 man/wirelogd.1 "$prefix/share/man/man1/wirelogd.1"
    install -Dm644 contrib/config.json "$prefix/share/wirelogd/config.json"
    # The unit ships with the Debian binary path; render ExecStart for
    # this prefix. /etc/systemd/system is on the unit search path of every
    # systemd, independent of the prefix chosen for the other files.
    install -Dm644 contrib/wirelogd.service /etc/systemd/system/wirelogd.service
    sed -i "s|^ExecStart=.*|ExecStart=$prefix/bin/{{ binary }} -config /etc/wirelogd/wirelogd.json|" \
        /etc/systemd/system/wirelogd.service
    grep -qx "ExecStart=$prefix/bin/{{ binary }} -config /etc/wirelogd/wirelogd.json" \
        /etc/systemd/system/wirelogd.service
    # The live configuration is created only when absent: upgrades and
    # re-installs preserve it, and a legacy /etc/wirelogd/config.json
    # (the old installation's live configuration) is adopted before the
    # packaged sample, mirroring the Debian preinst migration. A
    # dangling symlink in its place counts as present and is never
    # replaced, and the migration keeps the old file's own mode and
    # ownership (cp -p) instead of relaxing it, just as it leaves the
    # mode of an existing /etc/wirelogd directory untouched.
    [ -d /etc/wirelogd ] || install -d -m 0755 /etc/wirelogd
    if [ ! -e /etc/wirelogd/wirelogd.json ] \
        && [ ! -L /etc/wirelogd/wirelogd.json ]; then
        if [ -f /etc/wirelogd/config.json ]; then
            cp -p /etc/wirelogd/config.json \
                /etc/wirelogd/wirelogd.json
        else
            install -m 0644 "$prefix/share/wirelogd/config.json" \
                /etc/wirelogd/wirelogd.json
        fi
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
    case "$prefix" in
        *=*)
            echo "error: pass the prefix positionally, not name=value:" \
                "just uninstall /usr (got '$prefix')" >&2
            exit 1
            ;;
    esac
    case "$prefix" in
        ''|*[!A-Za-z0-9/._+-]*)
            echo "error: invalid prefix '$prefix': use a non-empty" \
                "absolute path of letters, digits and / . _ + -" >&2
            exit 1
            ;;
    esac
    case "$prefix" in
        /*) ;;
        *)
            echo "error: invalid prefix '$prefix': it must start with /" >&2
            exit 1
            ;;
    esac
    case "$prefix" in
        /|//*)
            echo "error: invalid prefix '$prefix': refusing / and" \
                "//-leading prefixes, which resolve into the" \
                "distribution's merged /usr tree (//bin is /usr/bin)" >&2
            exit 1
            ;;
    esac
    # Mirror contrib/postinstall-deb.sh: only talk to the manager when
    # systemd runs as PID 1 (see the install recipe).
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now wirelogd.service >/dev/null 2>&1 || true
    fi
    # The unit file is a plain file installed by `install`: remove it
    # whether or not a manager is running. rm needs no manager, and
    # leaving the unit behind would keep a stale service definition on
    # systems without one.
    rm -f /etc/systemd/system/wirelogd.service
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        systemctl reset-failed wirelogd.service >/dev/null 2>&1 || true
    fi
    rm -f "$prefix/bin/{{ binary }}"
    rm -f "$prefix/share/man/man1/wirelogd.1"
    rm -f "$prefix/share/wirelogd/config.json"
    rmdir --ignore-fail-on-non-empty "$prefix/share/wirelogd" \
        "$prefix/share/man/man1" "$prefix/share/man" \
        "$prefix/share" "$prefix/bin" "$prefix" || true
