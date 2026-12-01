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
    case "{{ prefix }}" in
        *=*)
            echo "error: pass the prefix positionally, not name=value:" \
                "just install /usr (got '{{ prefix }}')" >&2
            exit 1
            ;;
    esac
    if [ ! -x {{ binary }} ]; then
        echo "error: {{ binary }} not found; run 'just build' first" >&2
        exit 1
    fi
    install -Dm755 {{ binary }} "{{ prefix }}/bin/{{ binary }}"
    install -Dm644 man/wirelogd.1 "{{ prefix }}/share/man/man1/wirelogd.1"
    install -Dm644 contrib/config.json "{{ prefix }}/share/wirelogd/config.json"
    # The unit ships with the Debian binary path; render ExecStart for
    # this prefix. /etc/systemd/system is on the unit search path of every
    # systemd, independent of the prefix chosen for the other files.
    install -Dm644 contrib/wirelogd.service /etc/systemd/system/wirelogd.service
    sed -i "s|^ExecStart=.*|ExecStart={{ prefix }}/bin/{{ binary }} -config /etc/wirelogd/wirelogd.json|" \
        /etc/systemd/system/wirelogd.service
    grep -qx "ExecStart={{ prefix }}/bin/{{ binary }} -config /etc/wirelogd/wirelogd.json" \
        /etc/systemd/system/wirelogd.service
    # The live configuration is created from the sample only when absent:
    # upgrades and re-installs preserve local configuration.
    install -d -m 0755 /etc/wirelogd
    if [ ! -e /etc/wirelogd/wirelogd.json ]; then
        install -m 0644 "{{ prefix }}/share/wirelogd/config.json" /etc/wirelogd/wirelogd.json
    fi
    if ! getent passwd wirelogd >/dev/null 2>&1; then
        useradd --system --user-group --home-dir /run/wirelogd \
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
# (positional: `just uninstall /opt/wl`). The service account and the
# live configuration under /etc/wirelogd are preserved.
uninstall prefix=prefix:
    #!/bin/sh
    set -e
    case "{{ prefix }}" in
        *=*)
            echo "error: pass the prefix positionally, not name=value:" \
                "just uninstall /usr (got '{{ prefix }}')" >&2
            exit 1
            ;;
    esac
    # Mirror contrib/postinstall-deb.sh: only talk to the manager when
    # systemd runs as PID 1 (see the install recipe).
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now wirelogd.service >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/wirelogd.service
        systemctl daemon-reload
        systemctl reset-failed wirelogd.service >/dev/null 2>&1 || true
    fi
    rm -f "{{ prefix }}/bin/{{ binary }}"
    rm -f "{{ prefix }}/share/man/man1/wirelogd.1"
    rm -f "{{ prefix }}/share/wirelogd/config.json"
    rmdir --ignore-fail-on-non-empty "{{ prefix }}/share/wirelogd" \
        "{{ prefix }}/share/man/man1" "{{ prefix }}/share/man" \
        "{{ prefix }}/share" "{{ prefix }}/bin" "{{ prefix }}" || true
