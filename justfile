# justfile for wirelogd
#
# Common commands:
#   just             - run the default recipe (test)
#   just verify      - full pipeline: mod-tidy, deps, fmt-check, vet, lint,
#                      build, test, vulncheck
#   just install     - install wirelogd, man page, config, and systemd unit
#   just uninstall   - remove installed wirelogd files and systemd unit
#   just clean       - remove build artifacts
#
# CI jobs (.github/workflows/ci.yml and release.yml) call these recipes
# directly, so local and CI checks are the same commands. See
# docs/agents/verification.md for the recipe-to-job mapping.

binary := "wirelogd"
version := `git describe --always --dirty`
prefix := "/usr/local"

# Run tests (default)
default: test

# Build the binary with the version from git
build:
    go build -ldflags="-s -w -X 'main.version={{ version }}'" -o {{ binary }} .

# Run unit tests with the race detector
test:
    go test -race -shuffle=on ./...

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

# Install wirelogd, man page, sample config, and systemd unit
install prefix=prefix:
    #!/usr/bin/env sh
    set -eu
    p={{ quote(prefix) }}
    case "$p" in
        "" | [!/]* | *[!/A-Za-z0-9._+-]*)
            echo "error: invalid prefix '$p' (expected an absolute path like /usr/local)" >&2
            exit 1
            ;;
    esac
    while [ "$p" != "/" ] && [ "${p%/}" != "$p" ]; do
        p="${p%/}"
    done
    [ -x {{ quote(binary) }} ] || {
        echo "error: {{ binary }} not found; run 'just build' first" >&2
        exit 1
    }
    install -Dm755 {{ quote(binary) }} "${p%/}/bin/wirelogd"
    install -Dm644 man/wirelogd.1 "${p%/}/share/man/man1/wirelogd.1"
    install -Dm644 contrib/config.json "${p%/}/share/wirelogd/config.json"
    [ -e /etc/wirelogd/config.json ] || install -Dm644 contrib/config.json /etc/wirelogd/config.json
    tmp=$(mktemp)
    trap 'rm -f "$tmp"' EXIT INT TERM
    sed "s|^ExecStart=/usr/bin/wirelogd|ExecStart=${p%/}/bin/wirelogd|" contrib/wirelogd.service >"$tmp"
    install -Dm644 "$tmp" /etc/systemd/system/wirelogd.service
    getent group wirelogd >/dev/null || groupadd --system wirelogd
    getent passwd wirelogd >/dev/null || useradd \
        --system \
        --gid wirelogd \
        --home-dir /run/wirelogd \
        --no-create-home \
        --shell /usr/sbin/nologin \
        wirelogd
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        systemctl enable wirelogd.service
        systemctl restart wirelogd.service
    fi

# Uninstall wirelogd, preserving /etc/wirelogd/config.json and the wirelogd account
uninstall prefix=prefix:
    #!/usr/bin/env sh
    set -eu
    p={{ quote(prefix) }}
    case "$p" in
        "" | [!/]* | *[!/A-Za-z0-9._+-]*)
            echo "error: invalid prefix '$p' (expected an absolute path like /usr/local)" >&2
            exit 1
            ;;
    esac
    while [ "$p" != "/" ] && [ "${p%/}" != "$p" ]; do
        p="${p%/}"
    done
    if [ -d /run/systemd/system ]; then
        systemctl disable --now wirelogd.service >/dev/null 2>&1 || true
    fi
    rm -f \
        "${p%/}/bin/wirelogd" \
        "${p%/}/share/man/man1/wirelogd.1" \
        "${p%/}/share/wirelogd/config.json" \
        /etc/systemd/system/wirelogd.service
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
    fi

# Build snapshot release artifacts locally with GoReleaser
release-dry-run:
    goreleaser release --snapshot --clean

# Remove build artifacts
clean:
    rm -f {{ binary }}
