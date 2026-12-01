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

# Run tests (default)
default: test

# Build the binary with the version from git
build:
    go build -ldflags="-s -w -X 'main.version={{ version }}'" -o {{ binary }} .

# Run unit tests with the race detector
test:
    go test -race -shuffle=on ./...

# Run E2E tests (build tag `e2e`; manual dispatch, privileged environment).
# The runner script builds the daemon and the race-instrumented test
# binary before isolation, provisions one throwaway network namespace
# through the strongest available privilege path (root, unprivileged
# user namespaces, or sudo), confirms that isolation to the tests, and
# classifies every outcome explicitly: unmet prerequisite exits 77
# instead of faking a green run (#27). See docs/e2e-verification.md.
test-e2e:
    ./scripts/e2e/run-e2e.sh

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
