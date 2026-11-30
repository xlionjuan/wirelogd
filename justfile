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

# Run tests (default)
default: test

# Build the binary
build:
    go build -o {{ binary }} .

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

# Check that `go mod tidy` leaves go.mod and go.sum unchanged
mod-tidy:
    go mod tidy
    git diff --exit-code go.mod go.sum

# Full verification pipeline (completion gate; mirrors the CI jobs in order)
verify: deps fmt-check vet lint mod-tidy build test vulncheck

# Remove build artifacts
clean:
    rm -f {{ binary }}
