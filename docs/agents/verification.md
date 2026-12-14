# Verification

- Verify code changes with the narrowest meaningful recipe, and broaden
  verification for shared behavior, public interfaces, or CI changes.
- **Run `just verify`** before opening or updating a PR, or before reporting
  a code-changing task complete. It runs, in order: `mod-tidy`, `deps`,
  `fmt-check`, `vet`, `lint`, `build`, `test`, `vulncheck`, and mirrors the
  CI pipeline.
- Every step of `just verify` is non-mutating: formatting is checked with a
  diff (`golangci-lint fmt --diff`), module tidiness is checked with
  `go mod tidy -diff` (which never writes files), and no recipe rewrites source
  files. The linter runs with `modules-download-mode: readonly`
  (`.golangci.yml`).
- If `golangci-lint` is unavailable, run `go vet ./...` as the fallback
  static check, skip `lint` and `fmt-check`, and state in the PR body that
  the linter itself could not be run.

## Recipes and CI entry points

| Recipe | Command | CI / Release entry point |
|--------|---------|--------------------------|
| `default` | `just test` | Local default |
| `build` | `go build -ldflags` version injection | `ci.yml` job `build`, `release.yml` (via `just verify`) |
| `test` | `go test -race -shuffle=on ./...` | `ci.yml` job `test`, `release.yml` (via `just verify`) |
| `lint` | `golangci-lint run --timeout 5m` | `ci.yml` job `lint`, `release.yml` (via `just verify`) |
| `fmt-check` | `golangci-lint fmt --diff` | `ci.yml` job `lint`, `release.yml` (via `just verify`) |
| `vulncheck` | `go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...` | `ci.yml` job `vulncheck`, `release.yml` (via `just verify`) |
| `vet` | `go vet ./...` | `just verify`; in CI `govet` inside `lint` covers it |
| `deps` | `go mod download` + `go mod verify` | `just verify` |
| `mod-tidy` | `go mod tidy -diff` | `just verify` |
| `verify` | `mod-tidy deps fmt-check vet lint build test vulncheck` | `release.yml` jobs `snapshot` and `release` |
| `install` | Install binary, man page, config, systemd unit (`prefix=/usr/local`) | Local host install only |
| `uninstall` | Remove installed files & unit (keep config and `wirelogd` account) | Local host uninstall only |
| `release-dry-run` | `goreleaser release --snapshot --clean` | Snapshot build step of `release.yml` (which also runs `verify`, `goreleaser check`, and artifact sanity checks) |
| `format` | `golangci-lint fmt` | Local only (mutating; never in CI or verification) |
| `clean` | `rm -f wirelogd` | `release.yml` jobs `snapshot` and `release` (after `just verify`) |

CI and Release workflows call the `just` recipes directly, so local and remote
checks stay aligned:

- `.github/workflows/ci.yml` runs `lint`, `build`, `test`, and `vulncheck` on
  pushes to `main` and on pull requests (ignoring `**.md` changes), using Go
  `1.27.5`.
- `.github/workflows/release.yml` uses Go `1.27.5` and GoReleaser `v2.20.3`:
  `snapshot` runs on pull requests and pushes to `main` (`just verify && just clean`,
  `goreleaser check`, `goreleaser release --snapshot --clean`, and `.deb`/`.rpm`/`.tar.gz`
  sanity checks); `release` runs on `v*` tags (validating `vX.Y.Z`, running
  `just verify && just clean`, and publishing via `goreleaser release --clean`).

## Security verification notes

- **`govulncheck` classification**: `just vulncheck` runs `govulncheck` in
  symbol-level mode (`./...`). Verification fails only when a vulnerable symbol
  is reachable from `wirelogd`; uncalled package- or module-level findings in
  indirect dependencies do not fail symbol-level verification and are handled
  separately through routine dependency updates.
- **`NLDEBUG` hazard**: `mdlayher/netlink` writes raw Netlink responses
  (including WireGuard private and preshared keys) to `stderr` whenever
  `NLDEBUG` is set. `wirelogd` refuses to start if `NLDEBUG` is non-empty, and
  `contrib/wirelogd.service` sets `UnsetEnvironment=NLDEBUG`. Never set `NLDEBUG`
  when running or verifying `wirelogd` against real interfaces.
