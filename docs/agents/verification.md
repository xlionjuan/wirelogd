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
- Do not treat E2E as a pre-completion requirement. `just test-e2e` needs a
  privileged WireGuard environment; it is dispatched manually through the
  `E2E` workflow and currently has no tagged tests. The real-environment
  setup is tracked in #27.

## Recipes and CI entry points

| Recipe | Command | CI entry point |
|--------|---------|----------------|
| `build` | `go build` with `-ldflags` version injection | `ci.yml` job `build` |
| `test` | `go test -race -shuffle=on ./...` | `ci.yml` job `test` |
| `lint` | `golangci-lint run --timeout 5m` | `ci.yml` job `lint` |
| `fmt-check` | `golangci-lint fmt --diff` | `ci.yml` job `lint` |
| `vulncheck` | `go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...` | `ci.yml` job `vulncheck` |
| `test-e2e` | `go test -race -tags=e2e -count=1 ./...` | `e2e.yml`, manual dispatch only |
| `vet` | `go vet ./...` | `just verify`; in CI the `govet` linter inside `lint` covers it |
| `deps` | `go mod download` + `go mod verify` | `just verify` |
| `mod-tidy` | `go mod tidy -diff` | `just verify` |

CI calls the `just` recipes directly, so local and CI checks are the same
commands and cannot drift apart. `ci.yml` runs on pushes to `main` and on
pull requests; `e2e.yml` runs only on `workflow_dispatch` and is the
separate entry point for privileged integration tests.

`format` is the mutating counterpart of `fmt-check` (run it locally, never
in verification), and `clean` removes the built binary.

## Installation materials

`install` and `uninstall` are deployment recipes: they need a Linux system
with root, they are not part of `just verify`, and CI does not run them.
Verify installation-layer changes (the contrib scripts, the systemd unit,
the recipes themselves) on the narrowest surface that changed:

- `shellcheck contrib/postinstall-deb.sh`, plus a POSIX shell syntax check
  (`dash -n`) over the postinst and the `install`/`uninstall` shebang
  scripts.
- `systemd-analyze verify` on the unit as installed (after
  `just install`, or inside the package test container).
- Exercise the Debian package in a disposable container with the layout
  `.goreleaser.yml` produces (executable in `/usr/bin`, unit in
  `/lib/systemd/system`, sample in `/etc/wirelogd/config.json`, postinst
  from contrib): install on a clean system without `/etc/wireguard`,
  `setfacl` or a pre-existing `wirelogd` account, then upgrade over it
  with a modified `/etc/wirelogd/wirelogd.json` and confirm the live
  configuration survives while the packaged sample refreshes.
- With systemd running in the container, confirm the service starts as
  the `wirelogd` account, keeps `CAP_NET_ADMIN` (ambient), runs without
  `NLDEBUG` in its environment (including when a drop-in sets it),
  delivers stdout JSON Lines to the journal, and stops cleanly on
  `systemctl stop`.
- Kernel-level behavior — a real WireGuard interface, key material,
  multipart dumps — is #27 and stays out of scope here.
