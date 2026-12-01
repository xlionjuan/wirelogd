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

- `shellcheck contrib/postinstall-deb.sh` and
  `shellcheck contrib/preinstall-deb.sh`, plus a POSIX shell syntax
  check (`dash -n`) over the preinst, the postinst and the
  `install`/`uninstall` shebang scripts (render the recipes with
  `just --dry-run install /usr` and pipe them through `dash -n`).
- Reject the pathological prefixes: `just install 'wire log'`,
  `just install 'a&b'`, `just install ''` and `just install opt/wl`
  must all exit 1 with the validation error and must not touch the
  system; a valid prefix (`/usr`, `/opt/wl`) must still install.
- `systemd-analyze verify` on the unit as installed (after
  `just install`, or inside the package test container).
- Exercise the Debian package in a disposable container with the layout
  `.goreleaser.yml` produces (executable in `/usr/bin`, unit in
  `/lib/systemd/system`, sample in `/usr/share/wirelogd/config.json`,
  preinst and postinst from contrib): install on a clean system without
  `/etc/wireguard`, `setfacl` or a pre-existing `wirelogd` account, then
  upgrade over it with a modified `/etc/wirelogd/wirelogd.json` and
  confirm the live configuration survives while the packaged sample
  refreshes.
- Exercise the upgrade from the old layout: install a package that
  still ships `/etc/wirelogd/config.json` as a regular file with the
  old unit reading it, edit that file (for example `timeout: 999`),
  then upgrade to the redesigned package and confirm the edit survives
  in `/etc/wirelogd/wirelogd.json` while dpkg removes the old
  `/etc/wirelogd/config.json` path — the migration runs in the preinst,
  so its timing relative to the unpack is what the test proves.
- Confirm the enable state across that old-layout upgrade: disable the
  unit before the upgrade and confirm it is still disabled afterwards
  (the preset policy must not flip it); repeat with the unit enabled.
- Confirm the account conflict cases: a pre-existing `wirelogd` group
  without the account, and a pre-existing `wirelogd` account without
  the group, must both install cleanly and leave a service that can
  start.
- With systemd running in the container, confirm the service starts as
  the `wirelogd` account, keeps `CAP_NET_ADMIN` (ambient), runs without
  `NLDEBUG` in its environment (including when a drop-in sets it),
  delivers stdout JSON Lines to the journal, and stops cleanly on
  `systemctl stop`. When switching prefixes with `just install`, prove
  the running process followed the unit: `enable --now` does not
  restart an active unit, so restart it and compare `MainPID` before
  and after, then check `/proc/<pid>/exe` points at the new prefix.
- Without systemd as PID 1 (a plain container), run `just install`
  then `just uninstall` and confirm the unit file is removed together
  with the other installed files — file cleanup must not depend on a
  running manager.
- The container exercise builds its `.deb` with `dpkg-deb -b` on a
  tree arranged to mirror `.goreleaser.yml`, so it proves the
  maintainer scripts, the package layout and dpkg's upgrade semantics
  — not the artifacts GoReleaser itself produces. The first
  GoReleaser-built packages (bindir defaults, control fields,
  dependency declarations such as `passwd`, the merged-/usr unit
  destination) are checked by the #29 release dry run.
- Kernel-level behavior — a real WireGuard interface, key material,
  multipart dumps — is #27 and stays out of scope here.
