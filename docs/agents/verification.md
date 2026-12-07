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

## Release artifacts

A GoReleaser snapshot has produced artifacts, but the release workflow and
final acceptance are not yet verified end to end. Final release acceptance
depends on integration of #26, #27 and #28, including the clean-install,
upgrade, migration and real WireGuard checks appropriate to those changes.
Verify their actual results before any official release; an artifact
inspection alone does not prove package installation or service behavior.

For the candidate commit, record links and conclusions for:

- #27's real-kernel integration run: confirm the tested commit and that the
  kernel scenario actually passed; a skip or unmet prerequisite is not a pass.
- #26's clean-install and upgrade results: confirm package, architecture and
  distribution, service account and startup behavior, and preservation of an
  edited live configuration. Check RPM separately from Debian.
- #26's old-layout migration results: confirm the edited legacy configuration
  and its permissions survive, including the reported interrupted-upgrade
  cases; use the detailed installation checks below to assess the evidence.
- #28's documentation and log-migration review: confirm the documented
  instructions and consumer migration match the integrated candidate.

Use the issue/PR verification records or retained run logs for these results;
record missing, skipped or mismatched-SHA evidence as incomplete rather than
inferring success from CI or rerunning a prohibited test.

A clean checkout with no existing `dist` can run `just release-snapshot-check`:
it builds a non-publishing snapshot, then inspects the actual tar.gz, deb and
rpm artifacts for Linux amd64 and arm64. `just release-verify` inspects an
existing `dist` without rebuilding. The verifier checks SHA-256 checksums,
ELF architecture and original executable modes, package metadata, absence of
`/usr/local` payloads and Debian live/legacy config payloads, Debian unit and
sample owner/group/mode, RPM config, unit and sysusers owner/group/mode, and
RPM binary owner/group/mode, as well as file content and maintainer scripts.
Run `bash scripts/release/test-artifact-metadata.sh` for isolated helper tests;
the RPM query output is mocked, and Debian metadata uses listing fixtures.
These tests do not replace inspection of real packages. The full verifier
compares the full commit in `metadata.json` with HEAD, and checks
its version against filenames and Debian/RPM version fields. Only stable
release versions and the default snapshot template are supported; other
versions fail closed. It runs the native-architecture binary with `-version`
and default configuration and logging; run this only on trusted artifacts.
The other architecture's binary version behavior is not executed or proven.
Matching metadata to HEAD does not prove that either binary was built from it.
The verifier requires `awk`, `basename`, `chmod`, `cmp`, `cpio`, `dirname`,
`dpkg-deb`, `env`, `git`, `grep`, `jq`, `mkdir`, `mktemp`, `readelf`, `rm`,
`rpm`, `rpm2cpio`, `sha256sum`, `tar`, `timeout` and `uname`; the build also
needs GoReleaser v2.20.3, Go and just. Missing tools fail the check rather
than being installed by the workflow.

The workflow runs `just verify` and snapshot inspection on PRs and main
pushes with read-only contents permission. Stable `vMAJOR.MINOR.PATCH` tag
pushes run a separate job with `contents: write`: it validates the strict tag
and its commit against the event and main ancestry, runs the same gate, builds
with `goreleaser release --skip=publish`, and inspects the resulting artifacts.
Only then does `gh release create --verify-tag --generate-notes` upload the
same six version-named artifacts and `checksums.txt`, without rebuilding.
The token is passed to the publication step via `GH_TOKEN`. A failed or
incomplete run is not proof of a complete release; release creation and asset
uploads are not atomic, so inspect GitHub for a partial release before retrying.

Before an official release, the owner should establish protected tags and
trusted workflow provenance (including any environment protections), and
verify the actual artifacts and dependent integration checks above. These are
external release prerequisites, not a reason to disable the implementation.
Only push an explicit stable version tag after that review; the push triggers
publication. No tag or release is created by the snapshot workflow.

RPM packages intend `/usr/bin/wirelogd` and a `config|noreplace` live config;
the RPM hook does not enable or start on first install. The current Debian
hook instead enables according to its helper/preset policy and may start,
and a source install defaults to `/usr/local` and can enable/start. Do not
assume first-install behavior is identical across installation methods.

## Installation materials

`install` and `uninstall` are deployment recipes: they need a Linux system
with root, they are not part of `just verify`, and CI does not run them.
Verify installation-layer changes (the contrib scripts, the systemd unit,
the recipes themselves) on the narrowest surface that changed:

- `shellcheck` over every maintainer script
  (`contrib/preinstall-deb.sh`, `contrib/postinstall-deb.sh`,
  `contrib/postremove-deb.sh`, `contrib/preinstall-rpm.sh`,
  `contrib/postinstall-rpm.sh`, `contrib/preremove-rpm.sh`,
  `contrib/postremove-rpm.sh`), plus a POSIX shell syntax check
  (`dash -n`) over those scripts and the `install`/`uninstall` shebang
  recipes. just renders `--dry-run` output on **stderr**, not stdout —
  piping stdout to `dash -n` validates an empty string and proves
  nothing — so capture the rendering explicitly, confirm it succeeded
  and is non-empty, then syntax-check what was actually rendered, for
  both recipes:

  ```sh
  for spec in "install /usr" "uninstall /usr"; do
      script=$(just --dry-run $spec 2>&1 >/dev/null) || exit 1
      [ -n "$script" ] || { echo "empty rendering for '$spec'" >&2; exit 1; }
      printf '%s\n' "$script" | dash -n || exit 1
  done
  ```
- Reject the pathological prefixes: `just install 'wire log'`,
  `just install 'a&b'`, `just install ''`, `just install opt/wl`,
  `just install /` and `just install //bin` must all exit 1 with the
  validation error and must not touch the system (check the `/` and
  `//bin` rejections as root in the container — outside it a broken
  guard would only be masked by the first permission error); a valid
  prefix (`/usr`, `/opt/wl`) must still install.
- `systemd-analyze verify --man=no` on the unit as installed (after
  `just install`, or inside the package test container). Without
  `--man=no` the check also resolves the unit's
  `Documentation=man:wirelogd(1)` reference and fails in minimal
  containers that lack `man-db` (`Command 'man wirelogd(1)' failed
  with code 1`); that lookup failure is environmental, not a unit
  defect — check the man artifact separately (the package installs it
  at `/usr/share/man/man1/wirelogd.1`, the recipe at
  `$prefix/share/man/man1/wirelogd.1`).
- Exercise the Debian package in a disposable container with the layout
  `.goreleaser.yml` produces (executable in `/usr/bin`, unit in
  `/usr/lib/systemd/system`, sample in `/usr/share/wirelogd/config.json`,
  preinst and postinst from contrib): install on a clean system without
  `/etc/wireguard`, `setfacl` or a pre-existing `wirelogd` account, then
  upgrade over it with a modified `/etc/wirelogd/wirelogd.json` and
  confirm the live configuration survives while the packaged sample
  refreshes.
- Exercise RPM clean install and upgrade separately: confirm a same-name
  `/etc/sysusers.d/wirelogd.conf` override is honored, and a missing account
  or group causes the postinstall check to fail. Check that an edited live
  config content survives, and separately test an upgrade after changing only
  its mode to `0640` (check whether package metadata restores `0644`); verify
  that an old-layout-only config stops the preinstall for
  administrator reconciliation, and that enabled/disabled and running/stopped
  service states are preserved on upgrade. Test final removal separately from
  upgrade; confirm the service is stopped and disabled only on final removal.
- Exercise the upgrade from the old layout: install a package that
  still ships `/etc/wirelogd/config.json` as a regular file with the
  old unit reading it, edit that file (for example `timeout: 999`), then
  upgrade to the redesigned package and confirm the edit survives
  in `/etc/wirelogd/wirelogd.json` while dpkg removes the old
  `/etc/wirelogd/config.json` path — the migration runs in the preinst,
  so its timing relative to the unpack is what the test proves.
- Break the first unpack attempt on purpose (a helper package that
  owns `/usr/share/wirelogd/config.json` makes dpkg refuse the
  overwrite) and confirm the failed attempt leaves **no live
  configuration** under `/etc/wirelogd` — the private migration archive
  under `/var/lib/.wirelogd-config-migration-v1` is retained by postrm
  `abort-upgrade` — while
  the old version stays installed and its configuration untouched.
  Edit the old configuration between the attempts, then confirm the
  completed upgrade lands the newer edit, not the first attempt's
  stale copy. Repeat with a pre-existing live file or dangling symlink;
  the retry must succeed, keep that live path, and retain both the older
  archive and the newly edited legacy configuration.
- Start a source install after Debian unpack but before configure: it
  must fail before replacing the unit or masking the pending archive,
  and subsequent Debian configure must still be able to restore it.
  A source configuration validation failure must leave an existing unit
  and executable unchanged, including when the legacy file changes while
  the executable is being prepared. Interrupt after source publication but before
  unit replacement, then edit the legacy file or tighten its permissions:
  retry must stop without overwriting either file. An unchanged retry must
  finish successfully. Interrupt retirement after the candidate is removed;
  retry must succeed and retain the live and legacy files.
- During the old-layout migration, tighten the legacy file (mode
  `0640`) and its directory (`0750`) and confirm the landed
  `/etc/wirelogd/wirelogd.json` keeps the file's mode and ownership
  and the directory keeps its mode — the migration must preserve the
  administrator's permissions, not relax them. Also test a directory
  with mode `0750` and a file with mode `0644`: neither a completed
  stage nor any intermediate or interrupted copy may bypass the old
  directory's access restriction. Test directory ownership, mode and
  ACLs both when dpkg removes the old directory and when it remains.
  An existing directory with different access settings should cause
  configure to stop with the archive intact.
- Interrupt staging and publication before and after the archive rename,
  directory restoration, creation of the publication candidate, and
  live hard link. Include SIGKILL. Repeat configure after a successful
  link and verify it recognizes the same inode and consumes the stage.
  Verify a pre-existing live file, directory or unrelated dangling symlink
  wins and configure succeeds with the archive intact. A live symlink
  whose target is the removed legacy file must instead stop configure,
  preserving both link and archive; retry after restoring its target.
  A conflicting path
  appearing during linking is preserved, and the subsequent retry
  succeeds with the archive intact. Exercise unsafe parent
  paths, unrecognized state, and an obsolete `pending-config.json`;
  verify each is preserved with a diagnostic. Scratch directories
  left by a hard interruption should remain accessible only to root.
- Configure after a successful unpack has removed the legacy source and
  a subsequent unpack has aborted. Verify the first archive still
  supplies the migrated configuration.
- Confirm the enable state across that old-layout upgrade: disable the
  unit before the upgrade and confirm it is still disabled afterwards
  (the preset policy must not flip it); repeat with the unit enabled.
  Also split the upgrade — `dpkg --unpack`, then disable the unit the
  way an offline `systemctl disable` does (remove the wants symlink),
  then `dpkg --configure` — and confirm the configure keeps it
  disabled and only registers the state
  (`deb-systemd-helper was-enabled wirelogd.service` exits non-zero,
  no wants symlink appears). With `systemctl` available, a later
  `deb-systemd-helper enable` must not re-create it; without
  `systemctl`, the helper may recreate it.
- Purge an unpacked-but-unconfigured package (`dpkg --unpack` then
  `dpkg --purge`) and confirm the pending archive, unrelated administrator
  data in `/var/lib/wirelogd`, and live configuration all survive.
  Repeat with a damaged pending archive: preserve its bytes while still
  calling `deb-systemd-helper purge wirelogd.service`.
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
