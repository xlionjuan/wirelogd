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
- **Isolation:** kernel entrypoints validate the private mount and network
  namespace handoff before wgctrl, ip, or daemon startup. A shorter
  `scripts/e2e/run-e2e.sh --kernel-smoke` run reports only a partial result;
  it does not replace the full suite. See `docs/e2e-verification.md`.
- Do not treat E2E as a pre-completion requirement. `just test-e2e` runs
  the tagged E2E suite through `scripts/e2e/run-e2e.sh`, which builds
  the daemon and the race-instrumented test binary outside isolation,
  provisions a throwaway network namespace via the strongest available
  privilege path (root, unprivileged user namespaces, or sudo), and
  classifies every outcome explicitly: an unmet prerequisite — exit 77 —
  instead of faking a green run, and a build or suite failure (including
  an unshare that cannot start the namespace) reported as `E2E REPORT:
  FAIL` with its own nonzero status kept. The full privileged suite
  runs with `-test.v` so the test binary actually prints the
  `UNMET PREREQUISITE` skip messages, and the script exits 77 both
  when no privilege path exists and when its grep finds the marker in
  the captured output —
  a privilege path that exists but still cannot run a kernel scenario
  (for example a kernel without the WireGuard module). Exit 77
  therefore describes a run whose tests succeeded; failures keep
  their own status, and the verbose, marker-grepped flow applies to
  the privileged suite, not the non-verbose controlled-only fallback.
  It is dispatched manually through the `E2E` workflow; see
  `docs/e2e-verification.md` for the scenario list.

## Recipes and CI entry points

| Recipe | Command | CI entry point |
|--------|---------|----------------|
| `build` | `go build` with `-ldflags` version injection | `ci.yml` job `build` |
| `test` | `go test -race -shuffle=on ./...` | `ci.yml` job `test` |
| `lint` | `golangci-lint run --timeout 5m` | `ci.yml` job `lint` |
| `fmt-check` | `golangci-lint fmt --diff` | `ci.yml` job `lint` |
| `vulncheck` | `go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...` | `ci.yml` job `vulncheck` |
| `test-e2e` | `scripts/e2e/run-e2e.sh`, which builds the daemon and the race-instrumented test binary outside isolation and runs the prebuilt binary (`-test.v`, 30-minute ceiling) inside a provisioned network namespace | `e2e.yml`, manual dispatch only |
| `vet` | `go vet ./...` | `just verify`; in CI the `govet` linter inside `lint` covers it |
| `deps` | `go mod download` + `go mod verify` | `just verify` |
| `mod-tidy` | `go mod tidy -diff` | `just verify` |

CI calls the `just` recipes directly, so local and CI checks are the same
commands and cannot drift apart. `ci.yml` runs on pushes to `main` and on
pull requests; `e2e.yml` runs only on `workflow_dispatch` and is the
separate entry point for privileged integration tests.

`format` is the mutating counterpart of `fmt-check` (run it locally, never
in verification), and `clean` removes the built binary.
