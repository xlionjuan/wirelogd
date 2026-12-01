#!/usr/bin/env bash
# E2E runner for wirelogd (#27).
#
# The kernel WireGuard scenario needs CAP_NET_ADMIN over one network
# namespace it may create and delete interfaces in. This script picks
# the strongest available privilege path, in order:
#
#   1. already privileged (root, e.g. a CI job): plain `unshare --net`;
#   2. unprivileged user namespaces:
#      `unshare --user --map-root-user --net` — kernel WireGuard accepts
#      administration from the user namespace that owns the network
#      namespace;
#   3. passwordless sudo: `sudo unshare --net`;
#   4. none of the above: report UNMET PREREQUISITE, still run the
#      controlled-snapshot suite so its real result is visible, and
#      exit 77 — never a fake green.
#
# The suite runs with -v on purpose: `go test` prints t.Skipf
# messages only in verbose mode, so without -v a skipped kernel
# scenario is invisible in the output this script captures, and the
# UNMET PREREQUISITE grep below could never fire — a fake green.
#
# The namespace is created by unshare and disappears with the test
# run: no named namespace is registered, nothing leaks to the host.
# The kernel scenario itself refuses to run in the initial namespace,
# so a direct `go test` run cannot touch host interfaces either.
#
# Usage: just test-e2e  (or scripts/e2e/run-e2e.sh)

set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

work="$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-e2e.XXXXXX")"
trap 'rm -rf "$work"' EXIT

report="$work/e2e-output.log"

echo "==> building wirelogd"
go build -o "$work/wirelogd" .
export E2E_WIRELOGD_BIN="$work/wirelogd"

suite=(go test -race -tags=e2e -count=1 -v ./...)

if [ "$(id -u)" -eq 0 ]; then
    echo "==> running the e2e suite as root in a fresh network namespace"
    unshare --net "${suite[@]}" 2>&1 | tee "$report"
elif unshare --user --map-root-user --net true 2>/dev/null; then
    echo "==> running the e2e suite through an unprivileged user + network namespace"
    unshare --user --map-root-user --net "${suite[@]}" 2>&1 | tee "$report"
elif sudo -n true 2>/dev/null; then
    echo "==> running the e2e suite through sudo in a fresh network namespace"
    sudo env PATH="$PATH" E2E_WIRELOGD_BIN="$E2E_WIRELOGD_BIN" unshare --net "${suite[@]}" 2>&1 | tee "$report"
else
    echo "E2E REPORT: UNMET PREREQUISITE — no privilege path to a dedicated network namespace." >&2
    echo "  Tried: root, unshare --user --map-root-user --net, passwordless sudo." >&2
    echo "  The kernel WireGuard scenario needs CAP_NET_ADMIN over a throwaway" >&2
    echo "  network namespace. Running only the controlled-snapshot suite;" >&2
    echo "  the kernel scenario is NOT green." >&2
    go test -race -tags=e2e -count=1 -run 'TestE2EControlledEdgeCases' ./... 2>&1 | tee "$report"
    exit 77
fi

# A passing exit status with skipped kernel scenarios is not a green
# run: surface the unmet prerequisite through the exit code as well.
# The -v flag above is what makes the skip messages reach $report.
if grep -q 'UNMET PREREQUISITE' "$report"; then
    echo "E2E REPORT: UNMET PREREQUISITE — at least one kernel scenario could not run; see the skip messages above." >&2
    exit 77
fi
echo "E2E REPORT: PASS — the kernel WireGuard scenario ran to completion."
