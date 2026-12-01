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
# After unshare, a helper opens its network namespace and passes the
# descriptor to the test process, which checks its type and identity.
#
# Both the daemon and the race-instrumented e2e test binary are built
# here, before any isolation: the namespace runs a prebuilt binary and
# never needs the module cache or the network (review T2).
#
# Every outcome reaches one classification (review T3): a build or
# suite failure gets an explicit FAIL line and keeps its nonzero exit
# code — including an unshare that cannot start the namespace at suite
# time — and a passing privileged run is still checked for the UNMET
# PREREQUISITE marker, because the suite runs with -test.v so skip
# messages reach the captured log.
#
# Usage: just test-e2e  (or scripts/e2e/run-e2e.sh)

set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

work="$(mktemp -d "${TMPDIR:-/tmp}/wirelogd-e2e.XXXXXX")"
trap 'rm -rf "$work"' EXIT

report="$work/e2e-output.log"

# Build before any isolation: an offline namespace must not resolve a
# single dependency (review T2) — go-cmp is a test-only import the
# daemon binary does not carry, so prebuilding the daemon alone is not
# enough.
echo "==> building wirelogd"
status=0
go build -o "$work/wirelogd" . || status=$?
if [ "$status" -ne 0 ]; then
    echo "E2E REPORT: FAIL — building the daemon failed (exit $status)." >&2
    exit "$status"
fi
export E2E_WIRELOGD_BIN="$work/wirelogd"

echo "==> building the e2e test binary (race detector, e2e tag)"
status=0
go test -c -race -tags=e2e -o "$work/wirelogd-e2e.test" . || status=$?
if [ "$status" -ne 0 ]; then
    echo "E2E REPORT: FAIL — building the e2e test binary failed (exit $status)." >&2
    exit "$status"
fi

# The compiled test binary carries the race detector and the e2e tag.
# -test.v keeps t.Skipf messages in the captured log so the UNMET
# PREREQUISITE grep below can fire — without it, a skipped kernel
# scenario would be invisible and the run would look green. The timeout
# is the suite's own ceiling: the kernel scenario waits out the
# 300-second suppression threshold for real.
suite=("$work/wirelogd-e2e.test" -test.v -test.count=1 -test.timeout=30m)
# This shell executes only after unshare succeeded. Descriptor 3 remains
# open across exec; no descriptor needs to cross the sudo boundary.
namespace_helper=(bash -c 'exec 3</proc/thread-self/ns/net; export E2E_NETNS_FD=3; exec "$@"' bash)

# run_suite runs one suite invocation through tee and returns its exit
# status, so a failing unshare or a failing suite reaches the
# classification below instead of tripping set -e mid-script
# (review T3).
run_suite() {
    local rc=0
    "$@" 2>&1 | tee "$report" || rc=$?
    return "$rc"
}

report_fail() {
    echo "E2E REPORT: FAIL — the e2e suite exited with status $1; the full output is above." >&2
}

status=0
if [ "$(id -u)" -eq 0 ]; then
    echo "==> running the e2e suite as root in a fresh network namespace"
    run_suite unshare --net "${namespace_helper[@]}" "${suite[@]}" || status=$?
elif unshare --user --map-root-user --net true 2>/dev/null; then
    echo "==> running the e2e suite through an unprivileged user + network namespace"
    run_suite unshare --user --map-root-user --net "${namespace_helper[@]}" "${suite[@]}" || status=$?
elif sudo -n true 2>/dev/null; then
    echo "==> running the e2e suite through sudo in a fresh network namespace"
    run_suite sudo -n env PATH="$PATH" E2E_WIRELOGD_BIN="$E2E_WIRELOGD_BIN" unshare --net "${namespace_helper[@]}" "${suite[@]}" || status=$?
else
    echo "E2E REPORT: UNMET PREREQUISITE — no privilege path to a dedicated network namespace." >&2
    echo "  Tried: root, unshare --user --map-root-user --net, passwordless sudo." >&2
    echo "  The kernel WireGuard scenario needs CAP_NET_ADMIN over a throwaway" >&2
    echo "  network namespace. Running only the controlled-snapshot suite; the" >&2
    echo "  kernel scenario is NOT green." >&2
    run_suite "$work/wirelogd-e2e.test" -test.count=1 -test.timeout=10m -test.run '^TestE2EControlledEdgeCases$' || status=$?
    if [ "$status" -ne 0 ]; then
        report_fail "$status"
        exit "$status"
    fi
    exit 77
fi

# A failing suite keeps its own nonzero exit code and gets an explicit
# FAIL line, whatever made it fail (review T3). A passing exit status
# with skipped kernel scenarios is not a green run either: surface the
# unmet prerequisite through the exit code as well. The -test.v flag
# above is what makes the skip messages reach $report.
if [ "$status" -ne 0 ]; then
    report_fail "$status"
    exit "$status"
fi
if grep -q 'UNMET PREREQUISITE' "$report"; then
    echo "E2E REPORT: UNMET PREREQUISITE — at least one kernel scenario could not run; see the skip messages above." >&2
    exit 77
fi
echo "E2E REPORT: PASS — the kernel WireGuard scenario ran to completion."
