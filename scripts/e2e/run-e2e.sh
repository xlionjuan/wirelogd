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
# The unprivileged namespace probe is classified, not swallowed: a
# known permission-family failure falls through to the sudo path or the
# controlled-only fallback, a missing unshare goes straight to the
# fallback (the sudo path needs unshare too), and an unexpected probe
# failure is a FAIL that keeps the probe's original exit status. A
# passing status is green only when every required test result appears
# in the captured output — a missing result or kernel phase is a FAIL.
# e2e_runner_test.go drives all of this through a stub environment.
#
# Usage: just test-e2e  (or scripts/e2e/run-e2e.sh)

set -euo pipefail

smoke=false
case "${1:-}" in
    '') ;;
    --kernel-smoke) smoke=true ;;
    *) echo 'Usage: run-e2e.sh [--kernel-smoke]' >&2; exit 2 ;;
esac
if [ "$#" -gt 1 ]; then
    echo 'Usage: run-e2e.sh [--kernel-smoke]' >&2
    exit 2
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

# The work dir holds executed binaries: the nested re-exec needs an
# executable location. TMPDIR is honored when it can execute binaries;
# when it cannot (for example noexec /tmp with TMPDIR pointing elsewhere,
# or a noexec TMPDIR), the run falls back to /tmp, then /var/tmp, and
# fails explicitly when no candidate works — never with a mysterious
# exec failure inside the namespace.
e2e_dir_executes() {
    local dir="$1" probe
    probe="$dir/.wirelogd-e2e-exec-probe.$$"
    if ! printf '#!/bin/sh\nexit 0\n' > "$probe" 2>/dev/null; then
        return 1
    fi
    if ! chmod +x "$probe" 2>/dev/null; then
        rm -f -- "$probe"
        return 1
    fi
    if ! "$probe" 2>/dev/null; then
        rm -f -- "$probe"
        return 1
    fi
    rm -f -- "$probe"
    return 0
}

work_root_candidates=()
if [ -n "${TMPDIR:-}" ]; then
    work_root_candidates+=("$TMPDIR")
fi
work_root_candidates+=("/tmp" "/var/tmp")
work_root=
for candidate in "${work_root_candidates[@]}"; do
    if e2e_dir_executes "$candidate"; then
        work_root=$candidate
        break
    fi
done
if [ -z "$work_root" ]; then
    echo "E2E REPORT: FAIL — no executable temporary directory found (tried: ${work_root_candidates[*]}); the nested re-exec needs one." >&2
    exit 1
fi

if work="$(mktemp -d "$work_root/wirelogd-e2e.XXXXXX")"; then
    trap 'rm -rf "$work"' EXIT
else
    status=$?
    echo "E2E REPORT: FAIL — creating the temporary directory failed (exit $status)." >&2
    exit "$status"
fi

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
if "$smoke"; then
    suite+=(-test.run '^TestE2ERealKernelHandshakeAuditing$/(namespace_without_devices_emits_nothing|first_handshake_over_real_traffic)$')
fi

# Every result a full run must show. The kernel scenario and each of its
# phases, the controlled-snapshot suite, and the isolation suites — a
# passing status with any of these missing is a FAIL, never a green run
# (see the classification below). e2e_runner_test.go mirrors this list:
# its omission cases fail when the script requires less, and the
# all-results case fails when it requires more.
required_results=(
    'TestE2ERealKernelHandshakeAuditing'
    'TestE2ERealKernelHandshakeAuditing/namespace_without_devices_emits_nothing'
    'TestE2ERealKernelHandshakeAuditing/first_handshake_over_real_traffic'
    'TestE2ERealKernelHandshakeAuditing/responder_confirmed_by_empty_keepalive_without_payload'
    'TestE2ERealKernelHandshakeAuditing/restart_over_existing_handshakes_does_not_replay'
    'TestE2ERealKernelHandshakeAuditing/routine_rekey_within_the_threshold_is_suppressed'
    'TestE2ERealKernelHandshakeAuditing/endpoint-only_change_emits_nothing'
    'TestE2ERealKernelHandshakeAuditing/qualifying_handshake_gap_on_the_established_pair_is_logged'
    "TestE2ERealKernelHandshakeAuditing/new_pair's_first_handshake_after_the_restart_is_logged"
    'TestE2EControlledEdgeCases'
    'TestE2EPairSetupCleansUpAfterPartialCreation'
    'TestE2EAuditStreamParsing'
    'TestE2ENamespaceFD'
    'TestE2ENamespaceIdentity'
    'TestE2ENamespaceHelperHandoff'
    'TestE2ENamespaceHelperOpenFailure'
    'TestE2ENamespaceDifferentProcess'
    'TestE2EProbeCleanup'
    'TestE2ERejectInvalidMountDescriptor'
    'TestE2EMountFixtureHandoff/tmp-fixture'
    'TestE2EMountFixtureHandoff/run-fixture'
    'TestE2ESocketIsolationGuard'
    'TestE2ESocketNamespaceProbeClassification'
    'TestE2ERunnerClassification'
)
# Preserve the runner's original namespaces across unshare. The helper opens
# the corresponding new descriptors after the private mount is installed.
exec 6</proc/thread-self/ns/mnt
exec 7</proc/thread-self/ns/net
namespace_helper=(bash "$root/scripts/e2e/namespace-helper.sh" --mount-wireguard)

# run_suite runs one suite invocation through tee and returns its exit
# status, so a failing unshare or a failing suite reaches the
# classification below instead of tripping set -e mid-script
# (review T3).
run_suite() {
    local -a results
    if "$@" 2>&1 | tee "$report"; then
        return 0
    else
        results=("${PIPESTATUS[@]}")
    fi
    if [ "${results[0]}" -ne 0 ]; then
        return "${results[0]}"
    fi
    return "${results[1]}"
}

report_fail() {
    echo "E2E REPORT: FAIL — the e2e suite exited with status $1; the full output is above." >&2
}

# e2e_probe_unpriv_namespaces classifies the unprivileged namespace
# probe instead of treating every failure as "unavailable":
#
#   0    — nested user/network namespaces are available;
#   1    — a permission-family failure the kernel reports for namespace
#          creation (the same families the Go probe accepts): a sudo
#          path may still reach a namespace;
#   2    — unshare is missing or broken: no namespace path can work,
#          passwordless sudo included;
#   199  — an unexpected probe failure; the caller must report FAIL
#          with the ORIGINAL exit status, never a skip or UNMET.
#
# The probe invocation carries LC_ALL=C: unshare's failure messages are
# localized, and the permission-family patterns below must match on any
# system locale (the Go probes set LC_ALL=C the same way).
#
# e2e_probe_original_status carries that original status to the caller.
e2e_probe_original_status=0
e2e_probe_unpriv_namespaces() {
    if ! command -v unshare >/dev/null 2>&1; then
        return 2
    fi
    local message probe_status=0
    message=$(LC_ALL=C unshare --user --map-root-user --net --mount --propagation unchanged true 2>&1) || probe_status=$?
    if [ "$probe_status" -eq 0 ]; then
        return 0
    fi
    if [ "$probe_status" -eq 127 ]; then
        # command not found: the binary is broken or missing — no
        # namespace path can work, sudo included.
        return 2
    fi
    if [ "$probe_status" -ne 1 ]; then
        e2e_probe_original_status=$probe_status
        return 199
    fi
    case $message in
        *"unshare failed: Operation not permitted"|\
        *"unshare failed: Permission denied"|\
        *"unshare failed: No space left on device"|\
        *"write failed /proc/self/uid_map: Operation not permitted"|\
        *"write failed /proc/self/uid_map: Permission denied"|\
        *"write failed /proc/self/setgroups: Permission denied")
            return 1 ;;
        *)
            echo "unexpected namespace probe failure (exit 1): $message" >&2
            e2e_probe_original_status=$probe_status
            return 199 ;;
    esac
}

# unmet_smoke_exit reports the smoke-mode UNMET classification: kernel
# smoke needs a namespace path and none is available, so it exits 77
# without running a suite that could only look green.
unmet_smoke_exit() {
    echo 'E2E REPORT: UNMET PREREQUISITE — unprivileged namespaces unavailable for kernel smoke.' >&2
    exit 77
}

# run_controlled_only_fallback runs the controlled-snapshot suite with no
# namespace path and exits 77 when it succeeds: the kernel scenario is
# NOT green and the report says so. A failing fallback keeps its own
# exit code under an explicit FAIL.
run_controlled_only_fallback() {
    echo "No privilege path to a dedicated network namespace." >&2
    echo "  Tried: root, unshare --user --map-root-user --net, passwordless sudo." >&2
    echo "  The kernel WireGuard scenario needs CAP_NET_ADMIN over a throwaway" >&2
    echo "  network namespace. Running only the controlled-snapshot suite; the" >&2
    echo "  kernel scenario is NOT green." >&2
    run_suite "$work/wirelogd-e2e.test" -test.count=1 -test.timeout=10m -test.run '^TestE2EControlledEdgeCases$' || status=$?
    if [ "$status" -ne 0 ]; then
        report_fail "$status"
        exit "$status"
    fi
    echo "E2E REPORT: UNMET PREREQUISITE — no privilege path to a dedicated network namespace." >&2
    exit 77
}

status=0
if [ "$(id -u)" -eq 0 ]; then
    echo "==> running the e2e suite as root in a fresh network namespace"
    run_suite unshare --net --mount --propagation unchanged "${namespace_helper[@]}" "${suite[@]}" || status=$?
else
    probe_status=0
    e2e_probe_unpriv_namespaces || probe_status=$?
    if [ "$probe_status" -eq 0 ]; then
        echo "==> running the e2e suite through an unprivileged user + network namespace"
        run_suite unshare --user --map-root-user --net --mount --propagation unchanged "${namespace_helper[@]}" "${suite[@]}" || status=$?
    elif [ "$probe_status" -eq 1 ]; then
        if "$smoke"; then
            unmet_smoke_exit
        elif sudo -n true 2>/dev/null; then
            echo "==> running the e2e suite through sudo in a fresh network namespace"
            # sudo may close inherited descriptors: open the pre-unshare namespace
            # descriptors after sudo and before unshare, rather than relying on -C.
            run_suite sudo -n env PATH="$PATH" E2E_WIRELOGD_BIN="$E2E_WIRELOGD_BIN" bash -c 'set -e; exec 6</proc/thread-self/ns/mnt; exec 7</proc/thread-self/ns/net; exec unshare --net --mount --propagation unchanged "$@"' bash "${namespace_helper[@]}" "${suite[@]}" || status=$?
        else
            run_controlled_only_fallback
        fi
    elif [ "$probe_status" -eq 2 ]; then
        # unshare is missing or broken: the sudo path needs unshare too,
        # so no namespace path can work — the smoke UNMET exit or the
        # controlled-only fallback is the only honest outcome.
        if "$smoke"; then
            unmet_smoke_exit
        fi
        run_controlled_only_fallback
    else
        echo "E2E REPORT: FAIL — the unprivileged namespace probe failed unexpectedly (exit $e2e_probe_original_status); only known permission-family failures classify as unavailable." >&2
        exit "$e2e_probe_original_status"
    fi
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
# find_passing_result greps the captured report for one passing result
# line: exit 0 when present, 1 when absent, and a read error (any other
# grep status) becomes an explicit FAIL with the grep's own status
# instead of masquerading as a missing result.
find_passing_result() {
    local name="$1" grep_status=0
    grep -Fq -- "--- PASS: $name " "$report" || grep_status=$?
    if [ "$grep_status" -le 1 ]; then
        return "$grep_status"
    fi
    echo "E2E REPORT: FAIL — reading the e2e output failed (exit $grep_status)." >&2
    exit "$grep_status"
}

# The suite passed; UNMET PREREQUISITE anywhere in the captured log
# means a required verification skipped: exit 77, never a green run.
# The -test.v flag above is what makes the skip messages reach $report.
grep_status=0
grep -q 'UNMET PREREQUISITE' "$report" || grep_status=$?
if [ "$grep_status" -eq 0 ]; then
    echo "E2E REPORT: UNMET PREREQUISITE — at least one required verification did not run; see the skip messages above." >&2
    exit 77
fi
if [ "$grep_status" -ne 1 ]; then
    echo "E2E REPORT: FAIL — reading the e2e output failed (exit $grep_status)." >&2
    exit "$grep_status"
fi

if "$smoke"; then
    # Kernel smoke is partial by design: only its two phases must have
    # passed, and each missing phase is an explicit FAIL, never green.
    for phase in namespace_without_devices_emits_nothing first_handshake_over_real_traffic; do
        if ! find_passing_result "TestE2ERealKernelHandshakeAuditing/$phase"; then
            echo "E2E REPORT: FAIL — kernel smoke phase $phase did not pass." >&2
            exit 1
        fi
    done
    echo 'E2E REPORT: PARTIAL — kernel smoke passed; the full suite did not run.'
else
    # A passing status is green only when every required test result —
    # the kernel scenario and each of its phases, plus the controlled,
    # fixture and isolation suites — is present in the captured output.
    # A missing result (a wrong filter, a misbuilt binary, a silent skip
    # without the UNMET marker) is a FAIL, never a green run.
    for name in "${required_results[@]}"; do
        if ! find_passing_result "$name"; then
            echo "E2E REPORT: FAIL — required test result missing: $name" >&2
            exit 1
        fi
    done
    echo "E2E REPORT: PASS — the kernel WireGuard scenario ran to completion."
fi
