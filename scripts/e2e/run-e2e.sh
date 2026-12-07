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
# time — and a passing privileged run is green only when every required
# test result appears as a real result line, anchored, with the go test
# package result line present: a missing result is a FAIL, and only
# results excused by an UNMET-PREREQUISITE skip turn the run into an
# UNMET with exit 77 (the suite runs with -test.v so skip messages
# reach the captured log).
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
# or a noexec TMPDIR), the run falls back to /tmp, and fails explicitly
# when no candidate works — never with a mysterious exec failure inside
# the namespace. Candidates under /run or /var are rejected even when
# they can execute binaries: the namespace helper mounts a private tmpfs
# over /run and the socket-isolation regression over /var inside their
# nested layers, so a work root there would vanish exactly when the
# nested re-exec needs the test binary.
e2e_dir_executes() {
    local dir="$1" probe_dir probe
    # The probe must never create a predictable path directly in a
    # shared directory: as root, a colliding path could be opened,
    # chmod'ed, executed or deleted by another local process. A private
    # mktemp -d directory (0700) inside the candidate is created first,
    # and the probe lives and dies inside it.
    if ! probe_dir=$(mktemp -d "$dir/wirelogd-e2e-exec-probe.XXXXXX" 2>/dev/null); then
        return 1
    fi
    probe="$probe_dir/probe"
    if ! printf '#!/bin/sh\nexit 0\n' > "$probe" 2>/dev/null; then
        rm -rf -- "$probe_dir"
        return 1
    fi
    if ! chmod +x "$probe" 2>/dev/null; then
        rm -rf -- "$probe_dir"
        return 1
    fi
    if ! "$probe" 2>/dev/null; then
        rm -rf -- "$probe_dir"
        return 1
    fi
    rm -rf -- "$probe_dir"
    return 0
}

work_root_candidates=()
if [ -n "${TMPDIR:-}" ]; then
    work_root_candidates+=("$TMPDIR")
fi
work_root_candidates+=("/tmp")
work_root=
for candidate in "${work_root_candidates[@]}"; do
    # Resolve symlinks so a candidate cannot sit under /run or /var
    # behind an alias.
    if real=$(readlink -f -- "$candidate" 2>/dev/null); then
        case $real in
            /run|/run/*|/var|/var/*) continue ;;
        esac
    fi
    if e2e_dir_executes "$candidate"; then
        work_root=$candidate
        break
    fi
done
if [ -z "$work_root" ]; then
    echo "E2E REPORT: FAIL — no executable temporary directory found outside /run and /var (tried: ${work_root_candidates[*]}); the nested re-exec needs one, and the isolation layers mount over /run and /var." >&2
    exit 1
fi

if work="$(mktemp -d "$work_root/wirelogd-e2e.XXXXXX")"; then
    trap 'rm -rf "$work"' EXIT
else
    status=$?
    echo "E2E REPORT: FAIL — creating the temporary directory failed (exit $status)." >&2
    exit "$status"
fi
# The suite's stub-based tests need executable locations for their own
# helper binaries: point them at the runner's work root, which never
# sits under /run or /var.
export E2E_EXEC_DIR="$work"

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

# anchored_result greps the captured report for one go-test result line:
# the line must be a real result line — start of line, optional test
# indentation, the result, the exact test name and a duration — so a
# diagnostic that merely quotes a result line cannot stand in for it.
# Exit 0 when present, 1 when absent, and a read error (any other grep
# status) becomes an explicit FAIL with the grep's own status instead of
# masquerading as a missing result.
anchored_result() {
    local result="$1" name="$2" grep_status=0
    grep -Eq -- "^[[:space:]]*--- $result: $name \\(.*s\\)\$" "$report" || grep_status=$?
    if [ "$grep_status" -le 1 ]; then
        return "$grep_status"
    fi
    echo "E2E REPORT: FAIL — reading the e2e output failed (exit $grep_status)." >&2
    exit "$grep_status"
}

# unmet_skip_names prints the names of tests skipped with the UNMET
# PREREQUISITE marker: with -test.v, go test prints the skip message
# before the result line, so a SKIP result whose preceding block (since
# the last result line) contains the marker is an excused,
# known-environment skip.
unmet_skip_names() {
    awk '
        /^[[:space:]]*--- SKIP: / {
            line = $0
            sub(/^[[:space:]]*--- SKIP: /, "", line)
            sub(/ \(.*/, "", line)
            if (unmet) print line
            unmet = 0
            next
        }
        /^[[:space:]]*--- (PASS|FAIL): / {
            unmet = 0
            next
        }
        /UNMET PREREQUISITE/ {
            unmet = 1
        }
    ' "$report"
}

# result_excused reports whether a missing required result belongs to a
# test — or a test under an ancestor — that skipped with the UNMET
# PREREQUISITE marker: that is a known environment limitation, not a
# missing verification.
result_excused() {
    local name="$1" skip
    while IFS= read -r skip; do
        [ -z "$skip" ] && continue
        if [ "$name" = "$skip" ] || [[ "$name" == "$skip"/* ]]; then
            return 0
        fi
    done <<< "$2"
    return 1
}

# verify_results checks every required name argument against the
# captured report: an anchored PASS line must exist, and the suite
# binary's final package result line (PASS) must be present — a filtered
# or misbuilt suite run exits 0 without printing either. A missing result whose test (or
# one of its ancestors) skipped with the UNMET PREREQUISITE marker is an
# excused, known-environment skip; any other missing result is a FAIL.
# When every required result either passed or was excused and at least
# one was excused, the run reports UNMET PREREQUISITE with exit 77. A
# missing UNMET marker on a passing run stays a safety net: the report
# is still grepped for it after the results check out.
verify_results() {
    local name grep_status=0 unmet=0 skip_names awk_status=0
    skip_names=$(unmet_skip_names) || awk_status=$?
    if [ "$awk_status" -gt 0 ]; then
        echo "E2E REPORT: FAIL — reading the e2e output failed (exit $awk_status)." >&2
        exit "$awk_status"
    fi
    for name in "$@"; do
        if anchored_result PASS "$name"; then
            continue
        fi
        if result_excused "$name" "$skip_names"; then
            unmet=1
            continue
        fi
        echo "E2E REPORT: FAIL — required test result missing: $name" >&2
        return 1
    done
    # The suite binary's own package result line: a filtered or misbuilt
    # invocation exits 0 with "testing: warning: no tests to run" and a
    # bare PASS, but every required result is missing, so the result
    # check above fails first; the final PASS line pins that the binary
    # completed its package run at all.
    grep -Eq '^PASS$' "$report" || grep_status=$?
    if [ "$grep_status" -gt 1 ]; then
        echo "E2E REPORT: FAIL — reading the e2e output failed (exit $grep_status)." >&2
        exit "$grep_status"
    fi
    if [ "$grep_status" -ne 0 ]; then
        echo "E2E REPORT: FAIL — the suite's package result line (PASS) is missing." >&2
        return 1
    fi
    if [ "$unmet" -eq 1 ]; then
        echo "E2E REPORT: UNMET PREREQUISITE — at least one required verification did not run; see the skip messages above." >&2
        return 77
    fi
    grep_status=0
    grep -q 'UNMET PREREQUISITE' "$report" || grep_status=$?
    if [ "$grep_status" -gt 1 ]; then
        echo "E2E REPORT: FAIL — reading the e2e output failed (exit $grep_status)." >&2
        exit "$grep_status"
    fi
    if [ "$grep_status" -eq 0 ]; then
        echo "E2E REPORT: UNMET PREREQUISITE — at least one required verification did not run; see the skip messages above." >&2
        return 77
    fi
    return 0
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
        # command -v already found the binary, so a 127 from the probe
        # is either the invoking shell's own exec failure (a binary that
        # vanished after the lookup, a broken interpreter) or the probe
        # process's own "command not found". Only that exec-failure
        # phrasing classifies as missing-or-broken; a probe that ran
        # and exited 127 with its own diagnostic is an unexpected
        # failure: keep the original status and the diagnostic.
        case $message in
            *"command not found"*|*"No such file or directory"*|*"cannot execute"*)
                return 2 ;;
            *)
                echo "unexpected namespace probe failure (exit 127): $message" >&2
                e2e_probe_original_status=$probe_status
                return 199 ;;
        esac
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
# NOT green and the report says so. The fallback runs with -test.v and
# verifies the controlled result actually passed — a filtered or misbuilt
# suite run ("testing: warning: no tests to run") exits 0 without running
# anything, which is a missing required result, i.e. a FAIL, never an
# UNMET. A failing fallback keeps its own exit code under an explicit
# FAIL.
run_controlled_only_fallback() {
    echo "No privilege path to a dedicated network namespace." >&2
    echo "  Tried: root, unshare --user --map-root-user --net, passwordless sudo." >&2
    echo "  The kernel WireGuard scenario needs CAP_NET_ADMIN over a throwaway" >&2
    echo "  network namespace. Running only the controlled-snapshot suite; the" >&2
    echo "  kernel scenario is NOT green." >&2
    run_suite "$work/wirelogd-e2e.test" -test.v -test.count=1 -test.timeout=10m -test.run '^TestE2EControlledEdgeCases$' || status=$?
    if [ "$status" -ne 0 ]; then
        report_fail "$status"
        exit "$status"
    fi
    verify_results 'TestE2EControlledEdgeCases' || exit "$?"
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

if "$smoke"; then
    # Kernel smoke is partial by design: only its two phases must have
    # passed, each as a real result line, and the package result line
    # must be present. A missing phase is an explicit FAIL, never green.
    for phase in namespace_without_devices_emits_nothing first_handshake_over_real_traffic; do
        if ! anchored_result PASS "TestE2ERealKernelHandshakeAuditing/$phase"; then
            echo "E2E REPORT: FAIL — kernel smoke phase $phase did not pass." >&2
            exit 1
        fi
    done
    grep_status=0
    grep -Eq '^PASS$' "$report" || grep_status=$?
    if [ "$grep_status" -gt 1 ]; then
        echo "E2E REPORT: FAIL — reading the e2e output failed (exit $grep_status)." >&2
        exit "$grep_status"
    fi
    if [ "$grep_status" -ne 0 ]; then
        echo "E2E REPORT: FAIL — the suite's package result line (PASS) is missing." >&2
        exit 1
    fi
    echo 'E2E REPORT: PARTIAL — kernel smoke passed; the full suite did not run.'
else
    # A passing status is green only when every required test result —
    # the kernel scenario and each of its phases, plus the controlled,
    # fixture and isolation suites — appears as a real result line in
    # the captured output. A missing result (a wrong filter, a misbuilt
    # binary, a silent skip without the UNMET marker) is a FAIL, never a
    # green run; only results excused by an UNMET-PREREQUISITE skip turn
    # the run into an UNMET PREREQUISITE with exit 77.
    verify_results "${required_results[@]}" || exit "$?"
    echo "E2E REPORT: PASS — the kernel WireGuard scenario ran to completion."
fi
