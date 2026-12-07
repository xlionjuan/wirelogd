//go:build e2e

// Classification tests for scripts/e2e/run-e2e.sh (the #27 E2E runner).
//
// The runner is driven end to end in a hermetic stub environment: a fake
// `go` that "builds" a scriptable fake suite binary, a fake `unshare`
// whose probe answers are configurable, a fake `sudo` and `id`, and a
// `tee` that delegates to the real one (optionally removing the report
// afterwards to reproduce a report-read failure). No kernel, no root,
// no real namespaces — every outcome must reach exactly one
// classification:
//
//   - a passing privileged run is green only when every required test
//     result appears as a real result line (anchored, with the package
//     "ok" line present); a missing result is a FAIL, never a silent
//     green (each omission is checked individually), and only results
//     excused by an UNMET-PREREQUISITE skip turn the run into an UNMET;
//   - the controlled-only fallback verifies the controlled result
//     actually ran and passed before reporting UNMET;
//   - a failing suite keeps its own exit code under an explicit FAIL;
//   - a passing run that reports UNMET PREREQUISITE exits 77;
//   - namespace-probe failures are classified: a known
//     permission-family failure (or a missing unshare) is an unmet
//     prerequisite that falls through to the controlled-only fallback,
//     while an unexpected failure — including a probe process that ran
//     and exited 127 with its own diagnostic — is a FAIL with the
//     original exit code;
//   - the work root never sits under /run or /var, and the executable
//     probe is created inside a private mktemp -d directory;
//   - the nested re-exec honors an executable TMPDIR and falls back when
//     the configured one cannot execute binaries;
//   - reading the captured report preserves the read error's status.
//
// requiredRunnerResults below must stay in sync with the runner's
// required_results array: the all-results case fails when the script
// requires something this file does not list, and every omission case
// fails when the script does not require something listed here.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// requiredRunnerResults mirrors run-e2e.sh's required_results: the top
// level test results and every kernel phase a full run must show.
var requiredRunnerResults = []string{
	"TestE2ERealKernelHandshakeAuditing",
	"TestE2ERealKernelHandshakeAuditing/namespace_without_devices_emits_nothing",
	"TestE2ERealKernelHandshakeAuditing/first_handshake_over_real_traffic",
	"TestE2ERealKernelHandshakeAuditing/responder_confirmed_by_empty_keepalive_without_payload",
	"TestE2ERealKernelHandshakeAuditing/restart_over_existing_handshakes_does_not_replay",
	"TestE2ERealKernelHandshakeAuditing/routine_rekey_within_the_threshold_is_suppressed",
	"TestE2ERealKernelHandshakeAuditing/endpoint-only_change_emits_nothing",
	"TestE2ERealKernelHandshakeAuditing/qualifying_handshake_gap_on_the_established_pair_is_logged",
	"TestE2ERealKernelHandshakeAuditing/new_pair's_first_handshake_after_the_restart_is_logged",
	"TestE2EControlledEdgeCases",
	"TestE2EPairSetupCleansUpAfterPartialCreation",
	"TestE2EAuditStreamParsing",
	"TestE2ENamespaceFD",
	"TestE2ENamespaceIdentity",
	"TestE2ENamespaceHelperHandoff",
	"TestE2ENamespaceHelperOpenFailure",
	"TestE2ENamespaceDifferentProcess",
	"TestE2EProbeCleanup",
	"TestE2ERejectInvalidMountDescriptor",
	"TestE2EMountFixtureHandoff/tmp-fixture",
	"TestE2EMountFixtureHandoff/run-fixture",
	"TestE2ESocketIsolationGuard",
	"TestE2ESocketNamespaceProbeClassification",
	"TestE2ERunnerClassification",
}

const fakeSuiteTemplate = `#!/bin/bash
# Fake e2e suite: emits canned go-test output and exits per environment.
if [ -n "${E2E_FAKE_SUITE_ARGLOG:-}" ]; then
    printf '%s\n' "$@" > "$E2E_FAKE_SUITE_ARGLOG"
fi
cat "${E2E_FAKE_SUITE_OUTFILE:?no canned output configured}"
exit ${E2E_FAKE_SUITE_EXIT:-0}
`

const stubGoScript = `#!/bin/bash
# Fake go: only "go build -o OUT ." and "go test -c ... -o OUT ." forms.
out=
prev=
for arg in "$@"; do
    if [ "$prev" = "-o" ]; then out=$arg; fi
    prev=$arg
done
if [ -z "$out" ]; then
    echo "stub go: no -o argument in: $*" >&2
    exit 2
fi
cp "${E2E_FAKE_SUITE_SCRIPT:?}" "$out" && chmod +x "$out"
`

const stubUnshareScript = `#!/bin/bash
# Fake unshare. The probe call ends in "true"; a suite call carries the
# fake suite binary (basename wirelogd-e2e.test), which is exec'd
# directly — no real namespaces are involved.
last=
for arg in "$@"; do last=$arg; done
if [ "$last" = "true" ]; then
    case ${E2E_FAKE_UNSHARE_PROBE:-ok} in
        ok) exit 0 ;;
        denied)
            # Locale-aware like the real unshare: kernel failure
            # messages are localized, so a permission failure on a
            # non-English system does not match the English patterns
            # unless the probe is compared in the C locale.
            case ${LC_ALL:-C} in
                C|POSIX)
                    echo 'unshare: unshare failed: Operation not permitted' >&2 ;;
                *)
                    echo 'unshare: unshare fehlgeschlagen: Operation nicht erlaubt' >&2 ;;
            esac
            exit 1 ;;
        unknown)
            echo 'unshare: helper crashed unexpectedly' >&2
            exit 1 ;;
        diag127)
            # The probe process itself started, printed its own
            # diagnostic and exited 127 — distinguishable from the
            # shell's exec failure, which carries different wording.
            echo 'unshare: probe subcommand failed unexpectedly' >&2
            exit 127 ;;
        exit42) exit 42 ;;
        *)
            echo "stub unshare: unknown probe mode $E2E_FAKE_UNSHARE_PROBE" >&2
            exit 3 ;;
    esac
fi
args=()
passing=0
for arg in "$@"; do
    if [ "$passing" = 0 ]; then
        if [ "${arg##*/}" = "wirelogd-e2e.test" ]; then
            passing=1
            # The suite path is the command; it always contains a
            # slash, so exec never parses it as an option.
            args=("$arg")
        fi
        continue
    fi
    args+=("$arg")
done
if [ "$passing" = 0 ]; then
    echo "stub unshare: suite binary not found in: $*" >&2
    exit 3
fi
exec "${args[@]}"
`

// stubUnshareMissingScript shadows a missing unshare: both the probe
// and any later path keep failing as if the binary were absent.
const stubUnshareMissingScript = `#!/bin/bash
echo 'bash: unshare: command not found' >&2
exit 127
`

const stubSudoScript = `#!/bin/bash
# Fake sudo: supports "sudo -n true" and "sudo -n env VAR=... cmd ...".
if [ "${1:-}" = "-n" ]; then shift; fi
if [ "${1:-}" = "true" ]; then
    exit ${E2E_FAKE_SUDO_STATUS:-1}
fi
if [ "${1:-}" = "env" ]; then
    shift
    while [[ ${1:-} == *[A-Za-z_]*=* ]]; do
        export "$1"
        shift
    done
fi
exec "$@"
`

const stubIDScript = `#!/bin/sh
# Fake id: only the "id -u" form the runner uses.
if [ "${1:-}" = "-u" ]; then
    echo "${E2E_FAKE_ID_UID:-1000}"
    exit 0
fi
echo "stub id: unsupported form: $*" >&2
exit 2
`

const stubTeeScript = `#!/bin/bash
# Fake tee: delegates to the real tee found at setup time; optionally
# removes the report afterwards so the runner's classification reads a
# report that can no longer be opened.
if [ "${E2E_FAKE_TEE_RM:-0}" = "1" ]; then
    "$E2E_FAKE_REAL_TEE" "$@"
    status=$?
    for arg in "$@"; do
        case $arg in -*) ;; *) rm -f -- "$arg" ;; esac
    done
    exit $status
fi
exec "$E2E_FAKE_REAL_TEE" "$@"
`

const stubMktempScript = `#!/bin/bash
# Fake mktemp: logs every invocation, then delegates to the real mktemp
# resolved at setup time. The log is how the tests observe which
# temporary paths the runner creates and where.
if [ -n "${E2E_FAKE_MKTEMP_LOG:-}" ]; then
    printf '%s\n' "$*" >> "$E2E_FAKE_MKTEMP_LOG"
fi
exec "${E2E_FAKE_REAL_MKTEMP:?no real mktemp configured}" "$@"
`

// runnerCase configures one hermetic runner invocation.
type runnerCase struct {
	// canned is the go-test output the fake suite prints.
	canned string
	// suiteExit is the fake suite's exit status.
	suiteExit int
	// unshareProbe selects the fake unshare's probe behavior: ok,
	// denied, unknown or exit42.
	unshareProbe string
	// sudoStatus is the exit status of `sudo -n true` (1 = no
	// passwordless sudo).
	sudoStatus int
	// noUnshare makes unshare resolve to a command-not-found stub:
	// the real PATH must stay shadowed for the case to be hermetic.
	noUnshare bool
	// teeRM makes the fake tee delete the report after writing it.
	teeRM bool
	// smoke passes --kernel-smoke.
	smoke bool
	// tmpDir overrides the TMPDIR handed to the runner (default: a
	// directory under the case dir).
	tmpDir string
}

// runRunnerStubEnv prepares one case directory with the stub
// environment: fake go/unshare/sudo/id/tee binaries and the fake suite,
// returning the env for a runner invocation.
func runRunnerStubEnv(t *testing.T, caseDir string, rc runnerCase) []string {
	t.Helper()

	stubDir := filepath.Join(caseDir, "stubs")
	if err := os.Mkdir(stubDir, 0o755); err != nil {
		t.Fatal(err)
	}

	fakeSuite := filepath.Join(caseDir, "fake-suite.sh")
	if err := os.WriteFile(fakeSuite, []byte(fakeSuiteTemplate), 0o755); err != nil {
		t.Fatal(err)
	}
	outfile := filepath.Join(caseDir, "canned-output.txt")
	if err := os.WriteFile(outfile, []byte(rc.canned), 0o644); err != nil {
		t.Fatal(err)
	}

	// The real tee must be resolved before the stub dir masks PATH.
	realTee, err := exec.LookPath("tee")
	if err != nil {
		t.Fatalf("locate the real tee: %v", err)
	}

	// The real mktemp must be resolved before the stub dir masks PATH,
	// exactly like the real tee.
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatalf("locate the real mktemp: %v", err)
	}

	stubs := map[string]string{
		"go":     stubGoScript,
		"sudo":   stubSudoScript,
		"id":     stubIDScript,
		"tee":    stubTeeScript,
		"mktemp": stubMktempScript,
	}
	if rc.noUnshare {
		stubs["unshare"] = stubUnshareMissingScript
	} else {
		stubs["unshare"] = stubUnshareScript
	}
	for name, script := range stubs {
		path := filepath.Join(stubDir, name)
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	env := append(os.Environ(),
		"PATH="+stubDir+":"+os.Getenv("PATH"),
		"E2E_FAKE_SUITE_SCRIPT="+fakeSuite,
		"E2E_FAKE_SUITE_OUTFILE="+outfile,
		fmt.Sprintf("E2E_FAKE_SUITE_EXIT=%d", rc.suiteExit),
		"E2E_FAKE_REAL_TEE="+realTee,
		"E2E_FAKE_REAL_MKTEMP="+realMktemp,
	)
	// sudoStatus is the exit status of `sudo -n true`: 0 means
	// passwordless sudo, any nonzero status means there is none. It is
	// always exported — leaving it unset would map sudoStatus 0 to the
	// stub's own default (exit 1) and invert the mapping, making
	// passwordless sudo unreachable for every case.
	env = append(env, fmt.Sprintf("E2E_FAKE_SUDO_STATUS=%d", rc.sudoStatus))
	if rc.unshareProbe != "" {
		env = append(env, "E2E_FAKE_UNSHARE_PROBE="+rc.unshareProbe)
	}
	if rc.teeRM {
		env = append(env, "E2E_FAKE_TEE_RM=1")
	}
	return env
}

// runRunner executes scripts/e2e/run-e2e.sh in the stub environment and
// returns the combined output and exit status.
func runRunner(t *testing.T, rc runnerCase) (string, int) {
	t.Helper()

	caseDir := t.TempDir()
	env := runRunnerStubEnv(t, caseDir, rc)

	tmpDir := rc.tmpDir
	if tmpDir == "" {
		tmpDir = filepath.Join(caseDir, "tmp")
		if err := os.Mkdir(tmpDir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	args := []string{e2eRunnerScriptPath(t)}
	if rc.smoke {
		args = append(args, "--kernel-smoke")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", args...)
	cmd.Dir = "."
	cmd.Env = append(env, "TMPDIR="+tmpDir)

	out, err := cmd.CombinedOutput()
	status := e2eExitStatus(t, err, out, "run the runner")
	if ctx.Err() != nil {
		t.Fatalf("the runner did not finish within its classification timeout\n%s", out)
	}
	return string(out), status
}

// e2eExitStatus classifies the result of one runner invocation: the
// process's own exit status when it ran and exited, and a fatal test
// error with the captured output when the invocation failed otherwise.
func e2eExitStatus(t *testing.T, err error, out []byte, context string) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("%s: %v\n%s", context, err, out)
	}
	return exitErr.ExitCode()
}

func e2eRunnerScriptPath(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("scripts", "e2e", "run-e2e.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("locate %s: %v", abs, err)
	}
	return abs
}

// suiteOutput renders the canned -test.v output of a complete passing
// run — every required result, in order, plus the binary's final PASS
// package result line — with the result named omit left out. An empty
// omit renders every result; no required result name is empty, so "" is
// a safe sentinel.
func suiteOutput(omit string) string {
	var b strings.Builder
	for _, name := range requiredRunnerResults {
		if name == omit {
			continue
		}
		if strings.Contains(name, "/") {
			fmt.Fprintf(&b, "    --- PASS: %s (1.00s)\n", name)
			continue
		}
		fmt.Fprintf(&b, "--- PASS: %s (600.00s)\n", name)
	}
	b.WriteString("PASS\n")
	return b.String()
}

// fullSuiteOutput is the canned -test.v output of a complete passing
// run: every required result, in order, plus the trailing ok line.
func fullSuiteOutput() string {
	return suiteOutput("")
}

// outputMissing renders fullSuiteOutput without one required result.
func outputMissing(name string) string {
	return suiteOutput(name)
}

// controlledOnlyOutput is the canned verbose output of a controlled
// suite that passed alone: the runner's fallback classification.
func controlledOnlyOutput() string {
	return "--- PASS: TestE2EControlledEdgeCases (0.01s)\nPASS\n"
}

func assertReport(t *testing.T, out string, status, wantStatus int, wantLines ...string) {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("runner exit status = %d, want %d\noutput:\n%s", status, wantStatus, out)
	}
	for _, want := range wantLines {
		if !strings.Contains(out, want) {
			t.Fatalf("runner output missing %q\noutput:\n%s", want, out)
		}
	}
}

func TestE2ERunnerClassification(t *testing.T) {
	t.Run("full privileged run passes with every required result", func(t *testing.T) {
		out, status := runRunner(t, runnerCase{canned: fullSuiteOutput()})
		assertReport(t, out, status, 0, "E2E REPORT: PASS")
	})

	t.Run("full privileged run carries -test.v so skips stay visible", func(t *testing.T) {
		arglog := filepath.Join(t.TempDir(), "args.txt")
		t.Setenv("E2E_FAKE_SUITE_ARGLOG", arglog)
		out, status := runRunner(t, runnerCase{canned: fullSuiteOutput()})
		assertReport(t, out, status, 0, "E2E REPORT: PASS")
		data, err := os.ReadFile(arglog)
		if err != nil {
			t.Fatalf("the privileged invocation did not reach the suite: %v", err)
		}
		if !strings.Contains(string(data), "-test.v") {
			t.Fatalf("the privileged suite invocation lost -test.v, args:\n%s", data)
		}
	})

	t.Run("each missing required result is a FAIL, never a green run", func(t *testing.T) {
		for _, name := range requiredRunnerResults {
			t.Run(name, func(t *testing.T) {
				out, status := runRunner(t, runnerCase{canned: outputMissing(name)})
				assertReport(t, out, status, 1,
					"E2E REPORT: FAIL",
					"required test result missing: "+name)
			})
		}
	})

	t.Run("a diagnostic quoting a result is not the result", func(t *testing.T) {
		// The real run-fixture result line is gone; only a diagnostic
		// line quoting the result remains. A substring grep would count
		// it as the result and fake a green run.
		missing := "    --- PASS: TestE2EMountFixtureHandoff/run-fixture (1.00s)\n"
		if !strings.Contains(fullSuiteOutput(), missing) {
			t.Fatalf("the suite output template changed: %q is no longer a result line", missing)
		}
		diagnostic := "        e2e_mount_guard_test.go:1: replay diagnostic: --- PASS: TestE2EMountFixtureHandoff/run-fixture (1.00s)\n"
		out, status := runRunner(t, runnerCase{
			canned: strings.Replace(fullSuiteOutput(), missing, diagnostic, 1),
		})
		assertReport(t, out, status, 1,
			"E2E REPORT: FAIL",
			"required test result missing: TestE2EMountFixtureHandoff/run-fixture")
	})

	t.Run("a missing package result line is a FAIL", func(t *testing.T) {
		// Without the binary's final PASS line the suite never
		// completed its package run; result lines alone must not fake a
		// green run.
		final := "PASS\n"
		if !strings.HasSuffix(fullSuiteOutput(), final) {
			t.Fatalf("the suite output template changed: %q is no longer the package result line", final)
		}
		out, status := runRunner(t, runnerCase{
			canned: strings.TrimSuffix(fullSuiteOutput(), final),
		})
		assertReport(t, out, status, 1, "E2E REPORT: FAIL")
	})

	t.Run("an unrelated missing result is a FAIL even when another test skipped UNMET", func(t *testing.T) {
		// TestE2ESocketIsolationGuard skipped with the UNMET marker
		// (excused), but the tmp-fixture result is missing without any
		// skip: that missing result is a FAIL, never an UNMET.
		// go test prints the skip message before the result line.
		skipBlock := "        e2e_socket_guard_test.go:1: UNMET PREREQUISITE: nested namespaces unavailable\n" +
			"--- SKIP: TestE2ESocketIsolationGuard (0.00s)\n"
		skipOut := strings.Replace(fullSuiteOutput(),
			"--- PASS: TestE2ESocketIsolationGuard (600.00s)\n", skipBlock, 1)
		if skipOut == fullSuiteOutput() {
			t.Fatalf("the suite output template changed: TestE2ESocketIsolationGuard is no longer a result line")
		}
		canned := strings.Replace(skipOut,
			"    --- PASS: TestE2EMountFixtureHandoff/tmp-fixture (1.00s)\n", "", 1)
		if canned == skipOut {
			t.Fatalf("the suite output template changed: TestE2EMountFixtureHandoff/tmp-fixture is no longer a result line")
		}
		out, status := runRunner(t, runnerCase{canned: canned})
		assertReport(t, out, status, 1,
			"E2E REPORT: FAIL",
			"required test result missing: TestE2EMountFixtureHandoff/tmp-fixture")
	})

	t.Run("an excused skip still reports UNMET instead of faking green", func(t *testing.T) {
		// Only TestE2ESocketIsolationGuard is missing, and it skipped
		// with the UNMET marker: the run exits 77, never green. go test
		// prints the skip message before the result line.
		skipBlock := "        e2e_socket_guard_test.go:1: UNMET PREREQUISITE: nested namespaces unavailable\n" +
			"--- SKIP: TestE2ESocketIsolationGuard (0.00s)\n"
		canned := strings.Replace(fullSuiteOutput(),
			"--- PASS: TestE2ESocketIsolationGuard (600.00s)\n", skipBlock, 1)
		if canned == fullSuiteOutput() {
			t.Fatalf("the suite output template changed: TestE2ESocketIsolationGuard is no longer a result line")
		}
		out, status := runRunner(t, runnerCase{canned: canned})
		assertReport(t, out, status, 77, "E2E REPORT: UNMET PREREQUISITE")
	})

	t.Run("suite failure keeps its exit code under an explicit FAIL", func(t *testing.T) {
		out, status := runRunner(t, runnerCase{
			canned:    fullSuiteOutput() + "FAIL: something failed\n",
			suiteExit: 3,
		})
		assertReport(t, out, status, 3, "E2E REPORT: FAIL — the e2e suite exited with status 3")
	})

	t.Run("a passing run that reports UNMET PREREQUISITE exits 77", func(t *testing.T) {
		out, status := runRunner(t, runnerCase{
			canned: "    --- SKIP: TestE2ERealKernelHandshakeAuditing (0.00s)\n" +
				"        e2e_harness_test.go:1: UNMET PREREQUISITE: cannot create a kernel WireGuard interface\n" +
				fullSuiteOutput(),
		})
		assertReport(t, out, status, 77, "E2E REPORT: UNMET PREREQUISITE")
	})

	t.Run("fallback without the controlled result is a FAIL, not UNMET", func(t *testing.T) {
		// A filtered or misbuilt suite can exit 0 without running the
		// controlled tests ("testing: warning: no tests to run"): the
		// fallback must verify the controlled result actually passed —
		// a missing required result is a FAIL, never an UNMET.
		out, status := runRunner(t, runnerCase{
			canned:       "testing: warning: no tests to run\nPASS\n",
			unshareProbe: "denied",
			sudoStatus:   1,
		})
		assertReport(t, out, status, 1, "E2E REPORT: FAIL")
		if strings.Contains(out, "UNMET PREREQUISITE") {
			t.Fatalf("a fallback without the controlled result must not classify as UNMET:\n%s", out)
		}
	})

	t.Run("known permission probe failure falls through to the controlled-only fallback", func(t *testing.T) {
		arglog := filepath.Join(t.TempDir(), "args.txt")
		t.Setenv("E2E_FAKE_SUITE_ARGLOG", arglog)
		// sudoStatus 1 pins "no passwordless sudo": with sudo available
		// the runner would take the sudo path instead of the fallback.
		out, status := runRunner(t, runnerCase{
			canned:       controlledOnlyOutput(),
			unshareProbe: "denied",
			sudoStatus:   1,
		})
		assertReport(t, out, status, 77, "E2E REPORT: UNMET PREREQUISITE")
		data, err := os.ReadFile(arglog)
		if err != nil {
			t.Fatalf("the fallback suite did not run: %v", err)
		}
		if !strings.Contains(string(data), "TestE2EControlledEdgeCases") {
			t.Fatalf("the fallback did not run the controlled-only suite, args:\n%s", data)
		}
		if !strings.Contains(string(data), "-test.v") {
			t.Fatalf("the controlled-only fallback must use verbose output so the controlled result is verifiable, args:\n%s", data)
		}
	})

	t.Run("a permission probe failure classifies the same way on a localized system", func(t *testing.T) {
		arglog := filepath.Join(t.TempDir(), "args.txt")
		t.Setenv("E2E_FAKE_SUITE_ARGLOG", arglog)
		// unshare's failure messages are localized: the stub prints the
		// permission failure in German under any non-C locale, as a real
		// unshare would on a de_DE system. The runner must compare the
		// probe's output in the C locale — mirroring the Go probes — so
		// the classification is locale-independent and this falls through
		// to the fallback, never an unexpected-probe-failure FAIL.
		t.Setenv("LC_ALL", "de_DE.UTF-8")
		out, status := runRunner(t, runnerCase{
			canned:       controlledOnlyOutput(),
			unshareProbe: "denied",
			sudoStatus:   1,
		})
		assertReport(t, out, status, 77, "E2E REPORT: UNMET PREREQUISITE")
		if strings.Contains(out, "unexpected namespace probe failure") {
			t.Fatalf("a localized permission failure must not classify as unexpected:\n%s", out)
		}
		data, err := os.ReadFile(arglog)
		if err != nil {
			t.Fatalf("the fallback suite did not run: %v", err)
		}
		if !strings.Contains(string(data), "TestE2EControlledEdgeCases") {
			t.Fatalf("the fallback did not run the controlled-only suite, args:\n%s", data)
		}
	})

	t.Run("passwordless sudo runs the full suite through the sudo path", func(t *testing.T) {
		arglog := filepath.Join(t.TempDir(), "args.txt")
		t.Setenv("E2E_FAKE_SUITE_ARGLOG", arglog)
		// sudoStatus 0 (the zero value) now really means passwordless
		// sudo: with the probe unavailable, the runner's sudo path is
		// the last privilege route to a namespace and must carry the
		// full suite invocation, -test.v included.
		out, status := runRunner(t, runnerCase{
			canned:       fullSuiteOutput(),
			unshareProbe: "denied",
			sudoStatus:   0,
		})
		assertReport(t, out, status, 0,
			"E2E REPORT: PASS",
			"==> running the e2e suite through sudo in a fresh network namespace")
		data, err := os.ReadFile(arglog)
		if err != nil {
			t.Fatalf("the sudo-path suite did not run: %v", err)
		}
		if !strings.Contains(string(data), "-test.v") {
			t.Fatalf("the sudo-path suite invocation lost -test.v, args:\n%s", data)
		}
	})

	t.Run("unexpected probe failure is a FAIL with the original exit code", func(t *testing.T) {
		out, status := runRunner(t, runnerCase{
			canned:       fullSuiteOutput(),
			unshareProbe: "unknown",
		})
		assertReport(t, out, status, 1, "E2E REPORT: FAIL")
		if strings.Contains(out, "UNMET PREREQUISITE") {
			t.Fatalf("an unexpected probe failure must not be classified UNMET:\n%s", out)
		}
	})

	t.Run("unexpected probe exit status is preserved", func(t *testing.T) {
		out, status := runRunner(t, runnerCase{
			canned:       fullSuiteOutput(),
			unshareProbe: "exit42",
		})
		assertReport(t, out, status, 42, "E2E REPORT: FAIL")
	})

	t.Run("a probe that exits 127 with its own diagnostic is a FAIL, not a missing unshare", func(t *testing.T) {
		// command -v already found the binary: a 127 coming back from
		// the probe process carries the probe's own diagnostic, so it
		// is an unexpected failure — the original exit status must be
		// preserved and the run must not fall through to the fallback
		// as if unshare were missing.
		out, status := runRunner(t, runnerCase{
			canned:       fullSuiteOutput(),
			unshareProbe: "diag127",
		})
		assertReport(t, out, status, 127, "E2E REPORT: FAIL")
		if strings.Contains(out, "UNMET PREREQUISITE") {
			t.Fatalf("a probe's own 127 with a diagnostic must not classify as a missing unshare:\n%s", out)
		}
		if !strings.Contains(out, "probe subcommand failed unexpectedly") {
			t.Fatalf("the probe's original diagnostic must be surfaced:\n%s", out)
		}
	})

	t.Run("missing unshare falls through to the controlled-only fallback even with passwordless sudo", func(t *testing.T) {
		arglog := filepath.Join(t.TempDir(), "args.txt")
		t.Setenv("E2E_FAKE_SUITE_ARGLOG", arglog)
		out, status := runRunner(t, runnerCase{
			canned:     controlledOnlyOutput(),
			noUnshare:  true,
			sudoStatus: 0,
		})
		assertReport(t, out, status, 77, "E2E REPORT: UNMET PREREQUISITE")
		data, err := os.ReadFile(arglog)
		if err != nil {
			t.Fatalf("the fallback suite did not run: %v", err)
		}
		if !strings.Contains(string(data), "TestE2EControlledEdgeCases") {
			t.Fatalf("the fallback did not run the controlled-only suite, args:\n%s", data)
		}
	})

	t.Run("fallback suite failure keeps its exit code", func(t *testing.T) {
		// sudoStatus 1 keeps this on the fallback path: passwordless
		// sudo would route the case through the sudo path instead.
		out, status := runRunner(t, runnerCase{
			canned:       "FAIL: controlled suite failed\n",
			suiteExit:    5,
			unshareProbe: "denied",
			sudoStatus:   1,
		})
		assertReport(t, out, status, 5, "E2E REPORT: FAIL — the e2e suite exited with status 5")
	})

	t.Run("smoke mode reports PARTIAL when its phases pass", func(t *testing.T) {
		var b strings.Builder
		for _, phase := range []string{
			"namespace_without_devices_emits_nothing",
			"first_handshake_over_real_traffic",
		} {
			fmt.Fprintf(&b, "--- PASS: TestE2ERealKernelHandshakeAuditing/%s (2.00s)\n", phase)
		}
		b.WriteString("PASS\n")
		out, status := runRunner(t, runnerCase{canned: b.String(), smoke: true})
		assertReport(t, out, status, 0, "E2E REPORT: PARTIAL")
	})

	t.Run("smoke mode fails when a phase is missing", func(t *testing.T) {
		out, status := runRunner(t, runnerCase{
			canned: "--- PASS: TestE2ERealKernelHandshakeAuditing/namespace_without_devices_emits_nothing (2.00s)\n",
			smoke:  true,
		})
		assertReport(t, out, status, 1,
			"E2E REPORT: FAIL",
			"kernel smoke phase first_handshake_over_real_traffic did not pass")
	})

	t.Run("smoke mode without a privilege path exits 77 without running tests", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "suite-ran")
		t.Setenv("E2E_FAKE_SUITE_ARGLOG", marker)
		out, status := runRunner(t, runnerCase{
			canned:       "--- PASS: TestE2EControlledEdgeCases (0.01s)\n",
			unshareProbe: "denied",
			sudoStatus:   1,
			smoke:        true,
		})
		assertReport(t, out, status, 77, "E2E REPORT: UNMET PREREQUISITE")
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("smoke mode ran a suite although no namespace path was available")
		}
	})

	t.Run("an unreadable report is a FAIL preserving the read error status", func(t *testing.T) {
		out, status := runRunner(t, runnerCase{
			canned: fullSuiteOutput(),
			teeRM:  true,
		})
		assertReport(t, out, status, 2, "E2E REPORT: FAIL — reading the e2e output failed")
	})

	t.Run("the exec probe is created inside a private mktemp -d directory", func(t *testing.T) {
		// The runner must not create a predictable probe path directly
		// in a shared candidate directory: as root, a colliding path
		// could be opened, chmod'ed, executed or removed before the
		// probe finishes. The probe lives and dies inside a private
		// mktemp -d directory created first.
		logPath := filepath.Join(t.TempDir(), "mktemp.log")
		t.Setenv("E2E_FAKE_MKTEMP_LOG", logPath)
		out, status := runRunner(t, runnerCase{canned: fullSuiteOutput()})
		assertReport(t, out, status, 0, "E2E REPORT: PASS")
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read the mktemp log: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		probeIdx, workIdx := -1, -1
		for i, line := range lines {
			switch {
			case strings.Contains(line, "wirelogd-e2e-exec-probe.XXXXXX"):
				probeIdx = i
			case strings.Contains(line, "wirelogd-e2e.XXXXXX"):
				workIdx = i
			}
		}
		if probeIdx < 0 {
			t.Fatalf("the runner did not create its exec probe inside a private mktemp -d directory; mktemp calls:\n%s", data)
		}
		if !strings.HasPrefix(lines[probeIdx], "-d ") {
			t.Fatalf("the exec probe directory must come from mktemp -d, got %q", lines[probeIdx])
		}
		if workIdx < 0 {
			t.Fatalf("the runner did not create its work directory via mktemp -d; mktemp calls:\n%s", data)
		}
		if probeIdx > workIdx {
			t.Fatalf("the exec probe must be created before the work directory; mktemp calls:\n%s", data)
		}
	})

	t.Run("the work root never sits under /run or /var", func(t *testing.T) {
		// The namespace helper mounts private tmpfs over /run and the
		// socket-isolation regression mounts over /var inside their
		// nested layers: a work root under either would vanish exactly
		// when the nested re-exec needs the test binary.
		base, err := os.MkdirTemp("/var/tmp", "wirelogd-e2e-f4a.")
		if err != nil {
			t.Fatalf("create a /var/tmp case directory: %v", err)
		}
		defer func() { _ = os.RemoveAll(base) }()
		tmpDir := filepath.Join(base, "tmp")
		if err := os.Mkdir(tmpDir, 0o755); err != nil {
			t.Fatal(err)
		}
		logPath := filepath.Join(t.TempDir(), "mktemp.log")
		t.Setenv("E2E_FAKE_MKTEMP_LOG", logPath)
		out, status := runRunner(t, runnerCase{canned: fullSuiteOutput(), tmpDir: tmpDir})
		assertReport(t, out, status, 0, "E2E REPORT: PASS")
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read the mktemp log: %v", err)
		}
		for _, template := range []string{"wirelogd-e2e-exec-probe.XXXXXX", "wirelogd-e2e.XXXXXX"} {
			seen := false
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				if !strings.Contains(line, template) {
					continue
				}
				seen = true
				path := strings.TrimPrefix(line, "-d ")
				if path == "/var" || path == "/run" || strings.HasPrefix(path, "/var/") || strings.HasPrefix(path, "/run/") {
					t.Fatalf("the runner created %s under /run or /var: %q", template, line)
				}
			}
			if !seen {
				t.Fatalf("expected an mktemp call for %s, got:\n%s", template, data)
			}
		}
	})

	t.Run("the noexec mount probe classifies unexpected failures", func(t *testing.T) {
		if os.Getenv("E2E_NOEXEC_PROBE_CHILD") == "1" {
			// The child runs only the probe against the stubbed unshare
			// from its PATH, classified the same way the real subtest
			// does.
			available, err := e2eMountProbeAvailable(t)
			if err != nil {
				t.Fatalf("the noexec mount probe failed unexpectedly: %v", err)
			}
			if !available {
				e2eSkipUnmet(t, "cannot mount a noexec tmpfs for the TMPDIR check: known environment limitation")
			}
			return
		}
		t.Run("an unexpected unshare failure fails the mount probe", func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestE2ERunnerClassification$/^the_noexec_mount_probe_classifies_unexpected_failures$", "-test.v")
			cmd.Dir = "."
			cmd.Env = append(os.Environ(),
				"E2E_NOEXEC_PROBE_CHILD=1",
				e2eProbeStubEnv(t, "echo 'stub unshare: probe subcommand failed unexpectedly' >&2; exit 42")[0],
			)
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "unexpected") {
				t.Fatalf("an unexpected probe failure must FAIL, got %v:\n%s", err, out)
			}
			if strings.Contains(string(out), "UNMET PREREQUISITE") {
				t.Fatalf("an unexpected probe failure must not skip:\n%s", out)
			}
		})
		t.Run("a known unshare limitation still skips UNMET", func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestE2ERunnerClassification$/^the_noexec_mount_probe_classifies_unexpected_failures$", "-test.v")
			cmd.Dir = "."
			cmd.Env = append(os.Environ(),
				"E2E_NOEXEC_PROBE_CHILD=1",
				e2eProbeStubEnv(t, "echo 'unshare: unshare failed: Operation not permitted' >&2; exit 1")[0],
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("a known probe failure must skip, got %v:\n%s", err, out)
			}
			if !strings.Contains(string(out), "UNMET PREREQUISITE") {
				t.Fatalf("a known probe failure must report UNMET PREREQUISITE:\n%s", out)
			}
		})
	})

	t.Run("the nested re-exec honors an executable TMPDIR", func(t *testing.T) {
		available, err := e2eMountProbeAvailable(t)
		if err != nil {
			t.Fatalf("cannot decide the noexec mount probe: %v", err)
		}
		if !available {
			e2eSkipUnmet(t, "cannot mount a noexec tmpfs for the TMPDIR check: known environment limitation")
		}
		caseDir := t.TempDir()
		noexec := filepath.Join(caseDir, "noexec")
		if err := os.Mkdir(noexec, 0o755); err != nil {
			t.Fatal(err)
		}

		wrapper := fmt.Sprintf(`#!/bin/bash
set -e
mount --make-rprivate /
mount -t tmpfs -o noexec,size=4m tmpfs %q
exec bash "$@"
`, noexec)
		wrapperPath := filepath.Join(caseDir, "noexec-wrapper.sh")
		if err := os.WriteFile(wrapperPath, []byte(wrapper), 0o755); err != nil {
			t.Fatal(err)
		}

		// The stub environment keeps the case hermetic: the fake go
		// "builds" the fake suite, so the only executed work-dir
		// artifact is the fake suite itself. Without the fix, its exec
		// from the noexec TMPDIR fails; with the fix, the runner moves
		// the work dir to an executable root and completes.
		stubEnv := runRunnerStubEnv(t, caseDir, runnerCase{canned: fullSuiteOutput()})
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "unshare", "--user", "--map-root-user", "--mount",
			"--propagation", "unchanged", wrapperPath, e2eRunnerScriptPath(t))
		cmd.Dir = "."
		cmd.Env = append(stubEnv, "TMPDIR="+noexec)
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			t.Fatalf("the runner did not finish inside the noexec-TMPDIR namespace\n%s", out)
		}
		status := e2eExitStatus(t, err, out, "run the runner under a noexec TMPDIR")
		assertReport(t, string(out), status, 0, "E2E REPORT: PASS")
	})
}

// e2eMountProbeAvailable reports whether this environment can mount a
// tmpfs in a disposable user+mount namespace (needed to simulate a
// noexec TMPDIR). true, nil: available. false, nil: a known environment
// limitation — the caller skips with UNMET. false, err: an unexpected
// failure — the caller must FAIL with the reason.
func e2eMountProbeAvailable(t *testing.T) (bool, error) {
	t.Helper()
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		return false, nil
	}
	dir, err := os.MkdirTemp("", "w45-mount-probe.")
	if err != nil {
		t.Fatalf("create the mount-probe directory: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	cmd := exec.Command(unshare, "--user", "--map-root-user", "--mount",
		"--propagation", "unchanged", "mount", "-t", "tmpfs", "-o", "size=1m", "tmpfs", dir)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	message := strings.TrimSpace(string(out))
	if errors.As(err, &exitErr) && e2eKnownUnshareMessage(exitErr.ExitCode(), message) {
		return false, nil
	}
	return false, fmt.Errorf("mount probe: %w: %s", err, message)
}
