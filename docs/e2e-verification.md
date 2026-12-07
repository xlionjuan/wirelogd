# E2E verification

The E2E suite (#27) exercises the real kernel WireGuard, wgctrl-go,
the daemon and the stdout JSON Lines path in one isolated Linux
network namespace, and keeps the routine unit tests unprivileged. All
of it sits behind the `e2e` build tag, so `go test ./...` and
`just verify` never run it.

## How to run

Both real-kernel entrypoints require the private mount and network namespace
handoff and fail before wgctrl, `ip`, or daemon startup when it is invalid;
a network namespace descriptor alone is insufficient.

**Isolation warning:** a network namespace alone does not isolate wgctrl's
userspace socket path. The helper masks `/run` with a private
read-only tmpfs and creates an empty `wireguard` directory; the Go guard
verifies the actual mount and both namespace handoffs.
This boundary trusts the runner and its children not to change namespaces and
does not protect against malicious same-UID processes.

```
just test-e2e
```

For a shorter, explicitly partial check of the runner, daemon and first real
handshake, run `scripts/e2e/run-e2e.sh --kernel-smoke`. It reports `PARTIAL`,
not a full-suite pass. For a non-root run, if unprivileged namespaces are
unavailable it exits 77 without attempting sudo. It does not replace the full
suite.

`scripts/e2e/run-e2e.sh` builds the daemon and the race-instrumented
e2e test binary first — outside any isolation, so a namespace without
network or module cache never resolves a dependency — then provides
one network namespace through the strongest privilege path available
and runs the prebuilt test binary inside it:

| Path | Command | Where it applies |
| ---- | ------- | ---------------- |
| Already privileged | `unshare --net --mount --propagation unchanged` | CI jobs or root shells; not validated here |
| Unprivileged user namespaces | `unshare --user --map-root-user --net --mount --propagation unchanged` | Systems that permit user namespaces |
| Passwordless sudo | `sudo -n ... unshare --net --mount --propagation unchanged` | CI path; not validated here |
| None of these | — | In full mode, the script runs only the controlled-snapshot suite and exits 77 if it succeeds; in smoke mode, it exits 77 without running tests |

The work directory holds executed binaries, so the runner needs an
executable temporary location: TMPDIR is honored when it can execute a
probe binary, and when it cannot (a `noexec` mount), the runner falls
back to `/tmp`, failing with an explicit `E2E REPORT: FAIL` when no
candidate works. Candidates under `/run` or `/var` are rejected even
when they can execute binaries: the namespace helper mounts a private
tmpfs over `/run` and the socket-isolation regression over `/var` inside
their nested layers, so a work root there would vanish exactly when the
nested re-exec needs the test binary. The probe that tests a candidate
is created inside a private `mktemp -d` directory within the candidate,
never as a predictable path in the shared directory itself. The daemon
and the e2e test binary are built into that directory, the suite's own
temporary data keeps following TMPDIR, and the runner exports the work
root as `E2E_EXEC_DIR` so the suite's own executed helper binaries (its
stubs) live in a location no isolation layer can shadow.

Before `unshare`, the runner opens the original mount and network
namespace descriptors as FDs 6 and 7. In the new namespaces, the trusted
helper first makes mount propagation private, masks `/run` with read-only
tmpfs, then opens the current network namespace as FD 3 (`E2E_NETNS_FD`) and
current mount and network namespaces as FDs 8 and 9. Before wgctrl, `ip`, or
daemon startup, the Go guard checks both old and new namespace descriptors,
their identity against the executing thread, and the actual socket-path mount.
Missing, invalid or mismatched descriptors fail closed. The sudo
path opens FDs 6 and 7 after sudo but before unshare; it is not validated.

The mount-fixture regression runs in both layouts as required suite
results — the plain tmp layout and the `/var/run/wireguard` layout the
daemon's production socket path uses (`TestE2EMountFixtureHandoff`'s
`tmp-fixture` and `run-fixture` subtests) — wherever the suite runs,
including inside the runner's namespace: there the suite process is root
in its user namespace, and the helper accepts that single root-mapped
user namespace so the fixture handoff is exercised on privileged paths
too. Each fixture invocation carries a timeout, so a wedged launcher is
killed with its output instead of hanging the suite until the 30-minute
test ceiling.

The socket-isolation regression passes the full namespace handoff
explicitly (FD 3 for the scenario's network namespace, FDs 6–9 for the
outer and inner mount/net namespaces) rather than relying on
inheritance. The nested process supplies the inner descriptors itself —
they are opened from its own current namespaces, so a stale descriptor
inherited from a previous layer can never reach the handoff — and the
outer ones are supplied explicitly by its parent. Before the scenarios
run, the nested process verifies the handoff's identity: the inner
descriptors must identify the nested namespace it runs in and the outer
ones a different namespace, so a wrong handoff fails before the guard's
socket-path check could mask it. The regression asserts the precise
refusal reason (`refusing kernel E2E: socket isolation is not verified:
/var/run is not the expected symlink`), and was checked by mutation:
with the socket-path guard disabled, the inner runs stop refusing and
the regression fails, so the test has teeth. It separately probes
whether its required nested user, network and mount namespaces are
available: a known unavailable prerequisite is reported as `UNMET
PREREQUISITE` and skipped, not counted as verified, while unexpected
probe errors and any later helper or guard failures fail. The
mount-fixture regression probes its nested namespace the same way, so a
host that denies nested namespace creation reports `UNMET PREREQUISITE`
instead of a bare failure. The kernel scenario's scratch-interface
probe classifies the same way by exit code as well as message:
permission failures and a kernel without full WireGuard support are
unmet prerequisites only when the `ip` process itself ran and exited
with the kernel-facing status 1, while a stale probe interface from an
interrupted run (`RTNETLINK answers: File exists`) is environment
pollution, not a missing prerequisite — a collision fails the scenario
with its reason. An unexpected `ip` failure — a launch failure, a
wrapper exiting with another status — fails the scenario with its
original exit code.

This is protection against accidental misuse, not a security boundary:
a malicious same-privilege actor controlling the launcher or descriptor
can supply the current namespace and defeat the check. Run only through
the trusted runner and do not fabricate the descriptor for direct tests.

Every outcome reaches one classification (`e2e_runner_test.go` drives
all of these through a hermetic stub environment). A build failure, an
unshare that cannot start the namespace at suite time, or a failing
suite prints `E2E REPORT: FAIL` and keeps its own nonzero exit code. A
passing privileged run is still checked for skipped kernel scenarios:
the full privileged suite runs with `-test.v` — `go test` prints
`t.Skipf` messages only in verbose mode, so without it a skipped
kernel scenario would be invisible and the run would look green —
and the script greps the captured log for the `UNMET PREREQUISITE`
marker, exiting 77 on any hit. A passing status is additionally green
only when every required test result appears as a real result line —
anchored to the start of the line with its duration, so a diagnostic
that merely quotes a result cannot stand in for it — and the suite
binary's final package result line (`PASS`) is present: the kernel
scenario and each
of its phases, the controlled-snapshot suite, and the fixture and
isolation suites; a missing result is a `FAIL`, never a silent green.
Only missing results whose test — or one of its ancestors — skipped
with the `UNMET PREREQUISITE` marker are excused, and any excused skip
turns the run into `UNMET PREREQUISITE` with exit 77 instead of a
green. Reading the captured log preserves the read error's status
instead of masquerading as "missing". A missing, invalid or mismatched
namespace descriptor is instead a test failure: the runner reports
`FAIL`, normally with exit 1. A successfully established namespace may
still be unable to run a kernel scenario for another reason (for
example a kernel without the WireGuard module). When a completed suite
reports an unmet prerequisite, the runner exits 77 only after the test
process succeeds; this is not a full verification pass because at least
one required check was skipped. The unprivileged namespace probe is
classified, not swallowed: a missing `unshare` (which also disqualifies
the sudo path) or a known permission-family failure falls through to
the controlled-only fallback, while an unexpected probe failure is a
`FAIL` that keeps the probe's original exit status and its diagnostic —
including a probe process that ran and exited 127 with its own
diagnostic, which is not the same as an unshare the shell cannot
execute at all. The probe's message is compared in the C locale
(`LC_ALL=C` on the probe command, mirroring the Go probes), so a
localized `unshare` message on a non-English system classifies the same
way. In full mode with no privilege path, the controlled-only fallback
runs with verbose output and verifies the controlled result actually
ran and passed before exiting 77; a filtered or misbuilt suite run
(`testing: warning: no tests to run`) exits 0 without running anything,
which is a missing required result — a `FAIL`, never an UNMET — and a
failure keeps its own status. For a non-root smoke run, if
unprivileged namespaces are unavailable, the runner exits 77 before
starting any tests and does not try sudo. GitHub's `E2E`
workflow (`workflow_dispatch`, `.github/workflows/e2e.yml`) runs the
same recipe on a hosted runner, where the sudo path applies; there is
no separate workflow precheck, so the runner alone classifies the
result. The root and sudo privilege paths themselves, and the fixture
handoff as root, have not been validated locally — no root or
passwordless-sudo environment was available.

## Scenarios

`TestE2ERealKernelHandshakeAuditing` (e2e_real_kernel_test.go) drives
the daemon under test inside the namespace. Every subtest is one phase
of a single timeline; pairs of WireGuard interfaces exchange over the
namespace's loopback, and the suite reads the kernel's own handshake
timestamps through wgctrl-go as evidence. Wherever a phase expects
silence, it first waits for the daemon's debug snapshot to show the
expected state, so the silence proves the daemon observed the state
and had nothing to report — never that it never looked. Phases, in
order:

1. **Namespace without devices emits nothing** — a successful query
   with zero devices is not a failure: no `observation_interrupted`
   record, no baseline record.
2. **First handshake over real traffic** (#27 AC1) — one UDP datagram
   routed into the left interface initiates the handshake and, as the
   application payload, confirms the responder's side. Both
   `peer_handshake_observed` records must appear with the right
   interface names, peer keys, endpoints, allowed CIDRs, kernel
   handshake timestamps equal to wgctrl's readback, observation times
   after the handshake times, and parseable JSON Lines.
3. **Responder confirmed by empty keepalive without payload** (#27
   AC2) — the second pair never receives application traffic: no
   datagram is sent to it, and the left peer's persistent keepalive —
   which may fire as soon as the interface comes up and otherwise
   every interval — drives the whole exchange. The responder's kernel
   timestamp appears strictly after the initiator's, which is the
   evidence that the empty keepalive completed the responder's key
   confirmation.
4. **Restart over existing handshakes does not replay** (#27 AC3) — a
   fresh daemon over four interfaces with completed handshakes
   establishes its baseline silently.
5. **Routine rekey within the threshold is suppressed** (#27 AC3) —
   real traffic pumps the established pair until the kernel completes
   a routine rekey, a genuinely new timestamp on both sides read back
   through wgctrl. The daemon must read the update and stay silent:
   the gap is far below the 300-second threshold, and the evidence
   condition proves the new timestamps were observed.
6. **Endpoint-only change emits nothing** (#27 AC3) — a peer endpoint
   change (verified in the kernel, timestamp unchanged) creates no
   handshake event, and the evidence condition proves the moved
   endpoint was read.
7. **Qualifying handshake gap on the established pair is logged**
   (#27 AC3) — after the threshold has passed with no traffic, one
   datagram forces a new handshake on the established pair; both sides
   are written as `after_handshake_gap`, measured from the baseline
   the suppressed rekey advanced, with the gap verified to exceed the
   threshold through wgctrl. Each record's endpoint is asserted
   against wgctrl's readback: the kernel updates a peer's endpoint to
   the source of the last authenticated packet, so the handshake
   itself roams the previously moved endpoint back to the responder's
   real source address.
8. **New pair's first handshake after the restart is logged** (#27
   AC3) — a fresh pair completing a new kernel handshake after the
   restart is recorded as `first_observed_handshake`.

After the first daemon stops — and again after the second, which the
scenario stops itself before returning — the completed audit stream is
checked against the full JSON Lines contract: every line parsed, none
blank, no oversized line, and the stream newline-terminated.

Two more tests ride along in the namespace:
`TestE2EPairSetupCleansUpAfterPartialCreation` pins that a pair whose
second interface cannot be created still removes the first, and that
the colliding interface the run did not create is left untouched; and
`TestE2EAuditStreamParsing` pins the harness's own stream checks —
blank lines, oversized lines and a missing trailing newline are
rejected.

The kernel scenario is honest about real time: it waits out the
300-second suppression threshold for actual kernel rekeys and gaps,
so a full `just test-e2e` run takes on the order of ten minutes.

`TestE2EControlledEdgeCases` (e2e_controlled_test.go) covers the cases
a live kernel cannot reproduce reliably (#27 AC4): clock steps
backwards and into the future, a long qualifying gap at full
nanosecond precision, routine rekeys within the threshold staying
suppressed while the baseline advances — including one update beyond
the threshold measured from the original baseline but within it
measured from the last suppressed handshake, which only an advancing
baseline stays silent on — query failures before the first success
establishing no baseline, and a query failure with recovery retaining
peer state and marking the observation gap. Every case also holds the
emitted stream to the full JSON Lines contract. These cases drive the
same pipeline the daemon runs — snapshot, state model, JSON Lines
writer, identical record ordering — with injected snapshots, and
assert every emitted line parses as an audit record (#23, #24).

One known limit is deliberate: the recovery dispatch (the resumed
record preceding the snapshot's findings) is re-executed by the test
harness itself, so the controlled cases verify the tracker and the
writer under the daemon's ordering rather than the daemon's own
loop; integrating #24's injectable `pollOnce` closes that gap and
needs a re-review then. For the same reason the kernel scenario's
`observed_at` is asserted within the poll window — never before the
handshake, at most 15 seconds after — rather than pinned to an exact
poll instant.

## Network setup details

Both interfaces of a pair live in the same namespace and talk over
loopback endpoints (`127.0.0.1:<port>`). Only the left interface gets
an address; the right side's tunnel address is never assigned, so the
namespace's local routing table does not capture the trigger datagram
before it enters the tunnel. What the responder decrypts is dropped
locally (the inner source is a local address), so the exchange stays
one datagram long.

## Resources

The namespace is created by `unshare` and disappears with the test
run: no named namespace is registered, nothing leaks to the host. On
the Go side, every successful `ip link add` registers its own
`t.Cleanup` the moment it happens, so a pair whose second interface
cannot be created still removes the first, and a failed probe add
never deletes an interface the run did not create. A successfully
deleted probe disarms its teardown; a failed deletion is retried at
teardown. Every mount-fixture invocation runs in its own process group,
so the invocation timeout kills the whole fixture process tree — a
surviving descendant could otherwise keep holding the namespace and
mounts the launcher created. The daemon is
stopped through `t.Cleanup` — SIGTERM, then a kill once a timeout
passes — and it carries a parent-death signal, so it cannot outlive
the test process even when the process is torn down without running
any cleanup at all (a test timeout, a hard kill): it can never keep
holding the namespace on its own. All output files live under
`t.TempDir`; the runner's report and its binaries live in the
runner's own `mktemp` directory, removed by an `EXIT` trap.
