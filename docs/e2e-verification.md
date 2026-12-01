# E2E verification

The E2E suite (#27) exercises the real kernel WireGuard, wgctrl-go,
the daemon and the stdout JSON Lines path in one isolated Linux
network namespace, and keeps the routine unit tests unprivileged. All
of it sits behind the `e2e` build tag, so `go test ./...` and
`just verify` never run it.

## How to run

```
just test-e2e
```

`scripts/e2e/run-e2e.sh` builds the daemon and the race-instrumented
e2e test binary first — outside any isolation, so a namespace without
network or module cache never resolves a dependency — then provides
one network namespace through the strongest privilege path available
and runs the prebuilt test binary inside it:

| Path | Command | Where it applies |
| ---- | ------- | ---------------- |
| Already privileged | `unshare --net` | CI jobs, root shells |
| Unprivileged user namespaces | `unshare --user --map-root-user --net` | Most modern Linux desktops; kernel WireGuard accepts administration from the user namespace that owns the network namespace |
| Passwordless sudo | `sudo -n unshare --net` | CI runners |
| None of these | — | The script prints `E2E REPORT: UNMET PREREQUISITE`, runs only the controlled-snapshot suite, and exits 77 |

After `unshare` succeeds, a trusted shell helper in the new namespace
opens `/proc/thread-self/ns/net` and passes its open descriptor to the
test binary as `E2E_NETNS_FD`. Before any `ip` operation, the kernel
scenario verifies that the descriptor is a network namespace and its
device and inode match the current thread's network namespace. Missing,
invalid or mismatched descriptors fail closed. The sudo path uses
`sudo -n` before unshare, and opens the descriptor only afterwards.

This is protection against accidental misuse, not a security boundary:
a malicious same-privilege actor controlling the launcher or descriptor
can supply the current namespace and defeat the check. Run only through
the trusted runner and do not fabricate the descriptor for direct tests.

Every outcome reaches one classification. A build failure, an unshare
that cannot start the namespace at suite time, or a failing suite
prints `E2E REPORT: FAIL` and keeps its own nonzero exit code. A
passing privileged run is still checked for skipped kernel scenarios:
the full privileged suite runs with `-test.v` — `go test` prints
`t.Skipf` messages only in verbose mode, so without it a skipped
kernel scenario would be invisible and the run would look green —
and the script greps the captured log for the `UNMET PREREQUISITE`
marker, exiting 77 on any hit. That covers both the kernel scenario
refusing an unconfirmed namespace and a privilege path that exists
but cannot run a kernel scenario for another reason (for example a
kernel without the WireGuard module). The exit-77 classification
therefore describes a run whose tests succeeded; any failure keeps
its own status first. The controlled-only fallback is not verbose —
nothing can skip there, and a failing fallback run likewise keeps its
own status. GitHub's `E2E` workflow (`workflow_dispatch`,
`.github/workflows/e2e.yml`) runs the same recipe on a hosted runner,
where the sudo path applies; there is no separate workflow precheck,
so the runner alone classifies the result.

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
teardown. The daemon is
stopped through `t.Cleanup` — SIGTERM, then a kill once a timeout
passes — and it carries a parent-death signal, so it cannot outlive
the test process even when the process is torn down without running
any cleanup at all (a test timeout, a hard kill): it can never keep
holding the namespace on its own. All output files live under
`t.TempDir`; the runner's report and its binaries live in the
runner's own `mktemp` directory, removed by an `EXIT` trap.
