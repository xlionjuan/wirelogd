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

`scripts/e2e/run-e2e.sh` builds the daemon, then provides one network
namespace through the strongest privilege path available:

| Path | Command | Where it applies |
| ---- | ------- | ---------------- |
| Already privileged | `unshare --net` | CI jobs, root shells |
| Unprivileged user namespaces | `unshare --user --map-root-user --net` | Most modern Linux desktops; kernel WireGuard accepts administration from the user namespace that owns the network namespace |
| Passwordless sudo | `sudo unshare --net` | CI runners |
| None of these | — | The script prints `E2E REPORT: UNMET PREREQUISITE`, runs only the controlled-snapshot suite, and exits 77 |

The suite never fakes a green run. `go test` prints `t.Skipf` messages
only in verbose mode, so the runner always passes `-v` and captures the
whole log — without it, a skipped kernel scenario would be invisible
and the run would look green. The script greps the captured log for
the `UNMET PREREQUISITE` marker and exits 77 on any hit. That covers
both the kernel scenario refusing the initial (host) namespace — a
direct `go test -tags=e2e -v` run reports the marker as a skip — and a
privilege path that exists but cannot run a kernel scenario for another
reason (for example a kernel without the WireGuard module).
GitHub's `E2E` workflow (`workflow_dispatch`, `.github/workflows/e2e.yml`)
runs the same recipe on a hosted runner, where the sudo path applies.

## Scenarios

`TestE2ERealKernelHandshakeAuditing` (e2e_real_kernel_test.go) drives
the daemon under test inside the namespace. Every subtest is one phase
of a single timeline; pairs of WireGuard interfaces exchange over the
namespace's loopback, and the suite reads the kernel's own handshake
timestamps through wgctrl-go as evidence. Phases, in order:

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
   AC2) — the second pair never receives application traffic: the left
   peer's persistent keepalive timer alone drives the exchange. The
   responder's kernel timestamp appears strictly after the initiator's,
   which is the evidence that the empty keepalive completed the
   responder's key confirmation.
4. **Restart over existing handshakes does not replay** (#27 AC3) — a
   fresh daemon over four interfaces with completed handshakes
   establishes its baseline silently.
5. **Routine update and endpoint-only change emit nothing** (#27 AC3)
   — a datagram over the established session moves nothing; a
   peer endpoint change (verified in the kernel, timestamp unchanged)
   creates no handshake event.
6. **Subsequent qualifying handshake is logged** (#27 AC3) — a fresh
   pair completing a new kernel handshake after the restart is
   recorded by the running daemon.

`TestE2EControlledEdgeCases` (e2e_controlled_test.go) covers the cases
a live kernel cannot reproduce reliably (#27 AC4): clock steps
backwards and into the future, a long qualifying gap at full
nanosecond precision, routine rekeys within the threshold staying
suppressed while the baseline advances, query failures before the
first success establishing no baseline, and a query failure with
recovery retaining peer state and marking the observation gap. These
cases drive the same pipeline the daemon runs — snapshot, state model,
JSON Lines writer, identical record ordering — with injected
snapshots, and assert every emitted line parses as an audit record
(#23, #24).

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
run: no named namespace is registered, nothing leaks to the host. The
Go side deletes its interfaces through `t.Cleanup`, stops the daemon
through `t.Cleanup`, and writes all output files under `t.TempDir`.
