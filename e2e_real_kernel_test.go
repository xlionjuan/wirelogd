//go:build e2e

// Kernel WireGuard end-to-end scenario (#27).
//
// The suite runs the compiled daemon and real kernel WireGuard peers
// inside one isolated network namespace (provided by
// scripts/e2e/run-e2e.sh) and checks the audit stream against the
// kernel's own handshake timestamps, read through wgctrl-go:
//
//   - a first handshake over real application traffic, with interface
//     identification, handshake and observation times and parseable
//     JSON Lines (AC#1);
//   - a responder-side handshake confirmed only by an empty keepalive
//     with no application payload anywhere in the pair, with the kernel
//     handshake timestamp as the evidence (AC#2);
//   - a daemon restart over existing handshakes: the baseline is not
//     replayed, a routine observation stays suppressed, an
//     endpoint-only change emits nothing, and a later qualifying
//     handshake is logged (AC#3).
//
// The subtests share one scenario timeline on purpose: they are phases
// of a single run, not independent cases. Everything the phases create
// — interfaces, routes, daemon processes, output files — is cleaned up
// through t.Cleanup and t.TempDir, and the namespace itself disappears
// with the run.

package main

import (
	"net"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestE2ERealKernelHandshakeAuditing(t *testing.T) {
	wg := e2eRequireKernelWireGuard(t)
	t.Cleanup(func() { _ = wg.Close() })

	dir := t.TempDir()
	testStart := time.Now()

	// All peer traffic rides the namespace's loopback; nothing leaves
	// the namespace and nothing outside is reachable.
	if err := runIP(t, "link", "set", "lo", "up"); err != nil {
		t.Fatalf("bring up the namespace's loopback: %v", err)
	}

	// pairA carries the application-traffic handshake and the
	// endpoint-only change; pairB is driven by an empty keepalive
	// alone; pairC completes the first qualifying handshake after the
	// daemon restart.
	pairA := e2eNewPair(t, "wg0", "wg1", "10.77.0.1", "10.77.0.2", 20000, 20001)
	pairB := e2eNewPair(t, "wg2", "wg3", "10.77.1.1", "10.77.1.2", 20002, 20003)
	pairC := e2eNewPair(t, "wg4", "wg5", "10.77.2.1", "10.77.2.2", 20004, 20005)

	d1 := startE2EDaemon(t, dir, "daemon1")
	var d2 *e2eDaemon

	t.Run("namespace without devices emits nothing", func(t *testing.T) {
		// A successful query with zero devices is not a failure: no
		// interrupted record, no baseline record, nothing at all.
		d1.expectNoRecords(t, 3*time.Second, "empty namespace before any interface exists")
	})

	// Pairs are created between the phases on the parent test, so their
	// cleanup runs at the end of the whole scenario instead of the end
	// of the phase that created them: later phases still use pairA and
	// the kernel state left by every pair.
	e2eSetupPair(t, wg, pairA, 0)

	t.Run("first handshake over real traffic", func(t *testing.T) {
		// AC#1: one datagram routed into wg0 initiates the handshake;
		// wg0 completes on the response and the datagram itself —
		// the application payload — confirms wg1's side when it
		// arrives. The daemon must record both handshakes.
		e2eSendDatagram(t, net.JoinHostPort(pairA.right.addr, "51820"))

		a := d1.waitAudit(t, 20*time.Second, func(a e2eAudit) bool {
			_, okLeft := a.findHandshake(pairA.left.name, pairA.right.publicKey.String())
			_, okRight := a.findHandshake(pairA.right.name, pairA.left.publicKey.String())
			return okLeft && okRight
		})
		if a.total() != 2 {
			t.Fatalf("expected exactly the two pairA handshake records, got:\n%s%s", a.describe(), d1.diagnosticsTail())
		}
		recLeft, okLeft := a.findHandshake(pairA.left.name, pairA.right.publicKey.String())
		recRight, okRight := a.findHandshake(pairA.right.name, pairA.left.publicKey.String())
		if !okLeft || !okRight {
			t.Fatalf("missing a pairA handshake record:\n%s%s", a.describe(), d1.diagnosticsTail())
		}
		kernelLeft := e2eKernelHandshake(t, wg, pairA.left.name, pairA.right.publicKey)
		kernelRight := e2eKernelHandshake(t, wg, pairA.right.name, pairA.left.publicKey)
		e2eAssertHandshakeEvent(t, recLeft, e2eWantHandshake{
			iface:      pairA.left.name,
			peer:       pairA.right.publicKey,
			reason:     reasonFirstObservedHandshake,
			endpoint:   e2eLoopbackEndpoint(pairA.right.port).String(),
			allowedIPs: []string{pairA.right.addr + "/32"},
		}, kernelLeft, testStart)
		e2eAssertHandshakeEvent(t, recRight, e2eWantHandshake{
			iface:      pairA.right.name,
			peer:       pairA.left.publicKey,
			reason:     reasonFirstObservedHandshake,
			endpoint:   e2eLoopbackEndpoint(pairA.left.port).String(),
			allowedIPs: []string{pairA.left.addr + "/32"},
		}, kernelRight, testStart)
	})

	e2eSetupPair(t, wg, pairB, 2*time.Second)

	t.Run("responder confirmed by empty keepalive without payload", func(t *testing.T) {
		// AC#2: pairB never sees an application packet — the suite
		// sends no datagram to it. The left peer's persistent keepalive
		// alone drives the exchange: it initiates the handshake while
		// no session exists, and the empty keepalive that follows is
		// what completes the responder's side, per the kernel's key
		// confirmation. The kernel handshake timestamps are the
		// evidence; the responder's is strictly later than the
		// initiator's.

		a := d1.waitAudit(t, 30*time.Second, func(a e2eAudit) bool {
			_, okInit := a.findHandshake(pairB.left.name, pairB.right.publicKey.String())
			_, okResp := a.findHandshake(pairB.right.name, pairB.left.publicKey.String())
			return okInit && okResp
		})
		if a.total() != 4 {
			t.Fatalf("expected only the four pairA and pairB handshake records, got:\n%s%s", a.describe(), d1.diagnosticsTail())
		}
		recInit, okInit := a.findHandshake(pairB.left.name, pairB.right.publicKey.String())
		recResp, okResp := a.findHandshake(pairB.right.name, pairB.left.publicKey.String())
		if !okInit || !okResp {
			t.Fatalf("missing a pairB handshake record:\n%s%s", a.describe(), d1.diagnosticsTail())
		}
		kernelInit := e2eKernelHandshake(t, wg, pairB.left.name, pairB.right.publicKey)
		kernelResp := e2eKernelHandshake(t, wg, pairB.right.name, pairB.left.publicKey)
		e2eAssertHandshakeEvent(t, recInit, e2eWantHandshake{
			iface:      pairB.left.name,
			peer:       pairB.right.publicKey,
			reason:     reasonFirstObservedHandshake,
			endpoint:   e2eLoopbackEndpoint(pairB.right.port).String(),
			allowedIPs: []string{pairB.right.addr + "/32"},
		}, kernelInit, testStart)
		e2eAssertHandshakeEvent(t, recResp, e2eWantHandshake{
			iface:      pairB.right.name,
			peer:       pairB.left.publicKey,
			reason:     reasonFirstObservedHandshake,
			endpoint:   e2eLoopbackEndpoint(pairB.left.port).String(),
			allowedIPs: []string{pairB.left.addr + "/32"},
		}, kernelResp, testStart)

		// The responder completed strictly after the initiator: the
		// kernel stamped it only when the empty keepalive arrived.
		if !kernelResp.After(kernelInit) {
			t.Fatalf("the responder's kernel timestamp %s should postdate the initiator's %s", kernelResp, kernelInit)
		}
		if !recResp.HandshakeAt.After(recInit.HandshakeAt) {
			t.Fatalf("the responder's handshake_at %s should postdate the initiator's %s", recResp.HandshakeAt, recInit.HandshakeAt)
		}
	})

	// Restart the daemon over the existing kernel handshakes. Both
	// daemon actions run at the parent level: the second daemon must
	// live for the rest of the scenario, not just the phase that
	// started it.
	if err := d1.stop(10 * time.Second); err != nil {
		t.Fatalf("the first daemon did not stop cleanly on SIGTERM: %v", err)
	}
	d2 = startE2EDaemon(t, dir, "daemon2")

	t.Run("restart over existing handshakes does not replay", func(t *testing.T) {
		// AC#3: four interfaces carry completed handshakes in the
		// kernel; a fresh daemon must establish its baseline silently.
		d2.expectNoRecords(t, 4*time.Second, "fresh daemon over four interfaces with existing handshakes")
	})

	t.Run("routine update and endpoint-only change emit nothing", func(t *testing.T) {
		// The pairA session is alive: this datagram rides it, no new
		// handshake happens, the kernel timestamp stands still — a
		// routine observation with nothing worth reporting.
		e2eSendDatagram(t, net.JoinHostPort(pairA.right.addr, "51820"))
		d2.expectNoRecords(t, 3*time.Second, "datagram over the established pairA session")

		// Endpoint-only change (a dedicated event is tracked in #31):
		// another loopback address, same port. No handshake follows,
		// so no handshake event may appear.
		before := e2eKernelHandshake(t, wg, pairA.left.name, pairA.right.publicKey)
		moved := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: int(pairA.right.port)}
		if err := wg.ConfigureDevice(pairA.left.name, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
			PublicKey: pairA.right.publicKey,
			Endpoint:  moved,
		}}}); err != nil {
			t.Fatalf("change the peer endpoint on %s: %v", pairA.left.name, err)
		}
		peer := e2ePeer(t, wg, pairA.left.name, pairA.right.publicKey)
		if peer.Endpoint == nil || peer.Endpoint.String() != moved.String() {
			t.Fatalf("the endpoint did not change on %s: got %v", pairA.left.name, peer.Endpoint)
		}
		if !peer.LastHandshakeTime.Equal(before) {
			t.Fatalf("an endpoint-only change moved the kernel handshake timestamp on %s: %s -> %s",
				pairA.left.name, before, peer.LastHandshakeTime)
		}
		d2.expectNoRecords(t, 4*time.Second, "endpoint-only change on "+pairA.left.name)
	})

	e2eSetupPair(t, wg, pairC, 0)

	t.Run("subsequent qualifying handshake is logged", func(t *testing.T) {
		// A fresh pair completing a new kernel handshake after the
		// restart must be recorded by the running daemon.
		e2eSendDatagram(t, net.JoinHostPort(pairC.right.addr, "51820"))

		a := d2.waitAudit(t, 20*time.Second, func(a e2eAudit) bool {
			_, okLeft := a.findHandshake(pairC.left.name, pairC.right.publicKey.String())
			_, okRight := a.findHandshake(pairC.right.name, pairC.left.publicKey.String())
			return okLeft && okRight
		})
		if a.total() != 2 {
			t.Fatalf("expected exactly the two pairC handshake records from the running daemon, got:\n%s%s", a.describe(), d2.diagnosticsTail())
		}
		recLeft, okLeft := a.findHandshake(pairC.left.name, pairC.right.publicKey.String())
		recRight, okRight := a.findHandshake(pairC.right.name, pairC.left.publicKey.String())
		if !okLeft || !okRight {
			t.Fatalf("missing a pairC handshake record:\n%s%s", a.describe(), d2.diagnosticsTail())
		}
		kernelLeft := e2eKernelHandshake(t, wg, pairC.left.name, pairC.right.publicKey)
		kernelRight := e2eKernelHandshake(t, wg, pairC.right.name, pairC.left.publicKey)
		e2eAssertHandshakeEvent(t, recLeft, e2eWantHandshake{
			iface:      pairC.left.name,
			peer:       pairC.right.publicKey,
			reason:     reasonFirstObservedHandshake,
			endpoint:   e2eLoopbackEndpoint(pairC.right.port).String(),
			allowedIPs: []string{pairC.right.addr + "/32"},
		}, kernelLeft, testStart)
		e2eAssertHandshakeEvent(t, recRight, e2eWantHandshake{
			iface:      pairC.right.name,
			peer:       pairC.left.publicKey,
			reason:     reasonFirstObservedHandshake,
			endpoint:   e2eLoopbackEndpoint(pairC.left.port).String(),
			allowedIPs: []string{pairC.left.addr + "/32"},
		}, kernelRight, testStart)
	})
}
