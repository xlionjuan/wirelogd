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
//     replayed; a routine rekey — a genuinely new kernel timestamp on
//     the established pair — stays suppressed below the threshold; an
//     endpoint-only change emits nothing; a handshake beyond the
//     threshold on the established pair is written as
//     after_handshake_gap; and a fresh pair's first handshake after
//     the restart is written as first_observed (AC#3);
//
// The subtests share one scenario timeline on purpose: they are phases
// of a single run, not independent cases. Everything the phases create
// — interfaces, routes, daemon processes, output files — is cleaned up
// through t.Cleanup and t.TempDir, and the namespace itself disappears
// with the run.

package main

import (
	"net"
	"strings"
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

	// pairALast tracks pairA's latest kernel handshake stamps as the
	// scenario advances them: the suppression and qualifying-gap
	// phases measure against the values the kernel actually holds
	// (review S2).
	var pairALastLeft, pairALastRight time.Time

	t.Run("namespace without devices emits nothing", func(t *testing.T) {
		// A successful query with zero devices is not a failure: no
		// interrupted record, no baseline record, nothing at all. The
		// evidence condition waits for one successful empty poll, so
		// the silence proves the daemon looked and had nothing to
		// report (review S2).
		d1.expectNoRecords(t, 3*time.Second, func(peers []peerObservation) bool {
			return len(peers) == 0
		}, "empty namespace before any interface exists")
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
		pairALastLeft, pairALastRight = kernelLeft, kernelRight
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
	// The first daemon is gone, so its audit stream is complete: check
	// it against the JSON Lines contract in full (review S1).
	d1.requireCompleteStream(t, "daemon1")

	d2 = startE2EDaemon(t, dir, "daemon2")

	t.Run("restart over existing handshakes does not replay", func(t *testing.T) {
		// AC#3: four interfaces carry completed handshakes in the
		// kernel; a fresh daemon must establish its baseline silently.
		// The evidence condition waits for one poll that read all four
		// peers with their existing handshakes, so the silence proves
		// the baseline was established, not that the daemon never
		// looked (review S2).
		d2.expectNoRecords(t, 4*time.Second, func(peers []peerObservation) bool {
			if len(peers) != 4 {
				return false
			}
			for _, p := range peers {
				if p.Handshake.IsZero() {
					return false
				}
			}
			return true
		}, "fresh daemon over four interfaces with existing handshakes")
	})

	// The endpoint pairA.left uses for pairA.right moves to another
	// loopback address in the endpoint-only phase below; the qualifying
	// gap afterwards asserts the endpoint each record carries against
	// wgctrl's readback instead of a fixed value, because the handshake
	// itself roams the kernel endpoint back to the responder's actual
	// source address.
	movedEndpoint := &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: int(pairA.right.port)}

	t.Run("routine rekey within the threshold is suppressed", func(t *testing.T) {
		// AC#3, the suppression half (review S2): pump pairA with real
		// traffic until the kernel completes a routine rekey — a
		// genuinely new timestamp on both sides, readable through
		// wgctrl. The gap from the peer's baseline is far below the
		// 300-second threshold, so the daemon must read the update and
		// stay silent; only a daemon that suppresses observed updates
		// passes, not one that never saw them.
		rekeyLeft, rekeyRight := e2eAwaitRekey(t, wg, pairA, pairALastLeft, pairALastRight, 200*time.Second)
		pairALastLeft, pairALastRight = rekeyLeft, rekeyRight

		d2.expectNoRecords(t, 4*time.Second, func(peers []peerObservation) bool {
			obsLeft, okLeft := e2eFindObs(peers, pairA.left.name, pairA.right.publicKey.String())
			obsRight, okRight := e2eFindObs(peers, pairA.right.name, pairA.left.publicKey.String())
			return okLeft && okRight && obsLeft.Handshake.Equal(rekeyLeft) && obsRight.Handshake.Equal(rekeyRight)
		}, "routine rekey within the threshold on "+pairA.left.name+"/"+pairA.right.name)
	})

	t.Run("endpoint-only change emits nothing", func(t *testing.T) {
		// Endpoint-only change (a dedicated event is tracked in #31):
		// another loopback address, same port. No handshake follows,
		// so no handshake event may appear. The evidence condition
		// waits for one poll that read the moved endpoint, so the
		// silence proves the change was observed and not reported
		// (review S2).
		before := e2eKernelHandshake(t, wg, pairA.left.name, pairA.right.publicKey)
		if err := wg.ConfigureDevice(pairA.left.name, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
			PublicKey: pairA.right.publicKey,
			Endpoint:  movedEndpoint,
		}}}); err != nil {
			t.Fatalf("change the peer endpoint on %s: %v", pairA.left.name, err)
		}
		peer := e2ePeer(t, wg, pairA.left.name, pairA.right.publicKey)
		if peer.Endpoint == nil || peer.Endpoint.String() != movedEndpoint.String() {
			t.Fatalf("the endpoint did not change on %s: got %v", pairA.left.name, peer.Endpoint)
		}
		if !peer.LastHandshakeTime.Equal(before) {
			t.Fatalf("an endpoint-only change moved the kernel handshake timestamp on %s: %s -> %s",
				pairA.left.name, before, peer.LastHandshakeTime)
		}
		d2.expectNoRecords(t, 4*time.Second, func(peers []peerObservation) bool {
			obs, ok := e2eFindObs(peers, pairA.left.name, pairA.right.publicKey.String())
			return ok && obs.Endpoint == movedEndpoint.String()
		}, "endpoint-only change on "+pairA.left.name)
	})

	t.Run("qualifying handshake gap on the established pair is logged", func(t *testing.T) {
		// AC#3, the reporting half (review S2): from the suppressed
		// rekey's handshake, wait past the 300-second threshold with no
		// traffic — the session expires — then one datagram forces a
		// brand-new handshake on the established pair. The gap from
		// the baseline the rekey advanced now exceeds the threshold,
		// and both sides must be written as after_handshake_gap; a
		// daemon that suppresses everything would leave the stream
		// empty.
		const threshold = 300 * time.Second // the daemon's default suppression window
		if d := time.Until(pairALastLeft.Add(threshold + 5*time.Second)); d > 0 {
			time.Sleep(d)
		}
		e2eSendDatagram(t, net.JoinHostPort(pairA.right.addr, "51820"))

		a := d2.waitAudit(t, 20*time.Second, func(a e2eAudit) bool {
			_, okLeft := a.findHandshake(pairA.left.name, pairA.right.publicKey.String())
			_, okRight := a.findHandshake(pairA.right.name, pairA.left.publicKey.String())
			return okLeft && okRight && a.total() == 2
		})
		if a.total() != 2 {
			t.Fatalf("expected exactly the two pairA after_handshake_gap records, got:\n%s%s", a.describe(), d2.diagnosticsTail())
		}
		recLeft, okLeft := a.findHandshake(pairA.left.name, pairA.right.publicKey.String())
		recRight, okRight := a.findHandshake(pairA.right.name, pairA.left.publicKey.String())
		if !okLeft || !okRight {
			t.Fatalf("missing a pairA handshake record:\n%s%s", a.describe(), d2.diagnosticsTail())
		}
		kernelLeft := e2eKernelHandshake(t, wg, pairA.left.name, pairA.right.publicKey)
		kernelRight := e2eKernelHandshake(t, wg, pairA.right.name, pairA.left.publicKey)
		if gap := kernelLeft.Sub(pairALastLeft); gap <= threshold {
			t.Fatalf("the new handshake gap on %s is %s, want strictly more than %s", pairA.left.name, gap, threshold)
		}
		if gap := kernelRight.Sub(pairALastRight); gap <= threshold {
			t.Fatalf("the new handshake gap on %s is %s, want strictly more than %s", pairA.right.name, gap, threshold)
		}
		// The record carries the endpoint observed with the handshake.
		// The kernel updates a peer's endpoint to the source of the
		// last authenticated packet, so left's endpoint — moved to
		// 127.0.0.2 in the previous phase — has roamed back to the
		// responder's real source address by now; wgctrl's readback is
		// the truth to assert against, on both sides.
		peerLeft := e2ePeer(t, wg, pairA.left.name, pairA.right.publicKey)
		peerRight := e2ePeer(t, wg, pairA.right.name, pairA.left.publicKey)
		e2eAssertHandshakeEvent(t, recLeft, e2eWantHandshake{
			iface:      pairA.left.name,
			peer:       pairA.right.publicKey,
			reason:     reasonAfterHandshakeGap,
			endpoint:   peerLeft.Endpoint.String(),
			allowedIPs: []string{pairA.right.addr + "/32"},
		}, kernelLeft, testStart)
		e2eAssertHandshakeEvent(t, recRight, e2eWantHandshake{
			iface:      pairA.right.name,
			peer:       pairA.left.publicKey,
			reason:     reasonAfterHandshakeGap,
			endpoint:   peerRight.Endpoint.String(),
			allowedIPs: []string{pairA.left.addr + "/32"},
		}, kernelRight, testStart)
	})

	e2eSetupPair(t, wg, pairC, 0)

	t.Run("new pair's first handshake after the restart is logged", func(t *testing.T) {
		// A fresh pair completing a new kernel handshake after the
		// restart must be recorded by the running daemon as a first
		// observation, on top of the two gap records pairA left.
		e2eSendDatagram(t, net.JoinHostPort(pairC.right.addr, "51820"))

		a := d2.waitAudit(t, 20*time.Second, func(a e2eAudit) bool {
			_, okLeft := a.findHandshake(pairC.left.name, pairC.right.publicKey.String())
			_, okRight := a.findHandshake(pairC.right.name, pairC.left.publicKey.String())
			return okLeft && okRight && a.total() == 4
		})
		if a.total() != 4 {
			t.Fatalf("expected the two pairA gap records plus the two pairC handshake records, got:\n%s%s", a.describe(), d2.diagnosticsTail())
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

	// The scenario is over: stop the second daemon while the test still
	// owns the check, so the completed stream can be validated against
	// the JSON Lines contract (review S1). The t.Cleanup registered by
	// startE2EDaemon remains the abnormal-path backstop, and the
	// parent-death signal covers a process torn down without cleanups
	// at all (review T4).
	if err := d2.stop(10 * time.Second); err != nil {
		t.Fatalf("the second daemon did not stop cleanly on SIGTERM: %v", err)
	}
	d2.requireCompleteStream(t, "daemon2")
}

// TestE2EPairSetupCleansUpAfterPartialCreation pins the cleanup
// contract of a partially created pair (review T4): when the second
// interface of a pair cannot be created, the first one is still
// removed, and the colliding interface the run did not create is left
// untouched.
func TestE2EPairSetupCleansUpAfterPartialCreation(t *testing.T) {
	wg := e2eRequireKernelWireGuard(t)
	t.Cleanup(func() { _ = wg.Close() })

	if err := runIP(t, "link", "set", "lo", "up"); err != nil {
		t.Fatalf("bring up the namespace's loopback: %v", err)
	}

	// A foreign interface already owns the right side's name, so the
	// pair setup must fail on its second `ip link add`.
	const rightName = "wgpsright"
	if err := runIP(t, "link", "add", rightName, "type", "wireguard"); err != nil {
		t.Fatalf("pre-create the colliding interface %s: %v", rightName, err)
	}
	t.Cleanup(func() { _ = runIP(t, "link", "del", rightName) })

	pair := e2eNewPair(t, "wgpsleft", rightName, "10.78.0.1", "10.78.0.2", 21000, 21001)
	interfaceExists := func(t *testing.T, name string) bool {
		t.Helper()
		interfaces, err := net.Interfaces()
		if err != nil {
			t.Fatalf("list interfaces: %v", err)
		}
		for _, iface := range interfaces {
			if iface.Name == name {
				return true
			}
		}
		return false
	}
	t.Run("second interface creation fails", func(t *testing.T) {
		err := e2eCreatePair(t, wg, pair, 0)
		if err == nil || !strings.Contains(err.Error(), "create the WireGuard interface "+rightName+":") || !strings.Contains(err.Error(), "File exists") {
			t.Fatalf("expected a collision creating the second interface %s, got: %v", rightName, err)
		}
		if !interfaceExists(t, pair.left.name) {
			t.Fatalf("the first interface %s was not created before the collision", pair.left.name)
		}
	})

	// The subtest's cleanups have run by now. The left interface —
	// created before the failure — must already be gone: every
	// successful link add owns its own cleanup (review T4).
	if interfaceExists(t, pair.left.name) {
		t.Fatalf("the left interface %s survived the failed pair setup: a partial creation must be cleaned up", pair.left.name)
	}
	// The colliding interface belongs to this test, not to the pair
	// setup: a failed add never deletes an interface it did not create.
	if !interfaceExists(t, rightName) {
		t.Fatalf("the colliding interface %s must survive the failed pair setup", rightName)
	}
}
