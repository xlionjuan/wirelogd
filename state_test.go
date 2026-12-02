package main

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// testEpoch is the fixed base time for all injected snapshots. No test reads
// the clock, waits, opens a socket, or touches RX/TX counters.
var testEpoch = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

const (
	testThreshold = 300 * time.Second

	ifaceMain    = "wg0"
	ifaceOther   = "wg1"
	keyA         = "pubA"
	keyB         = "pubB"
	keyShared    = "pubShared"
	testEndpoint = "192.0.2.10:51820"
)

func testObservation(iface, pubKey string, handshake time.Time) peerObservation {
	return peerObservation{
		Interface: iface,
		PublicKey: pubKey,
		Endpoint:  testEndpoint,
		Handshake: handshake,
	}
}

func testSnapshot(observedAt time.Time, peers ...peerObservation) peerSnapshot {
	return peerSnapshot{ObservedAt: observedAt, Peers: peers}
}

func expectedEvent(iface, pubKey string, reason handshakeReason, handshakeAt, observedAt time.Time) handshakeEvent {
	return handshakeEvent{
		Interface:   iface,
		PublicKey:   pubKey,
		Endpoint:    testEndpoint,
		Reason:      reason,
		HandshakeAt: handshakeAt,
		ObservedAt:  observedAt,
	}
}

func expectedDiagnostic(iface, pubKey string, kind diagnosticKind, handshake, baseline, observedAt time.Time) handshakeDiagnostic {
	return handshakeDiagnostic{
		Interface:  iface,
		PublicKey:  pubKey,
		Kind:       kind,
		Handshake:  handshake,
		Baseline:   baseline,
		ObservedAt: observedAt,
	}
}

func assertEventsEqual(t *testing.T, want, got []handshakeEvent) {
	t.Helper()
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("events mismatch (-want +got):\n%s", diff)
	}
}

func assertDiagnosticsEqual(t *testing.T, want, got []handshakeDiagnostic) {
	t.Helper()
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("diagnostics mismatch (-want +got):\n%s", diff)
	}
}

func assertEmpty(t *testing.T, events []handshakeEvent, diagnostics []handshakeDiagnostic) {
	t.Helper()
	if len(events) != 0 || len(diagnostics) != 0 {
		t.Fatalf("expected no events or diagnostics, got %d events and %d diagnostics:\nevents (-want +got):\n%s\ndiagnostics (-want +got):\n%s",
			len(events), len(diagnostics),
			cmp.Diff([]handshakeEvent(nil), events),
			cmp.Diff([]handshakeDiagnostic(nil), diagnostics))
	}
}

func TestProcessSnapshotBaseline(t *testing.T) {
	t.Parallel()

	t.Run("empty first snapshot establishes the baseline", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		events, diags, _ := tr.processSnapshot(testSnapshot(testEpoch))
		assertEmpty(t, events, diags)

		ts := testEpoch.Add(10 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(ts, testObservation(ifaceMain, keyA, ts)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonFirstObservedHandshake, ts, ts)}, events)
	})

	t.Run("first snapshot records peers without events", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		valid := testEpoch.Add(30 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(testEpoch.Add(time.Minute),
			testObservation(ifaceMain, keyA, valid),
			testObservation(ifaceMain, keyB, time.Time{}),
		))
		assertEmpty(t, events, diags)

		// An equal timestamp is not a duplicate event; a peer first seen
		// without a handshake reports its first handshake later.
		firstB := testEpoch.Add(40 * time.Second)
		secondAt := testEpoch.Add(70 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(secondAt,
			testObservation(ifaceMain, keyA, valid),
			testObservation(ifaceMain, keyB, firstB),
		))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyB, reasonFirstObservedHandshake, firstB, secondAt)}, events)
	})

	t.Run("first snapshot with a clearly future timestamp reports a diagnostic", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		future := testEpoch.Add(10 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(testEpoch, testObservation(ifaceMain, keyA, future)))
		assertEventsEqual(t, nil, events)
		assertDiagnosticsEqual(t, []handshakeDiagnostic{
			expectedDiagnostic(ifaceMain, keyA, diagnosticFutureTimestamp, future, time.Time{}, testEpoch),
		}, diags)

		// The anomalous value still became the baseline: once the clock has
		// caught up, an equal timestamp reports nothing.
		events, diags, _ = tr.processSnapshot(testSnapshot(testEpoch.Add(20*time.Second), testObservation(ifaceMain, keyA, future)))
		assertEmpty(t, events, diags)
	})
}

func TestProcessSnapshotFirstObservation(t *testing.T) {
	t.Parallel()

	t.Run("zero to valid timestamp is a first observation", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		events, diags, _ := tr.processSnapshot(testSnapshot(testEpoch, testObservation(ifaceMain, keyA, time.Time{})))
		assertEmpty(t, events, diags)

		ts := testEpoch.Add(2 * time.Minute)
		observedAt := ts.Add(5 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(observedAt, testObservation(ifaceMain, keyA, ts)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonFirstObservedHandshake, ts, observedAt)}, events)
	})

	t.Run("new peer with a valid timestamp is a first observation", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		events, diags, _ := tr.processSnapshot(testSnapshot(testEpoch))
		assertEmpty(t, events, diags)

		ts := testEpoch.Add(time.Minute)
		events, diags, _ = tr.processSnapshot(testSnapshot(ts, testObservation(ifaceMain, keyA, ts)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonFirstObservedHandshake, ts, ts)}, events)
	})

	t.Run("first observations carry the observed allowed networks", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		tr.processSnapshot(testSnapshot(testEpoch))
		ts := testEpoch.Add(10 * time.Second)
		obs := testObservation(ifaceMain, keyA, ts)
		obs.AllowedIPs = []string{"192.0.2.0/24", "2001:db8:10::/64"}
		events, diags, _ := tr.processSnapshot(testSnapshot(ts, obs))
		assertDiagnosticsEqual(t, nil, diags)

		want := expectedEvent(ifaceMain, keyA, reasonFirstObservedHandshake, ts, ts)
		want.AllowedIPs = obs.AllowedIPs
		assertEventsEqual(t, []handshakeEvent{want}, events)
	})

	t.Run("equal timestamps do not duplicate events", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		valid := testEpoch.Add(time.Minute)
		events, diags, _ := tr.processSnapshot(testSnapshot(valid, testObservation(ifaceMain, keyA, valid)))
		assertEmpty(t, events, diags)

		events, diags, _ = tr.processSnapshot(testSnapshot(valid.Add(5*time.Second), testObservation(ifaceMain, keyA, valid)))
		assertEmpty(t, events, diags)

		qualifying := valid.Add(400 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, qualifying)}, events)

		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying.Add(5*time.Second), testObservation(ifaceMain, keyA, qualifying)))
		assertEmpty(t, events, diags)
	})

	t.Run("same public key on different interfaces has independent state", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		events, diags, _ := tr.processSnapshot(testSnapshot(t0,
			testObservation(ifaceMain, keyShared, t0),
			testObservation(ifaceOther, keyShared, t0),
		))
		assertEmpty(t, events, diags)

		// Only the wg0 copy rekeys beyond the threshold; the wg1 copy
		// keeps its own baseline.
		gapA := t0.Add(400 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(gapA,
			testObservation(ifaceMain, keyShared, gapA),
			testObservation(ifaceOther, keyShared, t0),
		))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyShared, reasonAfterHandshakeGap, gapA, gapA)}, events)

		// The wg1 copy reports its own qualifying gap while the wg0 copy's
		// routine rekey stays suppressed.
		gapB := t0.Add(400 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(gapB.Add(120*time.Second),
			testObservation(ifaceMain, keyShared, gapA.Add(120*time.Second)),
			testObservation(ifaceOther, keyShared, gapB),
		))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceOther, keyShared, reasonAfterHandshakeGap, gapB, gapB.Add(120*time.Second))}, events)
	})
}

func TestProcessSnapshotSuppression(t *testing.T) {
	t.Parallel()

	t.Run("repeated 120-second updates are suppressed and advance the baseline", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		events, diags, _ := tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))
		assertEmpty(t, events, diags)

		// Routine rekeys every 120 seconds.
		for _, ts := range []time.Time{
			t0.Add(120 * time.Second),
			t0.Add(240 * time.Second),
		} {
			events, diags, _ = tr.processSnapshot(testSnapshot(ts, testObservation(ifaceMain, keyA, ts)))
			assertEmpty(t, events, diags)
		}

		// 61 seconds after the last suppressed update: still suppressed.
		// Had the baseline not advanced, the 301-second gap from the
		// original baseline would have produced a spurious event.
		closeTs := t0.Add(301 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(closeTs, testObservation(ifaceMain, keyA, closeTs)))
		assertEmpty(t, events, diags)

		// A gap beyond the threshold, measured from the advanced baseline,
		// qualifies.
		qualifying := closeTs.Add(400 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, qualifying)}, events)
	})

	t.Run("gap equal to the threshold is suppressed", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		for _, ts := range []time.Time{
			t0.Add(300 * time.Second),
			t0.Add(600 * time.Second),
		} {
			events, diags, _ := tr.processSnapshot(testSnapshot(ts, testObservation(ifaceMain, keyA, ts)))
			assertEmpty(t, events, diags)
		}

		qualifying := t0.Add(901 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, qualifying)}, events)
	})

	t.Run("gap one nanosecond above the threshold qualifies at full precision", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		suppressed := t0.Add(300 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(suppressed, testObservation(ifaceMain, keyA, suppressed)))
		assertEmpty(t, events, diags)

		qualifying := suppressed.Add(300*time.Second + time.Nanosecond)
		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, qualifying)}, events)
	})

	t.Run("gap greater than the threshold by minutes qualifies", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		qualifying := t0.Add(7 * time.Minute)
		events, diags, _ := tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, qualifying)}, events)
	})

	t.Run("threshold is configurable", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(10 * time.Second)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		equal := t0.Add(10 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(equal, testObservation(ifaceMain, keyA, equal)))
		assertEmpty(t, events, diags)

		qualifying := t0.Add(25 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, qualifying)}, events)
	})
}

func TestProcessSnapshotAnomalies(t *testing.T) {
	t.Parallel()

	t.Run("backwards timestamp is reported and rebaselines", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		backwards := t0.Add(-50 * time.Second)
		observedAt := t0.Add(5 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(observedAt, testObservation(ifaceMain, keyA, backwards)))
		assertEventsEqual(t, nil, events)
		assertDiagnosticsEqual(t, []handshakeDiagnostic{
			expectedDiagnostic(ifaceMain, keyA, diagnosticBackwardsTimestamp, backwards, t0, observedAt),
		}, diags)

		// 301 seconds after the rebased value: qualifies. Had the baseline
		// stayed at t0, the 251-second gap would have been suppressed.
		qualifying := backwards.Add(301 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, qualifying)}, events)
	})

	t.Run("backwards rebase does not re-record an emitted handshake", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		// A 600-second gap qualifies once.
		far := t0.Add(600 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(far, testObservation(ifaceMain, keyA, far)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, far, far)}, events)

		// A backwards timestamp rebases the comparison baseline...
		observedAt := far.Add(5 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(observedAt, testObservation(ifaceMain, keyA, t0)))
		assertEventsEqual(t, nil, events)
		assertDiagnosticsEqual(t, []handshakeDiagnostic{
			expectedDiagnostic(ifaceMain, keyA, diagnosticBackwardsTimestamp, t0, far, observedAt),
		}, diags)

		// ...but the same already-emitted handshake must not be
		// recorded a second time.
		events, diags, _ = tr.processSnapshot(testSnapshot(observedAt.Add(5*time.Second), testObservation(ifaceMain, keyA, far)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, nil, events)
	})

	t.Run("earlier emitted handshakes stay deduplicated after rebasing", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		// Two distinct qualifying gaps are each recorded once.
		first := t0.Add(600 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(first, testObservation(ifaceMain, keyA, first)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, first, first)}, events)
		second := first.Add(600 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(second, testObservation(ifaceMain, keyA, second)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, second, second)}, events)

		// A backwards observation rebases the comparison baseline...
		observedAt := second.Add(5 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(observedAt, testObservation(ifaceMain, keyA, t0)))
		assertEventsEqual(t, nil, events)
		assertDiagnosticsEqual(t, []handshakeDiagnostic{
			expectedDiagnostic(ifaceMain, keyA, diagnosticBackwardsTimestamp, t0, second, observedAt),
		}, diags)

		// ...but the earlier emitted handshake is not re-recorded.
		events, diags, _ = tr.processSnapshot(testSnapshot(observedAt.Add(5*time.Second), testObservation(ifaceMain, keyA, first)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, nil, events)
	})

	t.Run("a new handshake after rebasing is still recorded", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		far := t0.Add(600 * time.Second)
		tr.processSnapshot(testSnapshot(far, testObservation(ifaceMain, keyA, far)))

		observedAt := far.Add(5 * time.Second)
		_, diags, _ := tr.processSnapshot(testSnapshot(observedAt, testObservation(ifaceMain, keyA, t0)))
		if len(diags) != 1 {
			t.Fatalf("expected one backwards diagnostic, got %d", len(diags))
		}

		// Never emitted before: still recorded after recovery. The
		// observation happens after the fresh handshake was stamped.
		fresh := t0.Add(900 * time.Second)
		at := fresh.Add(5 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(at, testObservation(ifaceMain, keyA, fresh)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, fresh, at)}, events)
	})

	t.Run("clearly future timestamp is reported and rebaselines", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		old := t0.Add(-1000 * time.Second)
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, old)))

		future := t0.Add(10 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, future)))
		assertEventsEqual(t, nil, events)
		assertDiagnosticsEqual(t, []handshakeDiagnostic{
			expectedDiagnostic(ifaceMain, keyA, diagnosticFutureTimestamp, future, old, t0),
		}, diags)

		// 100 seconds after the rebased value: suppressed. Had the
		// baseline stayed at the original value, the 1110-second gap would
		// have produced a spurious event.
		short := future.Add(100 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(short, testObservation(ifaceMain, keyA, short)))
		assertEmpty(t, events, diags)
	})

	t.Run("future within tolerance is a valid update", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		old := t0.Add(-1000 * time.Second)
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, old)))

		slightly := t0.Add(500 * time.Millisecond)
		events, diags, _ := tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, slightly)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, slightly, t0)}, events)
	})

	t.Run("nonzero to zero reset is reported", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		observedAt := t0.Add(5 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(observedAt, testObservation(ifaceMain, keyA, time.Time{})))
		assertEventsEqual(t, nil, events)
		assertDiagnosticsEqual(t, []handshakeDiagnostic{
			expectedDiagnostic(ifaceMain, keyA, diagnosticHandshakeReset, time.Time{}, t0, observedAt),
		}, diags)
	})

	t.Run("valid handshake after a reset is a first observation", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))
		tr.processSnapshot(testSnapshot(t0.Add(5*time.Second), testObservation(ifaceMain, keyA, time.Time{})))

		ts := t0.Add(60 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(ts, testObservation(ifaceMain, keyA, ts)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonFirstObservedHandshake, ts, ts)}, events)
	})

	t.Run("peer without a handshake staying zero is silent", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		events, diags, _ := tr.processSnapshot(testSnapshot(testEpoch, testObservation(ifaceMain, keyA, time.Time{})))
		assertEmpty(t, events, diags)

		events, diags, _ = tr.processSnapshot(testSnapshot(testEpoch.Add(5*time.Second), testObservation(ifaceMain, keyA, time.Time{})))
		assertEmpty(t, events, diags)
	})

	t.Run("new peer with a clearly future timestamp is reported without an event", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		events, diags, _ := tr.processSnapshot(testSnapshot(testEpoch))
		assertEmpty(t, events, diags)

		future := testEpoch.Add(10 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(testEpoch, testObservation(ifaceMain, keyA, future)))
		assertEventsEqual(t, nil, events)
		assertDiagnosticsEqual(t, []handshakeDiagnostic{
			expectedDiagnostic(ifaceMain, keyA, diagnosticFutureTimestamp, future, time.Time{}, testEpoch),
		}, diags)
	})
}

func TestProcessSnapshotAbsence(t *testing.T) {
	t.Parallel()

	t.Run("single missing observation retains peer state", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		// One snapshot without the peer erases nothing and reports
		// nothing.
		events, diags, _ := tr.processSnapshot(testSnapshot(t0.Add(5 * time.Second)))
		assertEmpty(t, events, diags)

		// The retained state still holds the old baseline: returning with
		// an equal timestamp is not a first observation.
		events, diags, _ = tr.processSnapshot(testSnapshot(t0.Add(10*time.Second), testObservation(ifaceMain, keyA, t0)))
		assertEmpty(t, events, diags)

		qualifying := t0.Add(400 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, qualifying)}, events)
	})

	t.Run("repeated absence prunes state", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		events, diags, _ := tr.processSnapshot(testSnapshot(t0,
			testObservation(ifaceMain, keyA, t0),
			testObservation(ifaceMain, keyB, t0),
		))
		assertEmpty(t, events, diags)

		// Three consecutive absences (the default prune policy) drop the
		// peer's state; the other peer is unaffected.
		for i := 1; i <= 3; i++ {
			at := t0.Add(time.Duration(i) * 5 * time.Second)
			events, diags, _ = tr.processSnapshot(testSnapshot(at, testObservation(ifaceMain, keyB, t0)))
			assertEmpty(t, events, diags)
		}

		// The pruned peer reappearing with a valid timestamp is a first
		// observation again, while the surviving peer reports its own gap.
		qualifying := t0.Add(400 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying,
			testObservation(ifaceMain, keyA, qualifying),
			testObservation(ifaceMain, keyB, qualifying),
		))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{
			expectedEvent(ifaceMain, keyA, reasonFirstObservedHandshake, qualifying, qualifying),
			expectedEvent(ifaceMain, keyB, reasonAfterHandshakeGap, qualifying, qualifying),
		}, events)
	})

	t.Run("presence resets the absence streak", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		// One miss, one appearance, two misses: only two consecutive
		// absences, below the prune policy of three.
		tr.processSnapshot(testSnapshot(t0.Add(5 * time.Second)))
		tr.processSnapshot(testSnapshot(t0.Add(10*time.Second), testObservation(ifaceMain, keyA, t0)))
		tr.processSnapshot(testSnapshot(t0.Add(15 * time.Second)))
		events, diags, _ := tr.processSnapshot(testSnapshot(t0.Add(20 * time.Second)))
		assertEmpty(t, events, diags)

		// The peer survived: its next qualifying gap is measured from the
		// retained baseline instead of being a first observation.
		qualifying := t0.Add(400 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, qualifying)}, events)
	})
}

func TestProcessSnapshotQueryFailures(t *testing.T) {
	t.Parallel()

	t.Run("failed queries do not count as absences", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		// One real absence, then a run of failed queries that must not
		// advance the absence streak toward pruning.
		events, diags, _ := tr.processSnapshot(testSnapshot(t0.Add(5 * time.Second)))
		assertEmpty(t, events, diags)
		for range 5 {
			tr.noteQueryFailure()
		}

		// State survived the failed queries: still an after-handshake-gap
		// event, not a first observation. It carries the observation-gap
		// context because it follows the failed queries.
		qualifying := t0.Add(400 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		want := expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, qualifying)
		want.AfterObservationGap = true
		assertEventsEqual(t, []handshakeEvent{want}, events)
	})

	t.Run("failed queries do not reset the absence streak", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)
		tr.pruneAfter = 2

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		// Two real absences prune the peer; the failure in between must
		// not reset the streak.
		tr.processSnapshot(testSnapshot(t0.Add(5 * time.Second)))
		tr.noteQueryFailure()
		events, diags, _ := tr.processSnapshot(testSnapshot(t0.Add(10 * time.Second)))
		assertEmpty(t, events, diags)

		// The peer was pruned after the second absence, so its return is a
		// first observation rather than an after-handshake-gap event.
		qualifying := t0.Add(400 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonFirstObservedHandshake, qualifying, qualifying)}, events)
	})

	t.Run("events after an observation gap carry the context", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		tr.noteQueryFailure()

		// The first successful snapshot after the failure reports the
		// qualifying handshake with the observation-gap context.
		resumed := t0.Add(time.Hour)
		qualifying := t0.Add(400 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(resumed, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		want := expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, resumed)
		want.AfterObservationGap = true
		assertEventsEqual(t, []handshakeEvent{want}, events)
	})

	t.Run("first observations after an observation gap carry the context", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		tr.processSnapshot(testSnapshot(testEpoch))
		tr.noteQueryFailure()

		resumed := testEpoch.Add(time.Hour)
		ts := testEpoch.Add(time.Minute)
		events, diags, _ := tr.processSnapshot(testSnapshot(resumed, testObservation(ifaceMain, keyA, ts)))
		assertDiagnosticsEqual(t, nil, diags)
		want := expectedEvent(ifaceMain, keyA, reasonFirstObservedHandshake, ts, resumed)
		want.AfterObservationGap = true
		assertEventsEqual(t, []handshakeEvent{want}, events)
	})

	t.Run("observation gap context clears after the recovery snapshot", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		tr.noteQueryFailure()

		resumed := t0.Add(time.Hour)
		qualifying := t0.Add(400 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(resumed, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		want := expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, resumed)
		want.AfterObservationGap = true
		assertEventsEqual(t, []handshakeEvent{want}, events)

		// A routine rekey right after recovery stays suppressed, and the
		// next qualifying event no longer carries the context.
		suppressed := qualifying.Add(120 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(suppressed, testObservation(ifaceMain, keyA, suppressed)))
		assertEmpty(t, events, diags)

		next := qualifying.Add(520 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(next, testObservation(ifaceMain, keyA, next)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, next, next)}, events)
	})

	t.Run("failures before the baseline do not turn it into events", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		tr.noteQueryFailure()

		// The baseline snapshot emits no events even when it follows
		// failed queries.
		ts := testEpoch.Add(time.Minute)
		events, diags, _ := tr.processSnapshot(testSnapshot(ts, testObservation(ifaceMain, keyA, ts)))
		assertEmpty(t, events, diags)

		// The context was consumed by the baseline: later qualifying
		// events do not carry it.
		qualifying := ts.Add(400 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(qualifying, testObservation(ifaceMain, keyA, qualifying)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, qualifying, qualifying)}, events)
	})
}

// TestProcessSnapshotResumed pins the resumption contract of
// processSnapshot's third return value: a snapshot reports resumption
// when, and only when, it is the first successful snapshot after one
// or more failed queries.
func TestProcessSnapshotResumed(t *testing.T) {
	t.Parallel()
	tr := newHandshakeTracker(testThreshold)

	_, _, resumed := tr.processSnapshot(testSnapshot(testEpoch))
	if resumed {
		t.Fatal("a snapshot without preceding failures does not report resumption")
	}

	// Consecutive failures keep the resumption pending until a
	// successful snapshot reports it.
	tr.noteQueryFailure()
	tr.noteQueryFailure()
	_, _, resumed = tr.processSnapshot(testSnapshot(testEpoch))
	if !resumed {
		t.Fatal("the first successful snapshot after failed queries reports resumption")
	}

	_, _, resumed = tr.processSnapshot(testSnapshot(testEpoch.Add(time.Second)))
	if resumed {
		t.Fatal("resumption is reported once, by the recovery snapshot only")
	}
}

func TestEmittedDedupRetention(t *testing.T) {
	t.Parallel()

	t.Run("retention window drops the oldest emitted timestamps", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)
		tr.dedupRetention = 2

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		// Fill the two-entry window.
		first := t0.Add(600 * time.Second)
		second := first.Add(600 * time.Second)
		third := second.Add(600 * time.Second)
		tr.processSnapshot(testSnapshot(first, testObservation(ifaceMain, keyA, first)))
		tr.processSnapshot(testSnapshot(second, testObservation(ifaceMain, keyA, second)))
		tr.processSnapshot(testSnapshot(third, testObservation(ifaceMain, keyA, third)))

		// Back below the window, then replay the dropped first
		// handshake: it is indistinguishable from a new one and is
		// recorded again.
		observedAt := third.Add(5 * time.Second)
		_, diags, _ := tr.processSnapshot(testSnapshot(observedAt, testObservation(ifaceMain, keyA, t0)))
		if len(diags) != 1 {
			t.Fatalf("expected one backwards diagnostic, got %d", len(diags))
		}

		at := first.Add(5 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(at, testObservation(ifaceMain, keyA, first)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, first, at)}, events)

		// The still-retained third handshake stays deduplicated.
		at3 := third.Add(5 * time.Second)
		events, diags, _ = tr.processSnapshot(testSnapshot(at3, testObservation(ifaceMain, keyA, third)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, nil, events)
	})

	t.Run("same instant in a different time zone is deduplicated", func(t *testing.T) {
		t.Parallel()
		tr := newHandshakeTracker(testThreshold)

		t0 := testEpoch
		tr.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0)))

		far := t0.Add(600 * time.Second)
		events, diags, _ := tr.processSnapshot(testSnapshot(far, testObservation(ifaceMain, keyA, far)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, []handshakeEvent{expectedEvent(ifaceMain, keyA, reasonAfterHandshakeGap, far, far)}, events)

		observedAt := far.Add(5 * time.Second)
		_, diags, _ = tr.processSnapshot(testSnapshot(observedAt, testObservation(ifaceMain, keyA, t0)))
		if len(diags) != 1 {
			t.Fatalf("expected one backwards diagnostic, got %d", len(diags))
		}

		// The same instant expressed in UTC+8 must not be recorded
		// twice.
		taipei := time.FixedZone("UTC+8", 8*60*60)
		replay := far.In(taipei)
		if !replay.Equal(far) {
			t.Fatalf("test setup: replay %v must be the same instant as far %v", replay, far)
		}

		events, diags, _ = tr.processSnapshot(testSnapshot(observedAt.Add(5*time.Second), testObservation(ifaceMain, keyA, replay)))
		assertDiagnosticsEqual(t, nil, diags)
		assertEventsEqual(t, nil, events)
	})
}
