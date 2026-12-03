//go:build e2e

// Controlled-snapshot E2E edge cases (#27).
//
// Clock steps, long observation gaps and WireGuard query failures with
// recovery cannot be reproduced reliably against a live kernel, so
// these cases drive the same audit pipeline the daemon runs —
// snapshot → state model → JSON Lines writer — with injected snapshots
// and failures, mirroring the write ordering main() uses: the resumed
// record precedes the snapshot's own findings, then anomalies, then
// handshake events. Every case asserts that the emitted stream parses
// as JSON Lines and carries the documented fields (#23, #24).

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

const (
	e2eCtlIface     = "wgctl"
	e2eCtlPeer      = "ctl-peer-0"
	e2eCtlEndpoint  = "192.0.2.10:51820"
	e2eCtlAllowedIP = "192.0.2.0/24"
)

var e2eCtlEpoch = time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)

// e2eControlled is the daemon's audit pipeline with injected inputs:
// the same tracker, the same writer, the same record ordering.
type e2eControlled struct {
	tracker *handshakeTracker
	writer  *eventWriter
	buf     *bytes.Buffer
}

func newE2EControlled() *e2eControlled {
	buf := &bytes.Buffer{}
	return &e2eControlled{
		tracker: newHandshakeTracker(300 * time.Second),
		writer:  newEventWriter(buf),
		buf:     buf,
	}
}

// queryFails mirrors the daemon's reportQueryFailure ordering: the
// failure time is sampled first, the gap is noted, and the interrupted
// record classifies the failure without carrying any error text.
func (p *e2eControlled) queryFails(t *testing.T, at time.Time) {
	t.Helper()
	p.tracker.noteQueryFailure()
	if err := p.writer.writeObservationInterrupted(at); err != nil {
		t.Fatalf("write the observation_interrupted record: %v", err)
	}
}

// snapshotSucceeds mirrors the daemon's success branch: the resumed
// record comes first when a gap was pending, then anomalies, then
// handshake events.
func (p *e2eControlled) snapshotSucceeds(t *testing.T, s peerSnapshot) {
	t.Helper()
	// The #24 API returns resumption with the snapshot results. The
	// current base exposes the pending flag before the two-result call.
	// Keep this tagged suite buildable against either API during integration.
	var events []handshakeEvent
	var diagnostics []handshakeDiagnostic
	var gap bool
	switch process := any(p.tracker.processSnapshot).(type) {
	case func(peerSnapshot) ([]handshakeEvent, []handshakeDiagnostic):
		gap = p.tracker.gapPending
		events, diagnostics = process(s)
	case func(peerSnapshot) ([]handshakeEvent, []handshakeDiagnostic, bool):
		events, diagnostics, gap = process(s)
	default:
		t.Fatal("unsupported handshakeTracker processSnapshot signature")
	}
	if gap {
		if err := p.writer.writeObservationResumed(s.ObservedAt); err != nil {
			t.Fatalf("write the observation_resumed record: %v", err)
		}
	}
	for _, d := range diagnostics {
		if err := p.writer.writePeerHandshakeAnomaly(d); err != nil {
			t.Fatalf("write the peer_handshake_anomaly record: %v", err)
		}
	}
	for _, e := range events {
		if err := p.writer.writeHandshakeEvent(e); err != nil {
			t.Fatalf("write the peer_handshake_observed record: %v", err)
		}
	}
}

// audit parses the emitted stream and holds it to the full JSON Lines
// contract: every line a parseable audit record, none blank, no
// oversized line, and the stream newline-terminated (review S1). The
// controlled writer is synchronous, so its output is always a
// completed stream.
func (p *e2eControlled) audit(t *testing.T) e2eAudit {
	t.Helper()
	a := parseAuditStream(p.buf.Bytes())
	if len(a.malformed) != 0 {
		t.Fatalf("the pipeline emitted non-JSON-Lines output:\n%s", strings.Join(a.malformed, "\n"))
	}
	if a.blankLines != 0 || a.scannerErr != nil || a.unterminated {
		t.Fatalf("the pipeline violated the JSON Lines stream contract:\n%s", a.describe())
	}
	return a
}

func e2eCtlObs(handshake time.Time) peerObservation {
	return peerObservation{
		Interface:  e2eCtlIface,
		PublicKey:  e2eCtlPeer,
		Endpoint:   e2eCtlEndpoint,
		AllowedIPs: []string{e2eCtlAllowedIP},
		Handshake:  handshake,
	}
}

func e2eCtlSnap(observedAt time.Time, peers ...peerObservation) peerSnapshot {
	return peerSnapshot{ObservedAt: observedAt, Peers: peers}
}

// e2eCtlAssertHandshake checks one handshake record in full, including
// the exact handshake and observation instants: the timestamps must
// survive the JSON round trip at full precision.
func e2eCtlAssertHandshake(t *testing.T, rec handshakeEventRecord, reason handshakeReason, handshakeAt, observedAt time.Time, gap bool) {
	t.Helper()
	if rec.SchemaVersion != eventSchemaVersion {
		t.Errorf("schema_version = %d, want %d", rec.SchemaVersion, eventSchemaVersion)
	}
	if rec.Event != eventPeerHandshakeObserved {
		t.Errorf("event = %q, want %q", rec.Event, eventPeerHandshakeObserved)
	}
	if rec.Reason != string(reason) {
		t.Errorf("reason = %q, want %q", rec.Reason, reason)
	}
	if rec.Interface != e2eCtlIface {
		t.Errorf("interface = %q, want %q", rec.Interface, e2eCtlIface)
	}
	if rec.PeerPublicKey != e2eCtlPeer {
		t.Errorf("peer_public_key = %q, want %q", rec.PeerPublicKey, e2eCtlPeer)
	}
	if rec.EndpointObserved != e2eCtlEndpoint {
		t.Errorf("endpoint_observed = %q, want %q", rec.EndpointObserved, e2eCtlEndpoint)
	}
	if len(rec.AllowedIPs) != 1 || rec.AllowedIPs[0] != e2eCtlAllowedIP {
		t.Errorf("allowed_ips = %v, want [%s]", rec.AllowedIPs, e2eCtlAllowedIP)
	}
	if !rec.HandshakeAt.Equal(handshakeAt) {
		t.Errorf("handshake_at = %s, want %s (full precision)", rec.HandshakeAt, handshakeAt)
	}
	if !rec.ObservedAt.Equal(observedAt) {
		t.Errorf("observed_at = %s, want %s", rec.ObservedAt, observedAt)
	}
	if rec.AfterObservationGap != gap {
		t.Errorf("after_observation_gap = %t, want %t", rec.AfterObservationGap, gap)
	}
}

func e2eCtlAssertAnomaly(t *testing.T, rec peerHandshakeAnomalyRecord, kind diagnosticKind, handshake, baseline, observedAt time.Time) {
	t.Helper()
	if rec.SchemaVersion != eventSchemaVersion {
		t.Errorf("schema_version = %d, want %d", rec.SchemaVersion, eventSchemaVersion)
	}
	if rec.Event != eventPeerHandshakeAnomaly {
		t.Errorf("event = %q, want %q", rec.Event, eventPeerHandshakeAnomaly)
	}
	if rec.Diagnostic != kind {
		t.Errorf("diagnostic = %q, want %q", rec.Diagnostic, kind)
	}
	if rec.Interface != e2eCtlIface {
		t.Errorf("interface = %q, want %q", rec.Interface, e2eCtlIface)
	}
	if rec.PeerPublicKey != e2eCtlPeer {
		t.Errorf("peer_public_key = %q, want %q", rec.PeerPublicKey, e2eCtlPeer)
	}
	if rec.HandshakeAt == nil || !rec.HandshakeAt.Equal(handshake) {
		t.Errorf("handshake_at = %v, want %s", rec.HandshakeAt, handshake)
	}
	if rec.BaselineAt == nil || !rec.BaselineAt.Equal(baseline) {
		t.Errorf("baseline_at = %v, want %s", rec.BaselineAt, baseline)
	}
	if !rec.ObservedAt.Equal(observedAt) {
		t.Errorf("observed_at = %s, want %s", rec.ObservedAt, observedAt)
	}
}

func e2eCtlAssertInterrupted(t *testing.T, rec observationInterruptedRecord, wantAt time.Time) {
	t.Helper()
	if rec.SchemaVersion != eventSchemaVersion {
		t.Errorf("schema_version = %d, want %d", rec.SchemaVersion, eventSchemaVersion)
	}
	if rec.Event != eventObservationInterrupted {
		t.Errorf("event = %q, want %q", rec.Event, eventObservationInterrupted)
	}
	if rec.Error != auditErrorQueryFailed {
		t.Errorf("error = %q, want the fixed classification %q", rec.Error, auditErrorQueryFailed)
	}
	if !rec.ObservedAt.Equal(wantAt) {
		t.Errorf("observed_at = %s, want %s", rec.ObservedAt, wantAt)
	}
}

func e2eCtlAssertResumed(t *testing.T, rec observationResumedRecord, wantAt time.Time) {
	t.Helper()
	if rec.SchemaVersion != eventSchemaVersion {
		t.Errorf("schema_version = %d, want %d", rec.SchemaVersion, eventSchemaVersion)
	}
	if rec.Event != eventObservationResumed {
		t.Errorf("event = %q, want %q", rec.Event, eventObservationResumed)
	}
	if !rec.ObservedAt.Equal(wantAt) {
		t.Errorf("observed_at = %s, want %s", rec.ObservedAt, wantAt)
	}
}

func TestE2EControlledEdgeCases(t *testing.T) {
	t.Run("clock steps backwards: anomaly, no event, later handshake recorded", func(t *testing.T) {
		p := newE2EControlled()

		h1 := e2eCtlEpoch.Add(30 * time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(h1.Add(time.Second), e2eCtlObs(h1))) // baseline

		steppedBack := h1.Add(-90 * time.Second)
		observed := e2eCtlEpoch.Add(10 * time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(observed, e2eCtlObs(steppedBack)))

		a := p.audit(t)
		if a.total() != 1 || len(a.anomalies) != 1 || len(a.handshakes) != 0 {
			t.Fatalf("expected one anomaly and no handshake event, got:\n%s", a.describe())
		}
		e2eCtlAssertAnomaly(t, a.anomalies[0], diagnosticBackwardsTimestamp, steppedBack, h1, observed)

		// The anomalous value became the baseline, so a later genuine
		// handshake beyond the threshold records normally.
		h2 := steppedBack.Add(400 * time.Second)
		observed2 := h2.Add(5 * time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(observed2, e2eCtlObs(h2)))

		a = p.audit(t)
		if a.total() != 2 || len(a.handshakes) != 1 {
			t.Fatalf("expected one handshake record after the anomaly, got:\n%s", a.describe())
		}
		e2eCtlAssertHandshake(t, a.handshakes[0], reasonAfterHandshakeGap, h2, observed2, false)
	})

	t.Run("clock steps into the future: anomaly, no event, later handshake recorded", func(t *testing.T) {
		p := newE2EControlled()

		h1 := e2eCtlEpoch.Add(30 * time.Second)
		o1 := e2eCtlEpoch.Add(31 * time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(o1, e2eCtlObs(h1))) // baseline

		future := o1.Add(5 * time.Minute)
		o2 := o1.Add(5 * time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(o2, e2eCtlObs(future)))

		a := p.audit(t)
		if a.total() != 1 || len(a.anomalies) != 1 || len(a.handshakes) != 0 {
			t.Fatalf("expected one anomaly and no handshake event, got:\n%s", a.describe())
		}
		e2eCtlAssertAnomaly(t, a.anomalies[0], diagnosticFutureTimestamp, future, h1, o2)

		// The future value became the baseline; a genuine handshake
		// afterwards, not itself in the future, records normally.
		h2 := future.Add(310 * time.Second)
		o3 := h2.Add(5 * time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(o3, e2eCtlObs(h2)))

		a = p.audit(t)
		if a.total() != 2 || len(a.handshakes) != 1 {
			t.Fatalf("expected one handshake record after the anomaly, got:\n%s", a.describe())
		}
		e2eCtlAssertHandshake(t, a.handshakes[0], reasonAfterHandshakeGap, h2, o3, false)
	})

	t.Run("long gap qualifies as an event at full precision", func(t *testing.T) {
		p := newE2EControlled()

		h1 := e2eCtlEpoch
		p.snapshotSucceeds(t, e2eCtlSnap(h1.Add(time.Second), e2eCtlObs(h1))) // baseline

		// A gap strictly greater than the 300-second threshold, with
		// sub-second precision that must survive the JSON round trip.
		h2 := h1.Add(600*time.Second + 987654321*time.Nanosecond)
		o2 := h2.Add(time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(o2, e2eCtlObs(h2)))

		a := p.audit(t)
		if a.total() != 1 || len(a.handshakes) != 1 {
			t.Fatalf("expected exactly one handshake record, got:\n%s", a.describe())
		}
		e2eCtlAssertHandshake(t, a.handshakes[0], reasonAfterHandshakeGap, h2, o2, false)
	})

	t.Run("routine rekeys within the threshold stay suppressed", func(t *testing.T) {
		p := newE2EControlled()

		h0 := e2eCtlEpoch
		p.snapshotSucceeds(t, e2eCtlSnap(h0.Add(time.Second), e2eCtlObs(h0))) // baseline

		// WireGuard rekeys about every two minutes under traffic; each
		// routine rekey advances the baseline without an event.
		for i, gap := range []time.Duration{120 * time.Second, 240 * time.Second} {
			hi := h0.Add(gap)
			p.snapshotSucceeds(t, e2eCtlSnap(hi.Add(time.Second), e2eCtlObs(hi)))
			if a := p.audit(t); a.total() != 0 {
				t.Fatalf("routine rekey %d (%s) must stay suppressed, got:\n%s", i+1, gap, a.describe())
			}
		}

		// A gap measured from the ORIGINAL baseline beyond the
		// threshold but from the last suppressed handshake within it:
		// only a baseline that advanced with every suppressed update
		// can stay silent here — a baseline stuck at h0 would report
		// this update (review BTH3 / S3).
		hAdv := h0.Add(530 * time.Second) // 530 from h0 (> 300), 290 from the +240 rekey (< 300)
		p.snapshotSucceeds(t, e2eCtlSnap(hAdv.Add(time.Second), e2eCtlObs(hAdv)))
		if a := p.audit(t); a.total() != 0 {
			t.Fatalf("the +530s update, 290s past the last suppressed rekey, must stay suppressed, got:\n%s", a.describe())
		}

		// The baseline advanced past the original and the suppressed
		// +530s update alike: a following gap beyond the threshold,
		// measured from that last update, qualifies.
		h3 := h0.Add(530*time.Second + 310*time.Second)
		o3 := h3.Add(time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(o3, e2eCtlObs(h3)))

		a := p.audit(t)
		if a.total() != 1 || len(a.handshakes) != 1 {
			t.Fatalf("expected exactly one qualifying handshake record, got:\n%s", a.describe())
		}
		e2eCtlAssertHandshake(t, a.handshakes[0], reasonAfterHandshakeGap, h3, o3, false)
	})

	t.Run("query failures before any success establish no baseline", func(t *testing.T) {
		p := newE2EControlled()

		t1 := e2eCtlEpoch
		t2 := t1.Add(2 * time.Second)
		p.queryFails(t, t1)
		p.queryFails(t, t2)

		// The kernel already completed a handshake before monitoring
		// started; the first success establishes the baseline without
		// replaying it (#24).
		h1 := t1.Add(10 * time.Second)
		o1 := t1.Add(12 * time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(o1, e2eCtlObs(h1)))

		a := p.audit(t)
		if a.total() != 3 || len(a.interrupted) != 2 || len(a.resumed) != 1 || len(a.handshakes) != 0 {
			t.Fatalf("expected two interrupted, one resumed and no handshake records, got:\n%s", a.describe())
		}
		e2eCtlAssertInterrupted(t, a.interrupted[0], t1)
		e2eCtlAssertInterrupted(t, a.interrupted[1], t2)
		e2eCtlAssertResumed(t, a.resumed[0], o1)

		// A handshake observed afterwards records without the gap flag:
		// the recovery already happened.
		h2 := h1.Add(310 * time.Second)
		o2 := h2.Add(time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(o2, e2eCtlObs(h2)))

		a = p.audit(t)
		if a.total() != 4 || len(a.handshakes) != 1 {
			t.Fatalf("expected one handshake record after the recovery, got:\n%s", a.describe())
		}
		e2eCtlAssertHandshake(t, a.handshakes[0], reasonAfterHandshakeGap, h2, o2, false)
	})

	t.Run("query failure and recovery retain state and mark the gap", func(t *testing.T) {
		p := newE2EControlled()

		h1 := e2eCtlEpoch.Add(30 * time.Second)
		o0 := h1.Add(time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(o0, e2eCtlObs(h1))) // baseline

		// A query fails. The next success is an empty result — the
		// peer is simply not in the snapshot — which is distinguishable
		// from the failure: peer state is retained, no diagnostic, and
		// the known handshake is not replayed (#24).
		t1 := o0.Add(5 * time.Second)
		p.queryFails(t, t1)
		o1 := t1.Add(5 * time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(o1)) // empty success

		o2 := o1.Add(5 * time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(o2, e2eCtlObs(h1))) // same handshake: no replay

		a := p.audit(t)
		if a.total() != 2 || len(a.interrupted) != 1 || len(a.resumed) != 1 || len(a.handshakes) != 0 || len(a.anomalies) != 0 {
			t.Fatalf("expected one interrupted and one resumed record only, got:\n%s", a.describe())
		}
		e2eCtlAssertInterrupted(t, a.interrupted[0], t1)
		e2eCtlAssertResumed(t, a.resumed[0], o1)

		// Another outage long enough for a new qualifying handshake to
		// complete during it; the first recovering snapshot coalesces
		// it: the event carries after_observation_gap, and the resumed
		// record precedes it.
		t2 := o2.Add(5 * time.Second)
		p.queryFails(t, t2)
		h2 := h1.Add(400 * time.Second)
		o3 := h2.Add(time.Second)
		p.snapshotSucceeds(t, e2eCtlSnap(o3, e2eCtlObs(h2)))

		a = p.audit(t)
		if a.total() != 5 || len(a.interrupted) != 2 || len(a.resumed) != 2 || len(a.handshakes) != 1 {
			t.Fatalf("expected two interrupted, two resumed and one handshake records, got:\n%s", a.describe())
		}
		e2eCtlAssertInterrupted(t, a.interrupted[1], t2)
		e2eCtlAssertResumed(t, a.resumed[1], o3)
		e2eCtlAssertHandshake(t, a.handshakes[0], reasonAfterHandshakeGap, h2, o3, true)

		// The resumed record of the recovering snapshot precedes the
		// event of the same snapshot, as the daemon writes them.
		lastResumed := -1
		for i, name := range a.order {
			if name == eventObservationResumed {
				lastResumed = i
			}
		}
		eventIdx := -1
		for i, name := range a.order {
			if name == eventPeerHandshakeObserved {
				eventIdx = i
			}
		}
		if lastResumed == -1 || eventIdx != lastResumed+1 {
			t.Fatalf("the resumed record should immediately precede the coalesced handshake event, order: %v", a.order)
		}
	})
}
