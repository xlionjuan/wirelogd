package main

import (
	"slices"
	"time"
)

// handshakeReason classifies why a handshake event was emitted.
type handshakeReason string

// diagnosticKind classifies an anomalous peer observation.
type diagnosticKind string

// Handshake event reasons. Routine rekeys (WireGuard renews the session key
// roughly every two minutes while traffic flows) are suppressed and never
// produce an event.
const (
	reasonFirstObservedHandshake handshakeReason = "first_observed_handshake"
	reasonAfterHandshakeGap      handshakeReason = "after_handshake_gap"
)

// Anomalous observation findings. Anomalies never emit a handshake event;
// the observed value still becomes the peer's new baseline, so later
// handshakes are recorded normally.
const (
	diagnosticBackwardsTimestamp diagnosticKind = "backwards_timestamp"
	diagnosticFutureTimestamp    diagnosticKind = "future_timestamp"
	diagnosticHandshakeReset     diagnosticKind = "handshake_reset"
)

const (
	// defaultPruneAfter is the number of consecutive successful snapshots a
	// tracked peer may be absent from before its state is pruned. It must
	// stay at 2 or more: a single missing observation must never erase peer
	// state.
	defaultPruneAfter = 3

	// defaultDedupRetention bounds the per-peer window of handshake
	// timestamps already reported as events. Old entries are dropped once
	// the window fills; a replay of a dropped entry is indistinguishable
	// from a new handshake and is recorded again.
	defaultDedupRetention = 64

	// futureSkewTolerance is how far an observed handshake timestamp may lie
	// ahead of the observation time before it counts as clearly future. The
	// kernel stamps a handshake before the snapshot reporting it, so a
	// genuine timestamp is never ahead; the tolerance keeps sub-second clock
	// steps between the two reads from misfiring.
	futureSkewTolerance = time.Second
)

// peerObservation is one peer as seen by a single successful snapshot.
// The json tags shape the daemon's debug dump of a snapshot; they are not
// the event schema (#23).
type peerObservation struct {
	Interface string `json:"interface"`
	PublicKey string `json:"public_key"`
	// Endpoint is the peer's endpoint at observation time in UDP address
	// form, for example "192.0.2.10:51820" or "[2001:db8::1]:51820". The
	// empty string means the peer has no endpoint.
	Endpoint   string   `json:"endpoint"`
	AllowedIPs []string `json:"allowed_ips"`
	// Handshake is the peer's latest completed handshake at full precision.
	// The zero value means the peer has not completed a handshake.
	Handshake time.Time `json:"handshake"`
}

// peerSnapshot is the outcome of one successful WireGuard query. It is a
// plain value so the state model can be driven by injected snapshots without
// a privileged socket.
type peerSnapshot struct {
	// ObservedAt is when the snapshot was taken; handshake timestamps are
	// checked against it to detect clearly future values.
	ObservedAt time.Time
	Peers      []peerObservation
}

// peerKey identifies a peer. The same public key on different interfaces is
// independent state.
type peerKey struct {
	Interface string
	PublicKey string
}

// peerState is the tracked baseline for one peer.
type peerState struct {
	// handshake is the last observed handshake timestamp; the zero value
	// means no handshake has been observed yet.
	handshake time.Time
	// emitted holds the most recently reported handshake timestamps in
	// canonical UTC form. An observed timestamp in the window is never
	// re-recorded, no matter how many times the comparison baseline was
	// rebased underneath it. The window is bounded by the tracker's
	// retention; a replay of a dropped entry is indistinguishable from a
	// new handshake and is recorded again. It is cleared when the kernel
	// state resets.
	emitted []time.Time
	// absences counts consecutive successful snapshots without this peer.
	absences int
}

// markEmitted records h as reported so the same instant is never
// re-recorded as an event while it stays in the retention window. Keys
// are stored in canonical UTC form so a different time-zone
// representation of the same instant still deduplicates.
func (t *handshakeTracker) markEmitted(st *peerState, h time.Time) {
	if len(st.emitted) == t.dedupRetention {
		st.emitted = st.emitted[1:]
	}
	st.emitted = append(st.emitted, h.UTC())
}

// handshakeEvent reports one handshake worth auditing. The endpoint
// and allowed networks are the values observed with the handshake, so
// an audit record built from the event is self-contained.
type handshakeEvent struct {
	Interface   string
	PublicKey   string
	Endpoint    string
	AllowedIPs  []string
	Reason      handshakeReason
	HandshakeAt time.Time
	ObservedAt  time.Time
	// AfterObservationGap is true when failed queries happened between the
	// previous successful snapshot and the one producing this event.
	AfterObservationGap bool
}

// handshakeDiagnostic reports one anomalous observation. The anomalous value
// replaces the peer baseline instead of generating an event.
type handshakeDiagnostic struct {
	Interface string
	PublicKey string
	Kind      diagnosticKind
	// Handshake is the anomalous observed timestamp; the zero value marks a
	// reset.
	Handshake time.Time
	// Baseline is the baseline the anomaly replaced; the zero value means
	// the peer had no baseline yet.
	Baseline   time.Time
	ObservedAt time.Time
}

// handshakeTracker keeps in-memory peer handshake state and decides which
// observed handshakes are worth reporting. It is pure logic over injected
// snapshots: it never queries WireGuard, reads the clock, waits, or logs, and
// RX/TX byte counters do not participate in any decision.
type handshakeTracker struct {
	// threshold is the suppression threshold: a gap between consecutive
	// handshake timestamps must be strictly greater to qualify as an event.
	threshold time.Duration
	// pruneAfter is the number of consecutive successful snapshots a peer
	// may be absent from before its state is pruned. It must be at least 2.
	pruneAfter int
	// dedupRetention bounds how many emitted timestamps each peer keeps
	// for duplicate suppression.
	dedupRetention int
	peers          map[peerKey]*peerState
	// primed is false until the first successful snapshot established the
	// baseline.
	primed bool
	// gapPending records that a query failed since the last successful
	// snapshot.
	gapPending bool
}

// newHandshakeTracker returns a tracker with the given suppression
// threshold and the default prune policy.
func newHandshakeTracker(threshold time.Duration) *handshakeTracker {
	return &handshakeTracker{
		threshold:      threshold,
		pruneAfter:     defaultPruneAfter,
		dedupRetention: defaultDedupRetention,
		peers:          make(map[peerKey]*peerState),
	}
}

// noteQueryFailure records that a snapshot attempt failed. Failed queries
// never count as absences and never reset absence streaks; the next
// successful snapshot reports the resumption (see processSnapshot) and its
// events carry the observation-gap context.
func (t *handshakeTracker) noteQueryFailure() {
	t.gapPending = true
}

// processSnapshot applies one successful snapshot to the state model and
// returns the events and diagnostics it produced, in snapshot order, and
// whether this snapshot resumed monitoring after one or more failed
// queries. The resumption travels with the call's own results, so a
// caller cannot miss it by reading the tracker's state in the wrong
// order around the call.
//
// The first successful snapshot establishes the baseline, including when it
// is empty, and emits no events. Later snapshots compare each peer's
// handshake timestamp with its baseline at full precision:
//
//   - zero to valid, or a newly observed peer with a valid timestamp, is a
//     first observation;
//   - equal timestamps never duplicate an event;
//   - a gap strictly greater than the suppression threshold qualifies as an
//     after-handshake-gap event; a gap of at most the threshold (equal
//     included) is suppressed;
//   - every observed update advances the baseline, suppressed ones included;
//   - backwards, clearly future and nonzero-to-zero observations are
//     reported as diagnostics instead of events, and the observed value
//     becomes the new baseline (the rebaselining rule), so subsequent valid
//     handshakes are recorded normally.
//
// A peer absent from one snapshot keeps its state; after pruneAfter
// consecutive absences its state is pruned, and a later reappearance counts
// as a first observation again. Failed queries are not snapshots and do not
// feed this method at all.
func (t *handshakeTracker) processSnapshot(s peerSnapshot) ([]handshakeEvent, []handshakeDiagnostic, bool) {
	var (
		events []handshakeEvent
		diags  []handshakeDiagnostic
	)

	gap := t.gapPending
	t.gapPending = false

	present := make(map[peerKey]struct{}, len(s.Peers))
	for i := range s.Peers {
		obs := s.Peers[i]
		key := peerKey{Interface: obs.Interface, PublicKey: obs.PublicKey}
		present[key] = struct{}{}

		st, tracked := t.peers[key]
		if !tracked {
			st = &peerState{}
			t.peers[key] = st
		}
		st.absences = 0

		event, diag := t.classify(key, obs, st, s.ObservedAt)
		if event != nil {
			event.AfterObservationGap = gap
			events = append(events, *event)
		}
		if diag != nil {
			diags = append(diags, *diag)
		}
	}

	for key, st := range t.peers {
		if _, ok := present[key]; ok {
			continue
		}
		st.absences++
		if st.absences >= t.pruneAfter {
			delete(t.peers, key)
		}
	}

	t.primed = true
	return events, diags, gap
}

// classify applies the decision rules to one observed peer, updates its
// baseline, and returns the resulting event or diagnostic. At most one of
// the two is non-nil; both are nil when the observation is not worth
// reporting.
func (t *handshakeTracker) classify(key peerKey, obs peerObservation, st *peerState, observedAt time.Time) (*handshakeEvent, *handshakeDiagnostic) {
	h := obs.Handshake

	// A clearly future timestamp cannot describe a completed handshake: the
	// kernel stamps a handshake before the snapshot reports it. Report it
	// and rebase so the next regular update is measured from the observed
	// value. This check runs on every observation, baseline included.
	if !h.IsZero() && h.After(observedAt.Add(futureSkewTolerance)) {
		diag := newDiagnostic(diagnosticFutureTimestamp, key, h, st.handshake, observedAt)
		st.handshake = h
		return nil, diag
	}

	// The first successful snapshot only establishes the baseline.
	if !t.primed {
		st.handshake = h
		return nil, nil
	}

	if h.IsZero() {
		if st.handshake.IsZero() {
			// Still no handshake; nothing to report.
			return nil, nil
		}
		// A peer dropping from a nonzero baseline to zero had its kernel
		// state reset, for example because the peer was removed and
		// re-added. Rebase to zero so the next valid handshake counts as a
		// first observation again.
		diag := newDiagnostic(diagnosticHandshakeReset, key, time.Time{}, st.handshake, observedAt)
		st.handshake = h
		// Kernel state restarted; the dedup record restarts with it.
		st.emitted = nil
		return nil, diag
	}

	if st.handshake.IsZero() {
		// Zero to valid, or a peer first seen with a valid timestamp: a
		// first observation.
		st.handshake = h
		t.markEmitted(st, h)
		return newHandshakeEvent(reasonFirstObservedHandshake, key, obs, observedAt), nil
	}

	switch h.Compare(st.handshake) {
	case -1:
		// A timestamp older than the baseline cannot be a new handshake.
		// Report it and rebase so the next regular update is measured from
		// the observed value.
		diag := newDiagnostic(diagnosticBackwardsTimestamp, key, h, st.handshake, observedAt)
		st.handshake = h
		return nil, diag
	case 0:
		// Equal timestamps never duplicate an event.
		return nil, nil
	default:
		gap := h.Sub(st.handshake)
		st.handshake = h
		if gap > t.threshold {
			// A handshake still in the retention window is never
			// re-recorded, no matter how many times the baseline was
			// rebased.
			if slices.Contains(st.emitted, h.UTC()) {
				return nil, nil
			}
			t.markEmitted(st, h)
			return newHandshakeEvent(reasonAfterHandshakeGap, key, obs, observedAt), nil
		}
		// Suppressed: the gap is at most the threshold, equal included. The
		// baseline still advances.
		return nil, nil
	}
}

func newHandshakeEvent(reason handshakeReason, key peerKey, obs peerObservation, observedAt time.Time) *handshakeEvent {
	return &handshakeEvent{
		Interface:   key.Interface,
		PublicKey:   key.PublicKey,
		Endpoint:    obs.Endpoint,
		AllowedIPs:  obs.AllowedIPs,
		Reason:      reason,
		HandshakeAt: obs.Handshake,
		ObservedAt:  observedAt,
	}
}

func newDiagnostic(kind diagnosticKind, key peerKey, handshake, baseline, observedAt time.Time) *handshakeDiagnostic {
	return &handshakeDiagnostic{
		Interface:  key.Interface,
		PublicKey:  key.PublicKey,
		Kind:       kind,
		Handshake:  handshake,
		Baseline:   baseline,
		ObservedAt: observedAt,
	}
}
