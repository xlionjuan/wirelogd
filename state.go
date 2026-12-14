package main

import (
	"cmp"
	"slices"
	"time"
)

// Peer connection states emitted by the logger.
const (
	stateActive   = "active"
	stateInactive = "inactive"
)

// Reasons why an active peer transitioned to inactive.
const (
	reasonTimeout        = "timeout"
	reasonHandshakeReset = "handshake_reset"
	reasonPeerRemoved    = "peer_removed"
)

// defaultPruneAfter is the number of consecutive successful snapshots a peer
// may be absent from before it is considered removed and pruned from memory.
const defaultPruneAfter = 3

// futureSkewTolerance tolerates minor sub-second clock jitter between kernel
// handshake stamping and snapshot observation while ignoring implausibly
// future handshakes caused by backward system clock adjustments.
const futureSkewTolerance = time.Second

// peerObservation is one peer as seen in a single successful snapshot.
// The json tags shape the debug snapshot output.
type peerObservation struct {
	Interface  string    `json:"interface"`
	PublicKey  string    `json:"public_key"`
	Endpoint   string    `json:"endpoint,omitempty"`
	AllowedIPs []string  `json:"allowed_ips,omitempty"`
	Handshake  time.Time `json:"handshake"`
}

// peerSnapshot is the outcome of one successful WireGuard query.
type peerSnapshot struct {
	ObservedAt time.Time
	Peers      []peerObservation
}

// peerKey identifies a peer. The same public key on different interfaces is
// tracked independently.
type peerKey struct {
	Interface string
	PublicKey string
}

// peerEvent represents a single state transition (active or inactive) worth logging.
type peerEvent struct {
	Interface     string
	PublicKey     string
	Endpoint      string
	AllowedIPs    []string
	LastHandshake time.Time
	State         string
	Reason        string
}

type peerState struct {
	active   bool
	lastPeer peerObservation
	absences int
}

// activityTracker tracks per-peer active/inactive state across snapshots.
// It is pure logic over injected snapshots: it never queries WireGuard, reads
// the wall clock, sleeps, or writes logs.
type activityTracker struct {
	timeout    time.Duration
	pruneAfter int
	peers      map[peerKey]*peerState
}

// newActivityTracker returns a tracker using the given handshake timeout.
func newActivityTracker(timeout time.Duration) *activityTracker {
	return &activityTracker{
		timeout:    timeout,
		pruneAfter: defaultPruneAfter,
		peers:      make(map[peerKey]*peerState),
	}
}

// processSnapshot applies one successful snapshot and returns any active/inactive
// transition events in deterministic order. Failed WireGuard queries must not
// call processSnapshot so existing peer state and absence streaks are preserved.
func (t *activityTracker) processSnapshot(s peerSnapshot) []peerEvent {
	var events []peerEvent
	present := make(map[peerKey]struct{}, len(s.Peers))

	for _, obs := range s.Peers {
		key := peerKey{Interface: obs.Interface, PublicKey: obs.PublicKey}
		present[key] = struct{}{}

		st, exists := t.peers[key]
		if !exists {
			st = &peerState{}
			t.peers[key] = st
		}
		st.absences = 0

		hasHandshake := !obs.Handshake.IsZero()
		if hasHandshake && obs.Handshake.After(s.ObservedAt.Add(futureSkewTolerance)) {
			st.lastPeer = obs
			continue
		}
		withinTimeout := hasHandshake && s.ObservedAt.Sub(obs.Handshake) <= t.timeout

		switch {
		case !st.active && withinTimeout:
			st.active = true
			events = append(events, newPeerEvent(obs, stateActive, ""))
		case st.active && !withinTimeout:
			st.active = false
			reason := reasonTimeout
			if !hasHandshake {
				reason = reasonHandshakeReset
			}
			events = append(events, newPeerEvent(obs, stateInactive, reason))
		}
		st.lastPeer = obs
	}

	var missing []peerKey
	for key := range t.peers {
		if _, ok := present[key]; !ok {
			missing = append(missing, key)
		}
	}
	slices.SortFunc(missing, func(a, b peerKey) int {
		if c := cmp.Compare(a.Interface, b.Interface); c != 0 {
			return c
		}
		return cmp.Compare(a.PublicKey, b.PublicKey)
	})

	for _, key := range missing {
		st := t.peers[key]
		st.absences++
		if st.absences >= t.pruneAfter {
			if st.active {
				events = append(events, newPeerEvent(st.lastPeer, stateInactive, reasonPeerRemoved))
			}
			delete(t.peers, key)
		}
	}

	return events
}

func newPeerEvent(obs peerObservation, state, reason string) peerEvent {
	return peerEvent{
		Interface:     obs.Interface,
		PublicKey:     obs.PublicKey,
		Endpoint:      obs.Endpoint,
		AllowedIPs:    slices.Clone(obs.AllowedIPs),
		LastHandshake: obs.Handshake,
		State:         state,
		Reason:        reason,
	}
}
