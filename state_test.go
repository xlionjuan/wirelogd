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
	testTimeout = 300 * time.Second
	ifaceMain   = "wg0"
	ifaceOther  = "wg1"
	keyA        = "pubA"
	keyB        = "pubB"
	keyC        = "pubC"
	keyShared   = "pubShared"
	epDefault   = "192.0.2.10:51820"
	epUpdated   = "198.51.100.20:51820"
)

func obs(iface, pubKey string, hs time.Time) peerObservation {
	return peerObservation{Interface: iface, PublicKey: pubKey, Endpoint: epDefault, Handshake: hs}
}

func obsMeta(iface, pubKey, ep string, allowed []string, hs time.Time) peerObservation {
	return peerObservation{Interface: iface, PublicKey: pubKey, Endpoint: ep, AllowedIPs: allowed, Handshake: hs}
}

func ev(o peerObservation, state, reason string) peerEvent {
	return peerEvent{
		Interface: o.Interface, PublicKey: o.PublicKey, Endpoint: o.Endpoint,
		AllowedIPs: o.AllowedIPs, LastHandshake: o.Handshake, State: state, Reason: reason,
	}
}

func TestActivityTracker(t *testing.T) {
	t.Parallel()

	type step struct {
		at    time.Time
		peers []peerObservation
		want  []peerEvent
	}

	t0 := testEpoch
	subSec := t0.Add(500 * time.Millisecond)
	cidr1 := []string{"192.0.2.0/24"}
	cidr2 := []string{"198.51.100.0/24", "2001:db8::/64"}

	cases := []struct {
		name       string
		steps      []step
		checkPeers bool
		wantPeers  int
	}{
		{
			name: "startup emits active only for peers within timeout",
			steps: []step{
				{
					at: t0,
					peers: []peerObservation{
						obsMeta(ifaceMain, keyA, epDefault, cidr1, t0.Add(-10*time.Second)),
						obs(ifaceMain, keyB, t0.Add(-301*time.Second)),
						obs(ifaceMain, keyC, time.Time{}),
					},
					want: []peerEvent{ev(obsMeta(ifaceMain, keyA, epDefault, cidr1, t0.Add(-10*time.Second)), stateActive, "")},
				},
				{
					at: t0.Add(5 * time.Second),
					peers: []peerObservation{
						obsMeta(ifaceMain, keyA, epDefault, cidr1, t0.Add(-10*time.Second)),
						obs(ifaceMain, keyB, t0.Add(-301*time.Second)),
						obs(ifaceMain, keyC, time.Time{}),
					},
				},
			},
		},
		{
			name: "routine rekeys and metadata updates stay quiet while active",
			steps: []step{
				{
					at:    t0,
					peers: []peerObservation{obsMeta(ifaceMain, keyA, epDefault, cidr1, t0)},
					want:  []peerEvent{ev(obsMeta(ifaceMain, keyA, epDefault, cidr1, t0), stateActive, "")},
				},
				{at: t0.Add(5 * time.Second), peers: []peerObservation{obsMeta(ifaceMain, keyA, epUpdated, cidr2, t0)}},
				{at: t0.Add(120 * time.Second), peers: []peerObservation{obsMeta(ifaceMain, keyA, epUpdated, cidr2, t0.Add(120*time.Second))}},
				{
					at:    t0.Add(421 * time.Second),
					peers: []peerObservation{obsMeta(ifaceMain, keyA, epUpdated, cidr2, t0.Add(120*time.Second))},
					want:  []peerEvent{ev(obsMeta(ifaceMain, keyA, epUpdated, cidr2, t0.Add(120*time.Second)), stateInactive, reasonTimeout)},
				},
			},
		},
		{
			name: "exact timeout boundary and 1ns sub-second precision",
			steps: []step{
				{at: subSec, peers: []peerObservation{obs(ifaceMain, keyA, subSec)}, want: []peerEvent{ev(obs(ifaceMain, keyA, subSec), stateActive, "")}},
				{at: subSec.Add(testTimeout), peers: []peerObservation{obs(ifaceMain, keyA, subSec)}},
				{
					at:    subSec.Add(testTimeout + time.Nanosecond),
					peers: []peerObservation{obs(ifaceMain, keyA, subSec)},
					want:  []peerEvent{ev(obs(ifaceMain, keyA, subSec), stateInactive, reasonTimeout)},
				},
				{at: subSec.Add(testTimeout + 5*time.Second), peers: []peerObservation{obs(ifaceMain, keyA, subSec)}},
			},
		},
		{
			name: "reconnection after inactive emits active again",
			steps: []step{
				{
					at:    t0,
					peers: []peerObservation{obs(ifaceMain, keyA, t0), obs(ifaceMain, keyB, time.Time{})},
					want:  []peerEvent{ev(obs(ifaceMain, keyA, t0), stateActive, "")},
				},
				{
					at:    t0.Add(301 * time.Second),
					peers: []peerObservation{obs(ifaceMain, keyA, t0), obs(ifaceMain, keyB, time.Time{})},
					want:  []peerEvent{ev(obs(ifaceMain, keyA, t0), stateInactive, reasonTimeout)},
				},
				{
					at:    t0.Add(310 * time.Second),
					peers: []peerObservation{obs(ifaceMain, keyA, t0.Add(310*time.Second)), obs(ifaceMain, keyB, t0.Add(309*time.Second))},
					want: []peerEvent{
						ev(obs(ifaceMain, keyA, t0.Add(310*time.Second)), stateActive, ""),
						ev(obs(ifaceMain, keyB, t0.Add(309*time.Second)), stateActive, ""),
					},
				},
			},
		},
		{
			name: "handshake reset emits handshake_reset without last_handshake",
			steps: []step{
				{
					at:    t0,
					peers: []peerObservation{obsMeta(ifaceMain, keyA, epDefault, cidr1, t0), obs(ifaceMain, keyB, t0.Add(-301*time.Second))},
					want:  []peerEvent{ev(obsMeta(ifaceMain, keyA, epDefault, cidr1, t0), stateActive, "")},
				},
				{
					at:    t0.Add(5 * time.Second),
					peers: []peerObservation{obsMeta(ifaceMain, keyA, epDefault, cidr1, time.Time{}), obs(ifaceMain, keyB, time.Time{})},
					want:  []peerEvent{ev(obsMeta(ifaceMain, keyA, epDefault, cidr1, time.Time{}), stateInactive, reasonHandshakeReset)},
				},
				{at: t0.Add(10 * time.Second), peers: []peerObservation{obsMeta(ifaceMain, keyA, epDefault, cidr1, time.Time{})}},
			},
		},
		{
			name: "missing peer kept across 1-2 absences and returns without flapping",
			steps: []step{
				{at: t0, peers: []peerObservation{obs(ifaceMain, keyA, t0)}, want: []peerEvent{ev(obs(ifaceMain, keyA, t0), stateActive, "")}},
				{at: t0.Add(5 * time.Second)},
				{at: t0.Add(10 * time.Second)},
				{at: t0.Add(15 * time.Second), peers: []peerObservation{obs(ifaceMain, keyA, t0)}},
				{at: t0.Add(20 * time.Second)},
				{at: t0.Add(25 * time.Second)},
				{at: t0.Add(30 * time.Second), peers: []peerObservation{obs(ifaceMain, keyA, t0)}},
			},
		},
		{
			name:       "3rd absence emits peer_removed with last metadata and prunes inactive silently",
			checkPeers: true,
			wantPeers:  0,
			steps: []step{
				{
					at:    t0,
					peers: []peerObservation{obsMeta(ifaceMain, keyA, epDefault, cidr1, t0), obs(ifaceMain, keyB, time.Time{})},
					want:  []peerEvent{ev(obsMeta(ifaceMain, keyA, epDefault, cidr1, t0), stateActive, "")},
				},
				{
					at:    t0.Add(5 * time.Second),
					peers: []peerObservation{obsMeta(ifaceMain, keyA, epUpdated, cidr2, t0), obs(ifaceMain, keyB, time.Time{})},
				},
				{at: t0.Add(10 * time.Second)},
				{at: t0.Add(15 * time.Second)},
				{
					at:   t0.Add(20 * time.Second),
					want: []peerEvent{ev(obsMeta(ifaceMain, keyA, epUpdated, cidr2, t0), stateInactive, reasonPeerRemoved)},
				},
			},
		},
		{
			name:       "multiple removed peers emit in deterministic sorted order",
			checkPeers: true,
			wantPeers:  0,
			steps: []step{
				{
					at:    t0,
					peers: []peerObservation{obs(ifaceOther, keyC, t0), obs(ifaceMain, keyB, t0), obs(ifaceMain, keyA, t0)},
					want: []peerEvent{
						ev(obs(ifaceOther, keyC, t0), stateActive, ""),
						ev(obs(ifaceMain, keyB, t0), stateActive, ""),
						ev(obs(ifaceMain, keyA, t0), stateActive, ""),
					},
				},
				{at: t0.Add(5 * time.Second)},
				{at: t0.Add(10 * time.Second)},
				{
					at: t0.Add(15 * time.Second),
					want: []peerEvent{
						ev(obs(ifaceMain, keyA, t0), stateInactive, reasonPeerRemoved),
						ev(obs(ifaceMain, keyB, t0), stateInactive, reasonPeerRemoved),
						ev(obs(ifaceOther, keyC, t0), stateInactive, reasonPeerRemoved),
					},
				},
			},
		},
		{
			name: "same public key on different interfaces tracked independently",
			steps: []step{
				{
					at:    t0,
					peers: []peerObservation{obs(ifaceMain, keyShared, t0), obs(ifaceOther, keyShared, t0)},
					want:  []peerEvent{ev(obs(ifaceMain, keyShared, t0), stateActive, ""), ev(obs(ifaceOther, keyShared, t0), stateActive, "")},
				},
				{
					at:    t0.Add(250 * time.Second),
					peers: []peerObservation{obs(ifaceMain, keyShared, t0.Add(250*time.Second)), obs(ifaceOther, keyShared, t0)},
				},
				{
					at:    t0.Add(301 * time.Second),
					peers: []peerObservation{obs(ifaceMain, keyShared, t0.Add(250*time.Second)), obs(ifaceOther, keyShared, t0)},
					want:  []peerEvent{ev(obs(ifaceOther, keyShared, t0), stateInactive, reasonTimeout)},
				},
			},
		},
		{
			name: "implausibly future handshakes do not trigger transitions while sub-second skew activates",
			steps: []step{
				{
					at:    t0,
					peers: []peerObservation{obs(ifaceMain, keyA, t0.Add(2*time.Second)), obs(ifaceMain, keyB, t0)},
					want:  []peerEvent{ev(obs(ifaceMain, keyB, t0), stateActive, "")},
				},
				{
					at:    t0.Add(5 * time.Second),
					peers: []peerObservation{obs(ifaceMain, keyA, t0.Add(6*time.Second+500*time.Millisecond)), obs(ifaceMain, keyB, t0.Add(7*time.Second))},
				},
				{
					at:    t0.Add(10 * time.Second),
					peers: []peerObservation{obs(ifaceMain, keyA, t0.Add(10*time.Second+500*time.Millisecond)), obs(ifaceMain, keyB, t0)},
					want:  []peerEvent{ev(obs(ifaceMain, keyA, t0.Add(10*time.Second+500*time.Millisecond)), stateActive, "")},
				},
				{
					at:    t0.Add(301 * time.Second),
					peers: []peerObservation{obs(ifaceMain, keyA, t0.Add(10*time.Second+500*time.Millisecond)), obs(ifaceMain, keyB, t0)},
					want:  []peerEvent{ev(obs(ifaceMain, keyB, t0), stateInactive, reasonTimeout)},
				},
			},
		},
		{
			name:       "ignored future handshake does not overwrite lastPeer on peer_removed",
			checkPeers: true,
			wantPeers:  0,
			steps: []step{
				{
					at:    t0,
					peers: []peerObservation{obs(ifaceMain, keyA, t0)},
					want:  []peerEvent{ev(obs(ifaceMain, keyA, t0), stateActive, "")},
				},
				{
					at:    t0.Add(5 * time.Second),
					peers: []peerObservation{obs(ifaceMain, keyA, t0.Add(time.Hour))},
				},
				{at: t0.Add(10 * time.Second)},
				{at: t0.Add(15 * time.Second)},
				{
					at:   t0.Add(20 * time.Second),
					want: []peerEvent{ev(obs(ifaceMain, keyA, t0), stateInactive, reasonPeerRemoved)},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tr := newActivityTracker(testTimeout)
			for i, st := range tc.steps {
				got := tr.processSnapshot(peerSnapshot{ObservedAt: st.at, Peers: st.peers})
				if diff := cmp.Diff(st.want, got); diff != "" {
					t.Fatalf("step %d events mismatch (-want +got):\n%s", i, diff)
				}
			}
			if tc.checkPeers && len(tr.peers) != tc.wantPeers {
				t.Fatalf("retained peers = %d, want %d", len(tr.peers), tc.wantPeers)
			}
		})
	}
}
