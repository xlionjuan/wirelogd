package main

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// testKey builds a deterministic, well-formed wgctrl key for projection
// tests. Only its base64 String form ever enters a snapshot.
func testKey(seed byte) wgtypes.Key {
	var k wgtypes.Key
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

// testDevice builds a wgctrl device of the given implementation type with
// peers attached.
func testDevice(name string, dt wgtypes.DeviceType, peers ...wgtypes.Peer) *wgtypes.Device {
	return &wgtypes.Device{Name: name, Type: dt, Peers: peers}
}

func assertSnapshotEqual(t *testing.T, want, got peerSnapshot) {
	t.Helper()
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("snapshot mismatch (-want +got):\n%s", diff)
	}
}

func TestProjectDevices(t *testing.T) {
	t.Parallel()

	t.Run("IPv4 peer retains interface, endpoint, CIDRs and full-precision handshake", func(t *testing.T) {
		t.Parallel()
		observedAt := testEpoch.Add(time.Minute)
		handshake := testEpoch.Add(90*time.Second + 123456789*time.Nanosecond)
		pub := testKey(1)
		device := testDevice("wg0", wgtypes.LinuxKernel, wgtypes.Peer{
			PublicKey:         pub,
			Endpoint:          &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 51820},
			LastHandshakeTime: handshake,
			AllowedIPs: []net.IPNet{
				{IP: net.ParseIP("192.0.2.0"), Mask: net.CIDRMask(24, 32)},
				{IP: net.ParseIP("198.51.100.128"), Mask: net.CIDRMask(25, 32)},
			},
		})

		got := projectDevices([]*wgtypes.Device{device}, observedAt)
		want := peerSnapshot{
			ObservedAt: observedAt,
			Peers: []peerObservation{{
				Interface:  "wg0",
				PublicKey:  pub.String(),
				Endpoint:   "192.0.2.10:51820",
				AllowedIPs: []string{"192.0.2.0/24", "198.51.100.128/25"},
				Handshake:  handshake,
			}},
		}
		assertSnapshotEqual(t, want, got)
	})

	t.Run("IPv6 endpoint round-trips through its string form", func(t *testing.T) {
		t.Parallel()
		ip6 := net.ParseIP("2001:db8::1")
		device := testDevice("wg0", wgtypes.LinuxKernel, wgtypes.Peer{
			PublicKey: testKey(2),
			Endpoint:  &net.UDPAddr{IP: ip6, Port: 51820},
		})

		got := projectDevices([]*wgtypes.Device{device}, testEpoch)
		if len(got.Peers) != 1 {
			t.Fatalf("expected one peer, got %d", len(got.Peers))
		}
		endpoint := got.Peers[0].Endpoint
		// Brackets keep the IPv6 address and the port unambiguous,
		// unlike hand-assembling IP:port.
		const want = "[2001:db8::1]:51820"
		if endpoint != want {
			t.Errorf("endpoint = %q, want %q", endpoint, want)
		}

		resolved, err := net.ResolveUDPAddr("udp", endpoint)
		if err != nil {
			t.Fatalf("endpoint does not round-trip: %v", err)
		}
		if !resolved.IP.Equal(ip6) || resolved.Port != 51820 {
			t.Errorf("round-trip = %v, want %v", resolved, &net.UDPAddr{IP: ip6, Port: 51820})
		}
	})

	t.Run("missing endpoint is empty and distinguishable", func(t *testing.T) {
		t.Parallel()
		device := testDevice("wg0", wgtypes.LinuxKernel,
			wgtypes.Peer{PublicKey: testKey(3)},
			wgtypes.Peer{
				PublicKey: testKey(4),
				Endpoint:  &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 51820},
			},
		)

		got := projectDevices([]*wgtypes.Device{device}, testEpoch)
		if len(got.Peers) != 2 {
			t.Fatalf("expected two peers, got %d", len(got.Peers))
		}
		if got.Peers[0].Endpoint != "" {
			t.Errorf("peer without endpoint = %q, want empty", got.Peers[0].Endpoint)
		}
		if got.Peers[1].Endpoint != "192.0.2.10:51820" {
			t.Errorf("peer with endpoint = %q, want %q", got.Peers[1].Endpoint, "192.0.2.10:51820")
		}
	})

	t.Run("AllowedIPs keep complete CIDR prefixes for IPv4 and IPv6", func(t *testing.T) {
		t.Parallel()
		device := testDevice("wg0", wgtypes.LinuxKernel, wgtypes.Peer{
			PublicKey: testKey(5),
			AllowedIPs: []net.IPNet{
				{IP: net.ParseIP("0.0.0.0"), Mask: net.CIDRMask(0, 32)},
				{IP: net.ParseIP("192.0.2.0"), Mask: net.CIDRMask(24, 32)},
				{IP: net.ParseIP("2001:db8::"), Mask: net.CIDRMask(64, 128)},
				{IP: net.ParseIP("::"), Mask: net.CIDRMask(0, 128)},
				// An IPv4-mapped IPv6 range is a distinct kernel-side
				// AllowedIPs entry from its IPv4 lookalike and must not
				// collapse into one.
				{IP: net.ParseIP("::ffff:192.0.2.0").To16(), Mask: net.CIDRMask(120, 128)},
			},
		})

		got := projectDevices([]*wgtypes.Device{device}, testEpoch)
		if len(got.Peers) != 1 {
			t.Fatalf("expected one peer, got %d", len(got.Peers))
		}
		want := []string{"0.0.0.0/0", "192.0.2.0/24", "2001:db8::/64", "::/0", "::ffff:192.0.2.0/120"}
		if diff := cmp.Diff(want, got.Peers[0].AllowedIPs); diff != "" {
			t.Errorf("allowed ips mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("peer without allowed networks keeps the nil list", func(t *testing.T) {
		t.Parallel()
		device := testDevice("wg0", wgtypes.LinuxKernel, wgtypes.Peer{PublicKey: testKey(6)})

		got := projectDevices([]*wgtypes.Device{device}, testEpoch)
		if len(got.Peers) != 1 {
			t.Fatalf("expected one peer, got %d", len(got.Peers))
		}
		if got.Peers[0].AllowedIPs != nil {
			t.Errorf("allowed ips = %v, want nil", got.Peers[0].AllowedIPs)
		}
	})

	t.Run("handshake timestamps differing only below one second stay distinct", func(t *testing.T) {
		t.Parallel()
		whole := testEpoch.Add(60 * time.Second)
		part := whole.Add(500 * time.Millisecond)
		device := testDevice("wg0", wgtypes.LinuxKernel,
			wgtypes.Peer{PublicKey: testKey(7), LastHandshakeTime: whole},
			wgtypes.Peer{PublicKey: testKey(8), LastHandshakeTime: part},
		)

		got := projectDevices([]*wgtypes.Device{device}, testEpoch)
		if len(got.Peers) != 2 {
			t.Fatalf("expected two peers, got %d", len(got.Peers))
		}
		if !got.Peers[0].Handshake.Equal(whole) {
			t.Errorf("first handshake = %v, want %v", got.Peers[0].Handshake, whole)
		}
		if !got.Peers[1].Handshake.Equal(part) {
			t.Errorf("second handshake = %v, want %v", got.Peers[1].Handshake, part)
		}
		if got.Peers[0].Handshake.Equal(got.Peers[1].Handshake) {
			t.Errorf("sub-second difference was lost: %v == %v", whole, part)
		}
	})

	t.Run("zero and valid handshake timestamps are distinguishable", func(t *testing.T) {
		t.Parallel()
		valid := testEpoch.Add(30 * time.Second)
		device := testDevice("wg0", wgtypes.LinuxKernel,
			wgtypes.Peer{PublicKey: testKey(9)},
			wgtypes.Peer{PublicKey: testKey(10), LastHandshakeTime: valid},
		)

		got := projectDevices([]*wgtypes.Device{device}, testEpoch)
		if len(got.Peers) != 2 {
			t.Fatalf("expected two peers, got %d", len(got.Peers))
		}
		if !got.Peers[0].Handshake.IsZero() {
			t.Errorf("peer without handshake = %v, want the zero value", got.Peers[0].Handshake)
		}
		if got.Peers[1].Handshake.IsZero() {
			t.Errorf("peer with handshake = %v, want %v", got.Peers[1].Handshake, valid)
		}
	})

	t.Run("only Linux kernel devices are projected, in device order", func(t *testing.T) {
		t.Parallel()
		observedAt := testEpoch.Add(time.Minute)
		kernelA := testDevice("wg0", wgtypes.LinuxKernel, wgtypes.Peer{PublicKey: testKey(11)})
		userspace := testDevice("wg1", wgtypes.Userspace, wgtypes.Peer{PublicKey: testKey(12)})
		unknown := testDevice("wg2", wgtypes.Unknown, wgtypes.Peer{PublicKey: testKey(13)})
		kernelEmpty := testDevice("wg3", wgtypes.LinuxKernel)
		kernelB := testDevice("wg4", wgtypes.LinuxKernel, wgtypes.Peer{PublicKey: testKey(14)})

		got := projectDevices([]*wgtypes.Device{kernelA, userspace, unknown, kernelEmpty, kernelB}, observedAt)
		want := peerSnapshot{
			ObservedAt: observedAt,
			Peers: []peerObservation{
				{Interface: "wg0", PublicKey: testKey(11).String()},
				{Interface: "wg4", PublicKey: testKey(14).String()},
			},
		}
		assertSnapshotEqual(t, want, got)
	})

	t.Run("no kernel devices yield a valid empty snapshot", func(t *testing.T) {
		t.Parallel()
		observedAt := testEpoch.Add(time.Minute)
		userspace := testDevice("wg1", wgtypes.Userspace, wgtypes.Peer{PublicKey: testKey(15)})

		for _, tc := range []struct {
			name    string
			devices []*wgtypes.Device
		}{
			{"nil device list", nil},
			{"empty device list", []*wgtypes.Device{}},
			{"userspace devices only", []*wgtypes.Device{userspace}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := projectDevices(tc.devices, observedAt)
				want := peerSnapshot{ObservedAt: observedAt, Peers: []peerObservation{}}
				assertSnapshotEqual(t, want, got)
				if got.Peers == nil {
					t.Errorf("expected a non-nil empty peer list so the valid empty snapshot stays observable")
				}
			})
		}
	})
}

// fakeQuerier stands in for a wgctrl client; it satisfies deviceQuerier
// without opening a privileged WireGuard socket.
type fakeQuerier struct {
	devices []*wgtypes.Device
	err     error
	polled  bool
}

func (q *fakeQuerier) Devices() ([]*wgtypes.Device, error) {
	q.polled = true
	return q.devices, q.err
}

func TestReadSnapshot(t *testing.T) {
	t.Parallel()

	t.Run("a valid empty result is a successful empty snapshot", func(t *testing.T) {
		t.Parallel()
		observedAt := testEpoch.Add(5 * time.Second)

		// The three empty-dump edge cases (nil list, empty list,
		// userspace-only) are covered at the projection layer; here one
		// successful empty response is enough to prove the read path
		// keeps it distinguishable from an error.
		got, err := readSnapshot(&fakeQuerier{}, func() time.Time { return observedAt })
		if err != nil {
			t.Fatalf("valid empty query reported an error: %v", err)
		}
		want := peerSnapshot{ObservedAt: observedAt, Peers: []peerObservation{}}
		assertSnapshotEqual(t, want, got)
	})

	t.Run("a recognized query failure is returned as a distinguishable error", func(t *testing.T) {
		t.Parallel()
		observedAt := testEpoch.Add(5 * time.Second)
		queryErr := errors.New("netlink receive: permission denied")

		got, err := readSnapshot(&fakeQuerier{err: queryErr}, func() time.Time { return observedAt })
		if err == nil {
			t.Fatal("expected a query failure, got nil")
		}
		if !errors.Is(err, queryErr) {
			t.Errorf("wrapped error lost the original failure: %v", err)
		}
		// The failed query must not masquerade as a snapshot: nothing was
		// observed, not even an empty peer list.
		assertSnapshotEqual(t, peerSnapshot{}, got)
	})

	t.Run("Linux kernel devices reach the snapshot through the read path", func(t *testing.T) {
		t.Parallel()
		observedAt := testEpoch.Add(5 * time.Second)
		kernel := testDevice("wg0", wgtypes.LinuxKernel, wgtypes.Peer{PublicKey: testKey(17)})
		userspace := testDevice("wg1", wgtypes.Userspace, wgtypes.Peer{PublicKey: testKey(18)})

		got, err := readSnapshot(&fakeQuerier{devices: []*wgtypes.Device{kernel, userspace}}, func() time.Time { return observedAt })
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := peerSnapshot{
			ObservedAt: observedAt,
			Peers:      []peerObservation{{Interface: "wg0", PublicKey: testKey(17).String()}},
		}
		assertSnapshotEqual(t, want, got)
	})

	t.Run("the observation time is taken after the query completes", func(t *testing.T) {
		t.Parallel()
		// A slow dump: the peer's handshake completes 1.5s into a
		// query that takes 2s. Stamping the snapshot with a
		// pre-query clock reading would push the handshake into the
		// future; the observation must postdate the dump.
		handshake := testEpoch.Add(1500 * time.Millisecond)
		dumpDone := testEpoch.Add(2 * time.Second)
		device := testDevice("wg0", wgtypes.LinuxKernel, wgtypes.Peer{
			PublicKey:         testKey(23),
			LastHandshakeTime: handshake,
		})
		q := &fakeQuerier{devices: []*wgtypes.Device{device}}
		got, err := readSnapshot(q, func() time.Time {
			if !q.polled {
				t.Fatal("the observation time must be taken after Devices() succeeded")
			}
			return dumpDone
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := peerSnapshot{
			ObservedAt: dumpDone,
			Peers: []peerObservation{{
				Interface: "wg0",
				PublicKey: testKey(23).String(),
				Handshake: handshake,
			}},
		}
		assertSnapshotEqual(t, want, got)
	})
}

func TestProjectedKeys(t *testing.T) {
	t.Parallel()

	t.Run("interface private keys and peer preshared keys never enter the snapshot", func(t *testing.T) {
		t.Parallel()
		priv := testKey(19)
		psk := testKey(20)
		pub := testKey(21)
		device := &wgtypes.Device{
			Name:       "wg0",
			Type:       wgtypes.LinuxKernel,
			PrivateKey: priv,
			PublicKey:  testKey(22),
			Peers: []wgtypes.Peer{
				{PublicKey: pub, PresharedKey: psk},
			},
		}

		got := projectDevices([]*wgtypes.Device{device}, testEpoch)
		want := peerSnapshot{
			ObservedAt: testEpoch,
			Peers: []peerObservation{{
				Interface: "wg0",
				PublicKey: pub.String(),
			}},
		}
		assertSnapshotEqual(t, want, got)

		// Belt and braces: the secret base64 forms appear nowhere in the
		// daemon's debug serialization of the snapshot either.
		data, err := json.Marshal(got.Peers)
		if err != nil {
			t.Fatalf("marshal projected peers: %v", err)
		}
		for _, secret := range []string{priv.String(), psk.String()} {
			if strings.Contains(string(data), secret) {
				t.Errorf("secret key material leaked into the snapshot dump: %s", secret)
			}
		}
	})
}
