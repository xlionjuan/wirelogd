// The snapshot reader is the wgctrl-go adapter: it queries WireGuard,
// identifies the Linux kernel devices in the response, and projects them
// into the peerSnapshot value the state model consumes. It keeps wgctrl-go's
// Netlink path; the first release ships no custom Netlink decoder (#22).

package main

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// deviceQuerier is the subset of *wgctrl.Client that the reader needs.
// The seam keeps query failures testable without a privileged WireGuard
// socket; *wgctrl.Client satisfies it.
type deviceQuerier interface {
	Devices() ([]*wgtypes.Device, error)
}

// projectDevices projects wgctrl devices into one snapshot value taken at
// observedAt.
//
// Only Linux kernel devices are kept: wgctrl-go tags each device with its
// implementation, and the first release audits the Linux kernel WireGuard
// of a single network namespace only (#19); userspace and unknown devices
// are skipped. Peers appear in device order, then peer order, so the
// snapshot is reproducible for a given dump.
//
// Projection keeps the fields the audit pipeline consumes at full
// fidelity: the interface name, the peer public key, the latest handshake
// at its full precision (the zero value stays distinguishable from a valid
// timestamp), the endpoint as reported by the kernel, and the complete
// AllowedIPs CIDRs including their prefix lengths. Interface private keys
// and peer preshared keys are never read into the snapshot: the projected
// type has no field for them.
func projectDevices(devices []*wgtypes.Device, observedAt time.Time) peerSnapshot {
	// Peers is never nil so even a valid empty snapshot is observable in
	// the debug output as an empty list.
	peers := make([]peerObservation, 0)
	for _, device := range devices {
		if device.Type != wgtypes.LinuxKernel {
			continue
		}
		for _, peer := range device.Peers {
			peers = append(peers, peerObservation{
				Interface:  device.Name,
				PublicKey:  peer.PublicKey.String(),
				Endpoint:   endpointString(peer.Endpoint),
				AllowedIPs: cidrStrings(peer.AllowedIPs),
				Handshake:  peer.LastHandshakeTime,
			})
		}
	}
	return peerSnapshot{ObservedAt: observedAt, Peers: peers}
}

// readSnapshot queries WireGuard through q and projects the response into
// one snapshot value. The observation time is taken with now only after
// Devices() has succeeded: a slow dump that completes after a peer's
// handshake must not stamp the snapshot with a pre-handshake clock
// reading, which would push valid timestamps into the future.
//
// A successful query that reports no Linux kernel devices at all is a
// valid empty snapshot, never an error. Recognized failures are returned as
// a wrapped error instead: the wgctrl-go error chain survives the %w wrap,
// so callers can tell a query failure from an empty result and report it
// as such; an error never feeds the state model a masquerading empty
// snapshot.
func readSnapshot(q deviceQuerier, now func() time.Time) (peerSnapshot, error) {
	devices, err := q.Devices()
	if err != nil {
		return peerSnapshot{}, fmt.Errorf("query WireGuard devices: %w", err)
	}
	return projectDevices(devices, now()), nil
}

// queryPeerSnapshot reads one snapshot with a fresh wgctrl client.
//
// It inherits two limitations from the wgctrl-go Linux path, accepted for
// the first release rather than re-decoded in a custom Netlink client
// (#22):
//
//   - The kernel reports peers in a multipart Netlink dump. wgctrl-go
//     assembles whatever the dump delivered and has no completeness check,
//     so an interrupted dump that terminates without a Netlink error is
//     hidden: the truncated peer list is indistinguishable from a complete
//     one and reaches the state model as a valid snapshot. The absence
//     rules of #21 keep peer state across a few such truncations; kernel
//     level verification is tracked in #27.
//   - wgctrl-go's parser drops the IPv6 sockaddr scope ID, so a link-local
//     endpoint loses its zone: it cannot be attributed to its interface
//     and does not round-trip as "%zone". Non-scoped endpoints are not
//     affected.
func queryPeerSnapshot() (peerSnapshot, error) {
	wg, err := wgctrl.New()
	if err != nil {
		return peerSnapshot{}, fmt.Errorf("create wgctrl client: %w", err)
	}
	// Closing is best effort: a close failure must not discard a snapshot
	// that was read successfully.
	defer func() { _ = wg.Close() }()

	return readSnapshot(wg, time.Now)
}

// endpointString renders a peer endpoint in UDP address form; the empty
// string means the peer has none, which stays distinguishable from every
// real endpoint. net.UDPAddr.String keeps IPv6 addresses bracketed, for
// example "[2001:db8::1]:51820", so address and port round-trip through
// net.ResolveUDPAddr. A zone, were one present, would be rendered as a
// "%zone" suffix, but the Linux kernel path never provides one (see
// queryPeerSnapshot).
func endpointString(endpoint *net.UDPAddr) string {
	if endpoint == nil {
		return ""
	}
	return endpoint.String()
}

// cidrStrings renders allowed networks as complete CIDR strings, prefix
// length included: "192.0.2.0/24" stays "192.0.2.0/24" instead of being
// reduced to its address. Rendering goes through netip, and the mask
// length decides the family: a 32-bit mask renders the IPv4 form even
// when net.IP carries the address as a 16-byte IPv4-mapped slice, while
// a 128-bit mask keeps the IPv6 form so ::ffff:192.0.2.0/120 does not
// collapse into the IPv4 192.0.2.0/24 — two different kernel-side
// AllowedIPs entries. A peer without allowed networks keeps the nil
// slice.
func cidrStrings(nets []net.IPNet) []string {
	if nets == nil {
		return nil
	}
	out := make([]string, 0, len(nets))
	for _, n := range nets {
		ones, bits := n.Mask.Size()
		switch bits {
		case net.IPv4len * 8:
			if addr, ok := netip.AddrFromSlice(n.IP.To4()); ok {
				out = append(out, netip.PrefixFrom(addr, ones).String())
				continue
			}
		case net.IPv6len * 8:
			if addr, ok := netip.AddrFromSlice(n.IP.To16()); ok {
				out = append(out, netip.PrefixFrom(addr, ones).String())
				continue
			}
		}
		out = append(out, n.String())
	}
	return out
}
