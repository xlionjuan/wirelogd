//go:build e2e

// E2E harness shared by the kernel WireGuard scenario
// (e2e_real_kernel_test.go) and the controlled-snapshot suite
// (e2e_controlled_test.go), both behind the `e2e` build tag so the
// routine unit tests stay unprivileged (#27).
//
// The kernel scenario runs inside one network namespace provided by
// scripts/e2e/run-e2e.sh: everything it creates — interfaces, routes,
// the daemon under test — lives in that namespace and disappears with
// it. An absent or invalid namespace handoff fails the test before
// network operations; the controlled suite runs the same audit pipeline
// with injected snapshots. A network namespace alone does not isolate
// userspace WireGuard sockets in the shared filesystem.

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// e2eAudit is the parsed form of one daemon stdout stream: every JSON
// Lines record classified by its event key, in line order, plus the
// stream-level findings the JSON Lines contract makes testable — blank
// lines, scanner errors and a missing trailing newline are never valid
// stream content (docs/audit-events.md).
type e2eAudit struct {
	order       []string
	handshakes  []handshakeEventRecord
	anomalies   []peerHandshakeAnomalyRecord
	interrupted []observationInterruptedRecord
	resumed     []observationResumedRecord
	malformed   []string
	// blankLines counts lines that are empty after trimming.
	blankLines int
	// scannerErr holds the scanner's own error when a line exceeded the
	// buffer limit, so a parse that stops silently is reported.
	scannerErr error
	// unterminated is true when the data ends without a newline: the
	// final partial line may still be mid-write, so it is neither parsed
	// nor counted. A completed stream must clear this flag to satisfy
	// the newline-terminated contract.
	unterminated bool
}

// total counts every line, malformed and blank ones included: a caller
// comparing it against the expected records checks parseability at the
// same time.
func (a e2eAudit) total() int {
	return len(a.order) + len(a.malformed) + a.blankLines
}

func (a e2eAudit) findHandshake(iface, peer string) (handshakeEventRecord, bool) {
	for _, r := range a.handshakes {
		if r.Interface == iface && r.PeerPublicKey == peer {
			return r, true
		}
	}
	return handshakeEventRecord{}, false
}

func (a e2eAudit) describe() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d audit records", a.total())
	for _, r := range a.handshakes {
		fmt.Fprintf(&b, "\n  peer_handshake_observed %s peer=%s reason=%s handshake_at=%s observed_at=%s gap=%t",
			r.Interface, r.PeerPublicKey, r.Reason,
			r.HandshakeAt.Format(time.RFC3339Nano), r.ObservedAt.Format(time.RFC3339Nano),
			r.AfterObservationGap)
	}
	for _, r := range a.anomalies {
		fmt.Fprintf(&b, "\n  peer_handshake_anomaly %s peer=%s diagnostic=%s observed_at=%s",
			r.Interface, r.PeerPublicKey, r.Diagnostic, r.ObservedAt.Format(time.RFC3339Nano))
	}
	for _, r := range a.interrupted {
		fmt.Fprintf(&b, "\n  observation_interrupted observed_at=%s error=%s",
			r.ObservedAt.Format(time.RFC3339Nano), r.Error)
	}
	for _, r := range a.resumed {
		fmt.Fprintf(&b, "\n  observation_resumed observed_at=%s", r.ObservedAt.Format(time.RFC3339Nano))
	}
	for _, line := range a.malformed {
		fmt.Fprintf(&b, "\n  MALFORMED %s", line)
	}
	if a.blankLines > 0 {
		fmt.Fprintf(&b, "\n  BLANK LINES %d", a.blankLines)
	}
	if a.scannerErr != nil {
		fmt.Fprintf(&b, "\n  SCANNER ERROR %v", a.scannerErr)
	}
	if a.unterminated {
		fmt.Fprintf(&b, "\n  UNTERMINATED FINAL LINE")
	}
	return b.String()
}

// parseAuditStream parses one audit stream byte-for-byte: every line
// must be one JSON object carrying an `event` key, newline-terminated
// (docs/audit-events.md). A line that does not parse, or carries an
// unknown event, is malformed; a blank line is counted as invalid
// content; and the scanner's own error — a line over the buffer limit —
// is surfaced instead of silently truncating the parse.
//
// A stream that does not end in a newline is flagged unterminated and
// its final partial line is left unparsed: while the daemon is writing,
// that line may still be mid-record. The completed-stream checks
// (e2eControlled.audit, e2eDaemon.requireCompleteStream) reject the
// flag; the polling helpers tolerate it.
func parseAuditStream(data []byte) e2eAudit {
	var out e2eAudit
	terminated := data
	if len(data) > 0 && data[len(data)-1] != '\n' {
		out.unterminated = true
		if idx := bytes.LastIndexByte(data, '\n'); idx >= 0 {
			terminated = data[:idx+1]
		} else {
			terminated = nil
		}
	}
	scanner := bufio.NewScanner(bytes.NewReader(terminated))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	classify := func(line string, into any) bool {
		if err := json.Unmarshal([]byte(line), into); err != nil {
			out.malformed = append(out.malformed, line)
			return false
		}
		return true
	}
	for scanner.Scan() {
		line := scanner.Text()
		if !utf8.ValidString(line) {
			out.malformed = append(out.malformed, line)
			continue
		}
		if strings.TrimSpace(line) == "" {
			out.blankLines++
			continue
		}
		var head struct {
			Event string `json:"event"`
		}
		if err := json.Unmarshal([]byte(line), &head); err != nil {
			out.malformed = append(out.malformed, line)
			continue
		}
		switch head.Event {
		case eventPeerHandshakeObserved:
			var r handshakeEventRecord
			if classify(line, &r) {
				out.handshakes = append(out.handshakes, r)
				out.order = append(out.order, head.Event)
			}
		case eventPeerHandshakeAnomaly:
			var r peerHandshakeAnomalyRecord
			if classify(line, &r) {
				out.anomalies = append(out.anomalies, r)
				out.order = append(out.order, head.Event)
			}
		case eventObservationInterrupted:
			var r observationInterruptedRecord
			if classify(line, &r) {
				out.interrupted = append(out.interrupted, r)
				out.order = append(out.order, head.Event)
			}
		case eventObservationResumed:
			var r observationResumedRecord
			if classify(line, &r) {
				out.resumed = append(out.resumed, r)
				out.order = append(out.order, head.Event)
			}
		default:
			out.malformed = append(out.malformed, line)
		}
	}
	if err := scanner.Err(); err != nil {
		out.scannerErr = err
	}
	return out
}

// TestE2EAuditStreamParsing pins the JSON Lines contract checks the
// harness relies on (review S1): blank lines, oversized lines and a
// missing trailing newline are stream violations the parse must
// surface, never content it silently accepts.
func TestE2EAuditStreamParsing(t *testing.T) {
	rec := newHandshakeEventRecord(handshakeEvent{
		Interface:   "wgp",
		PublicKey:   "peer-0",
		Endpoint:    "192.0.2.10:51820",
		AllowedIPs:  []string{"192.0.2.0/24"},
		Reason:      reasonFirstObservedHandshake,
		HandshakeAt: time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC),
		ObservedAt:  time.Date(2025, 6, 1, 12, 0, 1, 0, time.UTC),
	})
	lineBytes, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal one handshake record: %v", err)
	}
	line := string(lineBytes)

	t.Run("clean stream parses completely", func(t *testing.T) {
		a := parseAuditStream([]byte(line + "\n" + line + "\n"))
		if a.total() != 2 || len(a.handshakes) != 2 {
			t.Fatalf("expected two clean records, got:\n%s", a.describe())
		}
		if a.blankLines != 0 || a.scannerErr != nil || a.unterminated {
			t.Fatalf("a clean stream must carry no stream findings, got:\n%s", a.describe())
		}
	})

	t.Run("non-JSON whitespace around an object is rejected", func(t *testing.T) {
		for _, raw := range []string{"\u00a0" + line, line + "\u00a0", "\u2003" + line} {
			a := parseAuditStream([]byte(raw + "\n"))
			if len(a.malformed) != 1 || len(a.handshakes) != 0 {
				t.Errorf("invalid JSON line %q was accepted: %s", raw, a.describe())
			}
		}
	})

	t.Run("invalid UTF-8 in a JSON string is rejected", func(t *testing.T) {
		raw := "{\"event\":\"observation_resumed\",\"extra\":\"\xff\"}\n"
		a := parseAuditStream([]byte(raw))
		if len(a.malformed) != 1 || len(a.resumed) != 0 {
			t.Fatalf("invalid UTF-8 was accepted: %s", a.describe())
		}
	})

	t.Run("valid UTF-8 in a JSON string is accepted", func(t *testing.T) {
		a := parseAuditStream([]byte("{\"event\":\"observation_resumed\",\"extra\":\"雪\"}\n"))
		if len(a.malformed) != 0 || len(a.resumed) != 1 {
			t.Fatalf("valid UTF-8 was rejected: %s", a.describe())
		}
	})

	t.Run("blank lines are rejected", func(t *testing.T) {
		a := parseAuditStream([]byte(line + "\n\n \n" + line + "\n"))
		if a.blankLines != 2 {
			t.Fatalf("expected the two blank lines to be reported, got:\n%s", a.describe())
		}
		if a.total() != 4 {
			t.Fatalf("blank lines are stream content: total = %d, want 4:\n%s", a.total(), a.describe())
		}
	})

	t.Run("a line over the buffer limit is reported", func(t *testing.T) {
		a := parseAuditStream([]byte(line + "\n" + strings.Repeat("x", 2*1024*1024) + "\n"))
		if a.scannerErr == nil {
			t.Fatalf("expected the oversized line to surface the scanner error, got:\n%s", a.describe())
		}
		if len(a.handshakes) != 1 {
			t.Fatalf("the record before the oversized line must still parse, got:\n%s", a.describe())
		}
	})

	t.Run("a missing trailing newline leaves the stream unterminated", func(t *testing.T) {
		a := parseAuditStream([]byte(line)) // no trailing newline
		if !a.unterminated {
			t.Fatal("a stream that does not end in a newline must be reported as unterminated")
		}
		if a.total() != 0 || len(a.handshakes) != 0 {
			t.Fatalf("a partial final line is not a record yet, got:\n%s", a.describe())
		}
	})
}

const e2eRunnerNetnsEnv = "E2E_NETNS_FD"

// e2eSameNetns compares kernel namespace identities, not pathname strings.
func e2eSameNetns(a, b syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino
}

// e2eCheckNetnsFD verifies the runner's inherited namespace descriptor.
// NS_GET_NSTYPE rejects ordinary files and non-network namespace descriptors.
func e2eCheckNetnsFD(value string) error {
	fd, err := strconv.Atoi(value)
	if err != nil || fd < 3 {
		return fmt.Errorf("missing or invalid %s", e2eRunnerNetnsEnv)
	}
	const nsGetNSType = 0xb703
	kind, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), nsGetNSType, 0)
	if errno != 0 || kind != syscall.CLONE_NEWNET {
		return fmt.Errorf("descriptor is not a network namespace: type=%#x error=%v", kind, errno)
	}
	var provided, current syscall.Stat_t
	if err := syscall.Fstat(fd, &provided); err != nil {
		return fmt.Errorf("stat supplied namespace: %w", err)
	}
	f, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return fmt.Errorf("open current network namespace: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Fstat(int(f.Fd()), &current); err != nil {
		return fmt.Errorf("stat current namespace: %w", err)
	}
	if !e2eSameNetns(provided, current) {
		return fmt.Errorf("supplied network namespace does not match current namespace")
	}
	return nil
}

// e2eProbe schedules cleanup only after a successful add, and disarms it
// after a successful immediate delete. A failed delete is retried at teardown.
func e2eProbe(run func(string) error, cleanup func(func())) (bool, error) {
	if err := run("add"); err != nil {
		return false, err
	}
	owned := true
	cleanup(func() {
		if owned {
			_ = run("del")
		}
	})
	if err := run("del"); err != nil {
		return true, err
	}
	owned = false
	return true, nil
}

// e2eSkipUnmet reports an unmet prerequisite: the scenario cannot run
// in this environment, and the report says so instead of failing or
// passing vacuously (#27). The runner script also greps for this marker.
func e2eSkipUnmet(t *testing.T, format string, args ...any) {
	t.Helper()
	t.Skipf("UNMET PREREQUISITE: %s", fmt.Sprintf(format, args...))
}

// e2eProbeFailureKnown reports whether a failed scratch-interface probe
// is a known environment limitation: a permission failure, or a kernel
// without (full) WireGuard support. Those are unmet prerequisites.
// Anything else is an unexpected probe failure and must FAIL, never
// skip or report UNMET — including RTNETLINK's "File exists": a stale
// probe interface from an interrupted run is environment pollution,
// not a missing prerequisite, so a collision fails with its reason.
func e2eProbeFailureKnown(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	for _, marker := range []string{
		"Operation not permitted",
		"Permission denied",
		"Operation not supported",
		"No such device",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

// e2eKernelProbeName is the scratch interface the capability probe
// creates and deletes once.
const e2eKernelProbeName = "wge2eprobe"

// e2eKernelInterfaceProbe exercises the scratch-interface capability
// probe: the name may already be in use — a failed add never deletes an
// interface this run did not create, which could be anything else
// carrying the probe name (review T1); a stale probe interface from an
// interrupted run is environment pollution, so a collision fails with
// its reason instead of being called an unmet prerequisite.
func e2eKernelInterfaceProbe(t *testing.T) (bool, error) {
	t.Helper()
	return e2eProbe(func(op string) error {
		if op == "add" {
			return runIP(t, "link", "add", e2eKernelProbeName, "type", "wireguard")
		}
		return runIP(t, "link", "del", e2eKernelProbeName)
	}, t.Cleanup)
}

// e2eIPFailureKnown reports whether a failed runIP invocation is a known
// environment limitation: the ip process itself ran and exited 1 — the
// status every kernel RTNETLINK denial carries — with a
// permission-family message. A launch failure or any other exit code (a
// wrapper crashing with exit 42, a missing interpreter) is an
// unexpected failure and must FAIL with its original exit code, never
// skip or report UNMET.
func e2eIPFailureKnown(err error) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		return false
	}
	return e2eProbeFailureKnown(err)
}

// e2eClassifyKernelProbeFailure reports a failed capability probe to
// the test: a known environment limitation is an unmet prerequisite; an
// unexpected probe failure is a FAIL with its reason, never a skip or
// UNMET; and a failed delete fails either way.
func e2eClassifyKernelProbeFailure(t *testing.T, created bool, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if !created {
		if e2eIPFailureKnown(err) {
			e2eSkipUnmet(t, "cannot create the probe interface %s: %v — run through `just test-e2e`", e2eKernelProbeName, err)
		}
		t.Fatalf("unexpected failure creating the probe interface %s: %v", e2eKernelProbeName, err)
	}
	t.Fatalf("delete the probe interface %s: %v", e2eKernelProbeName, err)
}

// e2eRequireKernelWireGuard gates the kernel scenario on one isolated
// network namespace with live administration rights for kernel
// WireGuard, and returns the wgctrl client used for the scenario's own
// kernel evidence.
//
// The runner's inherited namespace descriptor must match the current
// namespace before any network operation (review T1).
func e2eRequireKernelWireGuard(t *testing.T) *wgctrl.Client {
	t.Helper()

	// Validate the actual socket path and namespace handoff before wgctrl,
	// interface creation, or daemon startup. Trusted test processes and
	// daemons must not change namespaces after the runner's exec.
	if err := e2eCheckWireGuardHandoff(); err != nil {
		t.Fatalf("refusing kernel E2E: socket isolation is not verified: %v", err)
	}

	if err := e2eCheckNetnsFD(os.Getenv(e2eRunnerNetnsEnv)); err != nil {
		t.Fatalf("refusing network operations: %v — run through `just test-e2e`", err)
	}

	if _, err := exec.LookPath("ip"); err != nil {
		e2eSkipUnmet(t, "iproute2 (the `ip` command) is required to create interfaces, addresses and routes: %v", err)
	}

	c, err := wgctrl.New()
	if err != nil {
		e2eSkipUnmet(t, "cannot open a kernel WireGuard control client: %v", err)
	}

	created, err := e2eKernelInterfaceProbe(t)
	if err != nil {
		_ = c.Close()
		e2eClassifyKernelProbeFailure(t, created, err)
	}
	return c
}

// runIP runs one iproute2 command and returns its error; the output is
// logged so failure messages carry the reason.
func runIP(t *testing.T, args ...string) error {
	t.Helper()
	var out strings.Builder
	cmd := exec.Command("ip", args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Logf("ip %s failed: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

// e2ePeerIface is one side of a two-interface WireGuard pair.
type e2ePeerIface struct {
	name string
	// addr is the source address for the left side — assigned to the
	// left interface in the namespace — and the tunnel-only address
	// for the right side: never assigned anywhere, routed into the
	// left interface as the datagram destination. Assigning the right
	// side's address would make it a local address of the same
	// namespace, and the FIB local table would deliver the trigger
	// datagram locally instead of routing it into the tunnel.
	addr       string
	port       uint16
	privateKey wgtypes.Key
	publicKey  wgtypes.Key
}

type e2ePair struct {
	left, right e2ePeerIface
}

// e2eNewPair generates the keys for one two-interface pair. The pair
// talks over loopback inside the current network namespace: no veth,
// no second namespace.
func e2eNewPair(t *testing.T, leftName, rightName, leftAddr, rightAddr string, leftPort, rightPort uint16) e2ePair {
	t.Helper()
	newSide := func(name, addr string, port uint16) e2ePeerIface {
		private, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatalf("generate a WireGuard private key: %v", err)
		}
		return e2ePeerIface{
			name:       name,
			addr:       addr,
			port:       port,
			privateKey: private,
			publicKey:  private.PublicKey(),
		}
	}
	return e2ePair{
		left:  newSide(leftName, leftAddr, leftPort),
		right: newSide(rightName, rightAddr, rightPort),
	}
}

// e2eSetupPair creates and configures one pair of kernel WireGuard
// interfaces whose peers exchange over loopback, then brings the
// interfaces up with the routes a datagram needs to reach the other
// side. Configuration goes through wgctrl-go, the same library the
// daemon queries with.
//
// keepalive, when positive, is configured on the left peer only: its
// timer initiates the handshake while no session exists and then
// sends empty keepalives — no application payload is ever needed (#27).
func e2eSetupPair(t *testing.T, c *wgctrl.Client, pair e2ePair, keepalive time.Duration) {
	t.Helper()
	if err := e2eCreatePair(t, c, pair, keepalive); err != nil {
		t.Fatalf("set up the WireGuard pair %s/%s: %v", pair.left.name, pair.right.name, err)
	}
}

// e2eCreatePair is the error-returning core of e2eSetupPair, so a
// partial creation is observable by the caller instead of a fatal.
func e2eCreatePair(t *testing.T, c *wgctrl.Client, pair e2ePair, keepalive time.Duration) error {
	sides := []struct {
		side, other e2ePeerIface
	}{
		{pair.left, pair.right},
		{pair.right, pair.left},
	}

	for _, s := range sides {
		if err := runIP(t, "link", "add", s.side.name, "type", "wireguard"); err != nil {
			return fmt.Errorf("create the WireGuard interface %s: %w", s.side.name, err)
		}
		// Each successful link add owns its cleanup the moment it
		// happens, so a failure on the second interface cannot leave
		// the first one behind (review T4). The namespace disappears
		// with the run anyway; the explicit deletes keep an accidental
		// re-run inside one namespace clean.
		name := s.side.name
		t.Cleanup(func() { _ = runIP(t, "link", "del", name) })
	}

	for _, s := range sides {
		var ka *time.Duration
		if s.side == pair.left && keepalive > 0 {
			ka = &keepalive
		}
		port := int(s.side.port)
		cfg := wgtypes.Config{
			PrivateKey: &s.side.privateKey,
			ListenPort: &port,
			Peers: []wgtypes.PeerConfig{{
				PublicKey:                   s.other.publicKey,
				Endpoint:                    e2eLoopbackEndpoint(s.other.port),
				AllowedIPs:                  []net.IPNet{e2eHostRoute(s.other.addr)},
				PersistentKeepaliveInterval: ka,
			}},
		}
		if err := c.ConfigureDevice(s.side.name, cfg); err != nil {
			return fmt.Errorf("configure the WireGuard interface %s: %w", s.side.name, err)
		}
	}

	for _, s := range sides {
		if err := runIP(t, "link", "set", s.side.name, "up"); err != nil {
			return fmt.Errorf("bring up %s: %w", s.side.name, err)
		}
		// Only the left side gets an address and the route to the
		// right side's tunnel address; the right side stays up without
		// an address so the namespace never treats the tunnel
		// destination as local.
		if s.side == pair.left {
			if err := runIP(t, "address", "add", s.side.addr+"/32", "dev", s.side.name); err != nil {
				return fmt.Errorf("address %s/32 on %s: %w", s.side.addr, s.side.name, err)
			}
			if err := runIP(t, "route", "add", s.other.addr+"/32", "dev", s.side.name); err != nil {
				return fmt.Errorf("route %s/32 via %s: %w", s.other.addr, s.side.name, err)
			}
		}
	}
	return nil
}

func e2eLoopbackEndpoint(port uint16) *net.UDPAddr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(port)}
}

func e2eHostRoute(addr string) net.IPNet {
	return net.IPNet{IP: net.ParseIP(addr), Mask: net.CIDRMask(8*net.IPv4len, 8*net.IPv4len)}
}

// e2ePeer reads one peer from the kernel through wgctrl-go: the
// scenario's own view of the kernel evidence.
func e2ePeer(t *testing.T, c *wgctrl.Client, iface string, pub wgtypes.Key) wgtypes.Peer {
	t.Helper()
	dev, err := c.Device(iface)
	if err != nil {
		t.Fatalf("query the device %s: %v", iface, err)
	}
	for _, p := range dev.Peers {
		if p.PublicKey == pub {
			return p
		}
	}
	t.Fatalf("the device %s has no peer %s", iface, pub)
	return wgtypes.Peer{}
}

func e2eKernelHandshake(t *testing.T, c *wgctrl.Client, iface string, pub wgtypes.Key) time.Time {
	return e2ePeer(t, c, iface, pub).LastHandshakeTime
}

// e2eSendDatagram routes one 1-byte UDP datagram through the pair's
// left interface: kernel routing hands it to WireGuard, which initiates
// the handshake and then delivers the payload. This is real
// application traffic, the counterpart of the keepalive-only pair.
func e2eSendDatagram(t *testing.T, dst string) {
	t.Helper()
	conn, err := net.DialTimeout("udp", dst, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", dst, err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte{0}); err != nil {
		t.Fatalf("write the datagram to %s: %v", dst, err)
	}
}

// e2eFindObs returns one observation from a debug snapshot dump.
func e2eFindObs(peers []peerObservation, iface, pub string) (peerObservation, bool) {
	for _, p := range peers {
		if p.Interface == iface && p.PublicKey == pub {
			return p, true
		}
	}
	return peerObservation{}, false
}

// e2eAwaitRekey pumps one pair with datagrams until the kernel completes
// a new handshake on both sides, and returns the new handshake times:
// the readable new timestamps an established baseline either suppresses
// or reports (review S2). Under traffic the kernel rekeys roughly every
// two minutes, so the caller's timeout must budget for that.
func e2eAwaitRekey(t *testing.T, c *wgctrl.Client, pair e2ePair, sinceLeft, sinceRight time.Time, timeout time.Duration) (time.Time, time.Time) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		nowLeft := e2eKernelHandshake(t, c, pair.left.name, pair.right.publicKey)
		nowRight := e2eKernelHandshake(t, c, pair.right.name, pair.left.publicKey)
		if nowLeft.After(sinceLeft) && nowRight.After(sinceRight) {
			return nowLeft, nowRight
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("no new kernel handshake on %s/%s within %s — the routine rekey never happened", pair.left.name, pair.right.name, timeout)
		}
		e2eSendDatagram(t, net.JoinHostPort(pair.right.addr, "51820"))
		time.Sleep(5 * time.Second)
	}
}

// e2eDaemon is one run of the daemon under test: stdout is the pure
// audit JSON Lines stream, the general log goes to a file through
// -log-destination, and stderr carries write-failure reports.
type e2eDaemon struct {
	cmd            *exec.Cmd
	auditPath      string
	stderrPath     string
	generalLog     string
	stdout, stderr *os.File
	stopped        bool
}

// startE2EDaemon starts one daemon polling every second with the
// default 300-second suppression threshold. Debug logging is always on:
// the peers dump of every successful poll is the evidence
// expectNoRecords waits for (review S2). extraArgs can override
// configuration for a specific phase.
func startE2EDaemon(t *testing.T, dir, tag string, extraArgs ...string) *e2eDaemon {
	t.Helper()
	// Recheck immediately before the trusted daemon inherits this process's
	// mount and network namespaces across exec.
	if err := e2eCheckWireGuardHandoff(); err != nil {
		t.Fatalf("refusing daemon startup: socket isolation is not verified: %v", err)
	}
	bin := e2eDaemonBinary(t)
	d := &e2eDaemon{
		auditPath:  filepath.Join(dir, tag+"-audit.jsonl"),
		stderrPath: filepath.Join(dir, tag+"-stderr.log"),
		generalLog: filepath.Join(dir, tag+"-general.log"),
	}
	stdout, err := os.OpenFile(d.auditPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatalf("open the audit stream %s: %v", d.auditPath, err)
	}
	stderr, err := os.OpenFile(d.stderrPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		_ = stdout.Close()
		t.Fatalf("open the stderr log %s: %v", d.stderrPath, err)
	}
	d.stdout, d.stderr = stdout, stderr

	args := append([]string{"-refresh", "1", "-debug", "-log-destination", d.generalLog}, extraArgs...)
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// The daemon must not outlive the test process (review T4): the
	// parent-death signal kills it even when the process is torn down
	// without running cleanups — a test timeout, a hard kill — so it
	// can never keep holding the namespace on its own.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		_ = stdout.Close()
		_ = stderr.Close()
		t.Fatalf("start the daemon: %v", err)
	}
	d.cmd = cmd
	t.Cleanup(func() { _ = d.stop(10 * time.Second) })
	return d
}

// stop delivers the daemon's stop signal and waits for the orderly
// exit; a daemon that ignores SIGTERM is killed once the timeout
// passes. The returned error reports the process's own exit status.
func (d *e2eDaemon) stop(timeout time.Duration) error {
	if d.stopped {
		return nil
	}
	d.stopped = true
	defer func() {
		_ = d.stdout.Close()
		_ = d.stderr.Close()
	}()
	if d.cmd.Process == nil {
		return nil
	}
	if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		_ = d.cmd.Process.Kill()
		return fmt.Errorf("signal the daemon: %w", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- d.cmd.Wait() }()
	select {
	case err := <-waited:
		return err
	case <-time.After(timeout):
		_ = d.cmd.Process.Kill()
		return fmt.Errorf("the daemon did not exit within %s", timeout)
	}
}

func (d *e2eDaemon) readAudit() (e2eAudit, error) {
	data, err := os.ReadFile(d.auditPath)
	if err != nil {
		return e2eAudit{}, err
	}
	return parseAuditStream(data), nil
}

// waitAudit polls the audit stream until cond accepts it, and fails
// with the last parse when the deadline passes first. Per-poll read
// errors are never swallowed: the most recent read error is carried
// into the failure message even when later polls succeeded without
// satisfying the condition, because a stream that never satisfied the
// condition with "0 audit records" and no hint why is a dead end
// (review).
func (d *e2eDaemon) waitAudit(t *testing.T, timeout time.Duration, cond func(e2eAudit) bool) e2eAudit {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last e2eAudit
	var lastErr error
	for {
		read, err := d.readAudit()
		if err == nil {
			last = read
			if cond(last) {
				return last
			}
		} else {
			lastErr = err
		}
		if !time.Now().Before(deadline) {
			if lastErr != nil {
				t.Fatalf("the audit stream never satisfied the condition within %s; the most recent read error: %v\nlast parse:\n%s%s",
					timeout, lastErr, last.describe(), d.diagnosticsTail())
			}
			t.Fatalf("the audit stream never satisfied the condition within %s\nlast parse:\n%s%s",
				timeout, last.describe(), d.diagnosticsTail())
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// lastDebugPeers returns the peers of the most recent debug snapshot in
// the daemon's general log: with -debug the daemon marshals the peers
// of every successful poll into one log line, so the last such line is
// the newest state the daemon actually read.
func (d *e2eDaemon) lastDebugPeers() ([]peerObservation, bool) {
	data, err := os.ReadFile(d.generalLog)
	if err != nil {
		return nil, false
	}
	var peers []peerObservation
	found := false
	for _, line := range strings.Split(string(data), "\n") {
		var entry struct {
			Peers string `json:"peers"`
		}
		if json.Unmarshal([]byte(line), &entry) != nil || entry.Peers == "" {
			continue
		}
		var parsed []peerObservation
		if json.Unmarshal([]byte(entry.Peers), &parsed) != nil {
			continue
		}
		peers, found = parsed, true
	}
	if !found {
		return nil, false
	}
	return peers, true
}

// waitDebugSnapshot waits until one successful daemon poll read a state
// the evidence condition accepts, and fails with the daemon's own logs
// when it never does. This is the synchronization that separates
// "observed and not worth reporting" from "never looked" (review S2).
func (d *e2eDaemon) waitDebugSnapshot(t *testing.T, timeout time.Duration, evidence func([]peerObservation) bool, context string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if peers, ok := d.lastDebugPeers(); ok && evidence(peers) {
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("%s: the daemon's debug snapshot did not show the expected state within %s%s", context, timeout, d.diagnosticsTail())
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// expectNoRecords asserts the stream holds no audit record across the
// window — and that the silence means something. It first waits for
// evidence that the daemon successfully queried the expected state (the
// debug snapshot condition proves the state was read, not that nothing
// happened), then watches the stream for the rest of the window: no
// record, no failed query, no invalid output (review S2).
func (d *e2eDaemon) expectNoRecords(t *testing.T, window time.Duration, evidence func([]peerObservation) bool, context string) {
	t.Helper()
	d.waitDebugSnapshot(t, 15*time.Second, evidence, context)
	time.Sleep(window)
	a, err := d.readAudit()
	if err != nil {
		t.Fatalf("%s: read the audit stream: %v", context, err)
	}
	if a.total() != 0 {
		t.Fatalf("%s: expected no audit records within %s, got:\n%s%s", context, window, a.describe(), d.diagnosticsTail())
	}
}

// requireCompleteStream asserts the audit stream of a stopped daemon
// against the JSON Lines contract in full: every line parsed, none
// blank, no oversized line, the last byte a newline (review S1). Call
// it only once the daemon has stopped — a stream still being written
// may legitimately end mid-line.
func (d *e2eDaemon) requireCompleteStream(t *testing.T, context string) {
	t.Helper()
	a, err := d.readAudit()
	if err != nil {
		t.Fatalf("%s: read the audit stream: %v", context, err)
	}
	if len(a.malformed) != 0 || a.blankLines != 0 || a.scannerErr != nil || a.unterminated {
		t.Fatalf("%s: the audit stream violates the JSON Lines contract, got:\n%s%s", context, a.describe(), d.diagnosticsTail())
	}
}

// diagnosticsTail returns the tail of the daemon's general log and
// stderr for failure messages: why the daemon is silent is the first
// question when a record does not arrive.
func (d *e2eDaemon) diagnosticsTail() string {
	var b strings.Builder
	for _, path := range []string{d.generalLog, d.stderrPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if len(data) > 2048 {
			data = data[len(data)-2048:]
		}
		if s := strings.TrimSpace(string(data)); s != "" {
			fmt.Fprintf(&b, "\n--- %s ---\n%s\n", filepath.Base(path), s)
		}
	}
	return b.String()
}

// e2eExecutableTempDir creates a temporary directory from which
// binaries can be executed. The runner exports its own work root as
// E2E_EXEC_DIR: the isolation layers mount over /run and /var, and the
// caller's TMPDIR may itself be noexec, so every directory a stub or a
// helper binary is written to is probed with a real exec before use.
func e2eExecutableTempDir(t *testing.T) string {
	t.Helper()
	var candidates []string
	if p := os.Getenv("E2E_EXEC_DIR"); p != "" {
		candidates = append(candidates, p)
	}
	if p := os.TempDir(); p != "" {
		candidates = append(candidates, p)
	}
	candidates = append(candidates, "/tmp")
	for _, dir := range candidates {
		d, err := os.MkdirTemp(dir, "wirelogd-e2e-exec.")
		if err != nil {
			continue
		}
		probe := filepath.Join(d, "probe")
		if err := os.WriteFile(probe, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			_ = os.RemoveAll(d)
			continue
		}
		if err := exec.Command(probe).Run(); err != nil {
			_ = os.RemoveAll(d)
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(d) })
		return d
	}
	t.Fatalf("no executable temporary directory available (tried %v)", candidates)
	return ""
}

// e2eDaemonBinary locates the daemon binary: the runner script builds
// it before entering the namespace (E2E_WIRELOGD_BIN); a direct go test
// run builds it as a fallback.
func e2eDaemonBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("E2E_WIRELOGD_BIN"); p != "" {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("E2E_WIRELOGD_BIN %s: %v", p, err)
		}
		return p
	}
	dir := e2eExecutableTempDir(t)
	bin := filepath.Join(dir, "wirelogd")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build the daemon: %v\n%s", err, out)
	}
	return bin
}

// TestE2EProbeFailureClassification pins the kernel probe's failure
// classification: a known environment limitation (permission, missing
// kernel feature) is an unmet prerequisite, while an unexpected failure
// is a FAIL, never a skip — a stale probe interface (RTNETLINK's
// "File exists") is environment pollution, so it FAILs with its reason.
func TestE2EProbeFailureClassification(t *testing.T) {
	if os.Getenv("E2E_KERNEL_PROBE_CHILD") == "1" {
		// The child runs only the capability probe against the stubbed
		// `ip` from its PATH.
		created, err := e2eKernelInterfaceProbe(t)
		e2eClassifyKernelProbeFailure(t, created, err)
		return
	}
	for _, tc := range []struct {
		name      string
		err       error
		wantKnown bool
	}{
		{"permission-denied", errors.New("ip link add wge2eprobe type wireguard failed: exit status 1: RTNETLINK answers: Operation not permitted"), true},
		{"permission-denied-generic", errors.New("cannot create: Permission denied"), true},
		// Environment pollution, not a missing prerequisite: a stale
		// probe interface must FAIL with its reason.
		{"leftover-probe-interface", errors.New("ip link add wge2eprobe type wireguard failed: exit status 1: RTNETLINK answers: File exists"), false},
		{"missing-kernel-module", errors.New("ip link add wge2eprobe type wireguard failed: exit status 1: RTNETLINK answers: Operation not supported"), true},
		{"missing-device", errors.New("ip link add wge2eprobe type wireguard failed: exit status 1: RTNETLINK answers: No such device"), true},
		{"unexpected", errors.New("ip link add wge2eprobe type wireguard failed: exit status 1: cgroup controller wedged: banana"), false},
		{"nil-error", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := e2eProbeFailureKnown(tc.err); got != tc.wantKnown {
				t.Fatalf("e2eProbeFailureKnown(%v) = %t, want %t", tc.err, got, tc.wantKnown)
			}
		})
	}

	t.Run("exit-code classification of runIP failures", func(t *testing.T) {
		// The message alone is not enough: a stub `ip` that exits 42
		// with a permission-sounding diagnostic is an unexpected failure,
		// while the kernel-facing exit status 1 with the same families is
		// a known limitation.
		for _, tc := range []struct {
			name      string
			script    string
			wantKnown bool
		}{
			{"rtnetlink-denied", "echo 'ip: RTNETLINK answers: Operation not permitted' >&2; exit 1", true},
			{"stale-interface", "echo 'ip: RTNETLINK answers: File exists' >&2; exit 1", false},
			{"wrapper-exit-42", "echo 'wrapper stopped: Permission denied' >&2; exit 42", false},
			{"wrapper-exit-127", "echo 'wrapper: cannot execute: required file not found' >&2; exit 127", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stubDir := e2eExecutableTempDir(t)
				stub := filepath.Join(stubDir, "ip")
				if err := os.WriteFile(stub, []byte("#!/bin/sh\n"+tc.script+"\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", stubDir+":"+os.Getenv("PATH"))
				err := runIP(t, "link", "add", e2eKernelProbeName, "type", "wireguard")
				if err == nil {
					t.Fatal("the stub must fail")
				}
				if got := e2eIPFailureKnown(err); got != tc.wantKnown {
					t.Fatalf("e2eIPFailureKnown(%v) = %t, want %t", err, got, tc.wantKnown)
				}
			})
		}
	})

	t.Run("an unexpected ip exit status fails the kernel probe", func(t *testing.T) {
		stubDir := e2eExecutableTempDir(t)
		stub := filepath.Join(stubDir, "ip")
		if err := os.WriteFile(stub, []byte("#!/bin/sh\necho 'wrapper stopped: Permission denied' >&2\nexit 42\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestE2EProbeFailureClassification$", "-test.v")
		cmd.Env = append(os.Environ(),
			"E2E_KERNEL_PROBE_CHILD=1",
			"PATH="+stubDir+":"+os.Getenv("PATH"),
		)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "unexpected failure creating the probe interface") {
			t.Fatalf("a wrapper exiting 42 must FAIL the kernel probe, got %v:\n%s", err, out)
		}
		if strings.Contains(string(out), "UNMET PREREQUISITE") {
			t.Fatalf("a wrapper's exit 42 must not classify as an unmet prerequisite:\n%s", out)
		}
		if !strings.Contains(string(out), "exit status 42") {
			t.Fatalf("the failure must keep the original exit status:\n%s", out)
		}
	})
}

// TestE2EWaitAuditDeadlineDiagnostics pins the audit polling helper's
// deadline failure: a poll window that expires must fail with the last
// parse AND, when the reads were failing, the most recent read error —
// never a bare "0 audit records" with no hint why (review).
func TestE2EWaitAuditDeadlineDiagnostics(t *testing.T) {
	if mode := os.Getenv("E2E_WAIT_AUDIT_DEADLINE_CHILD"); mode != "" {
		switch mode {
		case "every-read":
			// The audit file sits under a directory that does not exist,
			// so every poll read fails until the deadline.
			d := &e2eDaemon{auditPath: filepath.Join(t.TempDir(), "missing-dir", "audit.jsonl")}
			d.waitAudit(t, 300*time.Millisecond, func(e2eAudit) bool { return false })
		case "intermittent":
			// The first reads fail, then the stream appears but never
			// satisfies the condition: the earlier read error must
			// still reach the deadline failure (review).
			dir := t.TempDir()
			auditPath := filepath.Join(dir, "audit.jsonl")
			go func() {
				time.Sleep(100 * time.Millisecond)
				if err := os.WriteFile(auditPath, []byte("{\"event\":\"observation_resumed\"}\n"), 0o644); err != nil {
					panic(err)
				}
			}()
			d := &e2eDaemon{auditPath: auditPath}
			d.waitAudit(t, 600*time.Millisecond, func(e2eAudit) bool { return false })
		default:
			t.Fatalf("unknown child mode %q", mode)
		}
		return
	}
	t.Run("an expired window with failing reads surfaces the read error", func(t *testing.T) {
		cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestE2EWaitAuditDeadlineDiagnostics$")
		cmd.Env = append(os.Environ(), "E2E_WAIT_AUDIT_DEADLINE_CHILD=every-read")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("a poll window that expired with failing reads must fail the test, output:\n%s", out)
		}
		if !strings.Contains(string(out), "the most recent read error") || !strings.Contains(string(out), "no such file or directory") {
			t.Fatalf("the deadline failure must surface the read error, output:\n%s", out)
		}
	})
	t.Run("an intermittent read error is still reported at the deadline", func(t *testing.T) {
		// The last poll succeeded (the stream appeared mid-window), so a
		// deadline failure that only carries the last parse would
		// discard the earlier read error entirely (review).
		cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestE2EWaitAuditDeadlineDiagnostics$")
		cmd.Env = append(os.Environ(), "E2E_WAIT_AUDIT_DEADLINE_CHILD=intermittent")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("a poll window that expired with a never-satisfying stream must fail the test, output:\n%s", out)
		}
		if !strings.Contains(string(out), "the most recent read error") || !strings.Contains(string(out), "no such file or directory") {
			t.Fatalf("the deadline failure must keep the intermittent read error, output:\n%s", out)
		}
	})
}

// e2eWantHandshake is one expected handshake record.
type e2eWantHandshake struct {
	iface      string
	peer       wgtypes.Key
	reason     handshakeReason
	endpoint   string
	allowedIPs []string
}

// e2eAssertHandshakeEvent verifies one handshake record against the
// kernel evidence and the scenario's expectations: identification
// fields, the kernel timestamp at full precision, the observation time
// after it, and no gap flag in scenarios without query failures.
func e2eAssertHandshakeEvent(t *testing.T, rec handshakeEventRecord, want e2eWantHandshake, kernel, testStart time.Time) {
	t.Helper()
	if rec.SchemaVersion != eventSchemaVersion {
		t.Errorf("%s: schema_version = %d, want %d", want.iface, rec.SchemaVersion, eventSchemaVersion)
	}
	if rec.Event != eventPeerHandshakeObserved {
		t.Errorf("%s: event = %q, want %q", want.iface, rec.Event, eventPeerHandshakeObserved)
	}
	if rec.Interface != want.iface {
		t.Errorf("interface = %q, want %q", rec.Interface, want.iface)
	}
	if rec.PeerPublicKey != want.peer.String() {
		t.Errorf("%s: peer_public_key = %q, want %q", want.iface, rec.PeerPublicKey, want.peer)
	}
	if rec.Reason != string(want.reason) {
		t.Errorf("%s: reason = %q, want %q", want.iface, rec.Reason, want.reason)
	}
	if rec.EndpointObserved != want.endpoint {
		t.Errorf("%s: endpoint_observed = %q, want %q", want.iface, rec.EndpointObserved, want.endpoint)
	}
	if !slices.Equal(rec.AllowedIPs, want.allowedIPs) {
		t.Errorf("%s: allowed_ips = %v, want %v", want.iface, rec.AllowedIPs, want.allowedIPs)
	}
	if rec.AfterObservationGap {
		t.Errorf("%s: after_observation_gap = true, want false: no query failed in this scenario", want.iface)
	}
	if rec.HandshakeAt.IsZero() {
		t.Fatalf("%s: handshake_at is the zero time", want.iface)
	}
	if !rec.HandshakeAt.Equal(kernel) {
		t.Errorf("%s: handshake_at = %s, want the kernel timestamp %s", want.iface, rec.HandshakeAt, kernel)
	}
	if rec.HandshakeAt.After(rec.ObservedAt) {
		t.Errorf("%s: handshake_at %s is after observed_at %s", want.iface, rec.HandshakeAt, rec.ObservedAt)
	}
	if lag := rec.ObservedAt.Sub(rec.HandshakeAt); lag < 0 || lag > 15*time.Second {
		t.Errorf("%s: observed_at - handshake_at = %s, want at most 15s", want.iface, lag)
	}
	if rec.ObservedAt.Before(testStart.Add(-time.Second)) || rec.ObservedAt.After(time.Now().Add(5*time.Second)) {
		t.Errorf("%s: observed_at %s is outside the scenario window", want.iface, rec.ObservedAt)
	}
	if rec.HandshakeAt.Before(testStart.Add(-time.Minute)) {
		t.Errorf("%s: handshake_at %s predates the scenario", want.iface, rec.HandshakeAt)
	}
}
