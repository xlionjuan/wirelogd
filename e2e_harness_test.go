//go:build e2e

// E2E harness shared by the kernel WireGuard scenario
// (e2e_real_kernel_test.go) and the controlled-snapshot suite
// (e2e_controlled_test.go), both behind the `e2e` build tag so the
// routine unit tests stay unprivileged (#27).
//
// The kernel scenario runs inside one network namespace provided by
// scripts/e2e/run-e2e.sh: everything it creates — interfaces, routes,
// the daemon under test — lives in that namespace and disappears with
// it. Outside such a namespace the scenario reports an unmet
// prerequisite instead of touching the host, and the controlled suite
// runs the same audit pipeline the daemon runs with injected snapshots.

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// e2eAudit is the parsed form of one daemon stdout stream: every JSON
// Lines record classified by its event key, in line order.
type e2eAudit struct {
	order       []string
	handshakes  []handshakeEventRecord
	anomalies   []peerHandshakeAnomalyRecord
	interrupted []observationInterruptedRecord
	resumed     []observationResumedRecord
	malformed   []string
}

// total counts every line, malformed ones included: a caller comparing
// it against the expected records checks parseability at the same time.
func (a e2eAudit) total() int {
	return len(a.order) + len(a.malformed)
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
	return b.String()
}

// parseAuditStream parses one audit stream byte-for-byte: every line
// must be one JSON object carrying an `event` key (docs/audit-events.md).
// A line that does not parse, or carries an unknown event, is malformed.
func parseAuditStream(data []byte) e2eAudit {
	var out e2eAudit
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	classify := func(line string, into any) bool {
		if err := json.Unmarshal([]byte(line), into); err != nil {
			out.malformed = append(out.malformed, line)
			return false
		}
		return true
	}
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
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
	return out
}

// e2eSkipUnmet reports an unmet prerequisite: the scenario cannot run
// in this environment, and the report says so instead of failing or
// passing vacuously (#27). The runner script also greps for this marker.
func e2eSkipUnmet(t *testing.T, format string, args ...any) {
	t.Helper()
	t.Skipf("UNMET PREREQUISITE: %s", fmt.Sprintf(format, args...))
}

// e2eRequireKernelWireGuard gates the kernel scenario on one isolated
// network namespace with live administration rights for kernel
// WireGuard, and returns the wgctrl client used for the scenario's own
// kernel evidence.
func e2eRequireKernelWireGuard(t *testing.T) *wgctrl.Client {
	t.Helper()

	// Refuse to run in the initial (host) namespace: the scenario
	// creates and deletes real interfaces, and that must stay inside a
	// throwaway namespace. An unreadable /proc/1/ns/net (unprivileged
	// user namespaces) cannot identify the initial namespace; the
	// capability probe below still gates the scenario in that case.
	selfNs, errSelf := os.Readlink("/proc/self/ns/net")
	initNs, errInit := os.Readlink("/proc/1/ns/net")
	if errSelf != nil {
		e2eSkipUnmet(t, "cannot identify the current network namespace: %v", errSelf)
	}
	if errInit == nil && selfNs == initNs {
		e2eSkipUnmet(t, "this process runs in the initial network namespace; the kernel scenario needs a dedicated one — run it through `just test-e2e` (scripts/e2e/run-e2e.sh)")
	}

	if _, err := exec.LookPath("ip"); err != nil {
		e2eSkipUnmet(t, "iproute2 (the `ip` command) is required to create interfaces, addresses and routes: %v", err)
	}

	c, err := wgctrl.New()
	if err != nil {
		e2eSkipUnmet(t, "cannot open a kernel WireGuard control client: %v", err)
	}

	// Capability probe: create and delete one scratch interface. A
	// leftover probe from an interrupted run is the one recoverable
	// case; everything else is an unmet prerequisite.
	const probe = "wge2eprobe"
	if err := runIP(t, "link", "add", probe, "type", "wireguard"); err != nil {
		if delErr := runIP(t, "link", "del", probe); delErr != nil {
			_ = c.Close()
			e2eSkipUnmet(t, "cannot create a kernel WireGuard interface in this network namespace (CAP_NET_ADMIN or the WireGuard kernel module unavailable): %v — run through `just test-e2e`", err)
		}
		if err := runIP(t, "link", "add", probe, "type", "wireguard"); err != nil {
			_ = c.Close()
			e2eSkipUnmet(t, "cannot create a kernel WireGuard interface in this network namespace: %v — run through `just test-e2e`", err)
		}
	}
	if err := runIP(t, "link", "del", probe); err != nil {
		_ = c.Close()
		t.Fatalf("delete the probe interface %s: %v", probe, err)
	}
	return c
}

// runIP runs one iproute2 command and returns its error; the output is
// logged so failure messages carry the reason.
func runIP(t *testing.T, args ...string) error {
	t.Helper()
	var out strings.Builder
	cmd := exec.Command("ip", args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Logf("ip %s failed: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
		return err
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
	sides := []struct {
		side, other e2ePeerIface
	}{
		{pair.left, pair.right},
		{pair.right, pair.left},
	}

	for _, s := range sides {
		if err := runIP(t, "link", "add", s.side.name, "type", "wireguard"); err != nil {
			t.Fatalf("create the WireGuard interface %s: %v", s.side.name, err)
		}
	}
	// The namespace disappears with the run, but delete the interfaces
	// explicitly so an accidental re-run inside one namespace stays clean.
	t.Cleanup(func() {
		_ = runIP(t, "link", "del", pair.left.name)
		_ = runIP(t, "link", "del", pair.right.name)
	})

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
			t.Fatalf("configure the WireGuard interface %s: %v", s.side.name, err)
		}
	}

	for _, s := range sides {
		if err := runIP(t, "link", "set", s.side.name, "up"); err != nil {
			t.Fatalf("bring up %s: %v", s.side.name, err)
		}
		// Only the left side gets an address and the route to the
		// right side's tunnel address; the right side stays up without
		// an address so the namespace never treats the tunnel
		// destination as local.
		if s.side == pair.left {
			if err := runIP(t, "address", "add", s.side.addr+"/32", "dev", s.side.name); err != nil {
				t.Fatalf("address %s/32 on %s: %v", s.side.addr, s.side.name, err)
			}
			if err := runIP(t, "route", "add", s.other.addr+"/32", "dev", s.side.name); err != nil {
				t.Fatalf("route %s/32 via %s: %v", s.other.addr, s.side.name, err)
			}
		}
	}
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
// default 300-second suppression threshold. extraArgs can override
// configuration for a specific phase.
func startE2EDaemon(t *testing.T, dir, tag string, extraArgs ...string) *e2eDaemon {
	t.Helper()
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

	args := append([]string{"-refresh", "1", "-log-destination", d.generalLog}, extraArgs...)
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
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

// waitAudit polls the audit stream until cond accepts it, and returns
// the last parse either way: the caller turns a rejected result into
// a failure with the full stream in the message.
func (d *e2eDaemon) waitAudit(t *testing.T, timeout time.Duration, cond func(e2eAudit) bool) e2eAudit {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last e2eAudit
	for {
		read, err := d.readAudit()
		if err == nil {
			last = read
			if cond(last) {
				return last
			}
		}
		if !time.Now().Before(deadline) {
			return last
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// expectNoRecords asserts the stream stayed empty over the whole
// window: whatever the daemon observed in it was not worth an audit
// record, and no query failed either.
func (d *e2eDaemon) expectNoRecords(t *testing.T, window time.Duration, context string) {
	t.Helper()
	time.Sleep(window)
	a, err := d.readAudit()
	if err != nil {
		t.Fatalf("%s: read the audit stream: %v", context, err)
	}
	if a.total() != 0 {
		t.Fatalf("%s: expected no audit records within %s, got:\n%s%s", context, window, a.describe(), d.diagnosticsTail())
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
	bin := filepath.Join(t.TempDir(), "wirelogd")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build the daemon: %v\n%s", err, out)
	}
	return bin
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
