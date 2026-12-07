//go:build e2e

package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// Run the regression only in a disposable user, network and mount namespace.
// The only WireGuard socket visible there is the test-owned listener.
func TestE2ESocketIsolationGuard(t *testing.T) {
	if os.Getenv("E2E_SOCKET_GUARD_CHILD") == "1" {
		// Refuse before touching /var unless the parent supplied a different
		// mount namespace. The parent starts us only after masking /var.
		var parent, current syscall.Stat_t
		kind, _, errno := syscall.Syscall(syscall.SYS_IOCTL, 3, 0xb703, 0)
		if errno != 0 || kind != syscall.CLONE_NEWNS || syscall.Fstat(3, &parent) != nil {
			t.Fatal("missing parent mount namespace descriptor")
		}
		mnt, err := os.Open("/proc/thread-self/ns/mnt")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = mnt.Close() }()
		if err := syscall.Fstat(int(mnt.Fd()), &current); err != nil {
			t.Fatalf("stat the current mount namespace: %v", err)
		}
		if e2eSameNetns(parent, current) {
			t.Fatal("socket regression requires a different mount namespace")
		}
		if err := os.MkdirAll("/var/run/wireguard", 0o755); err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("unix", "/var/run/wireguard/test.sock")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()
		ns, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ns.Close() }()
		// Pass the full handoff explicitly: fd 3 for the scenario's
		// network namespace, fds 6–9 for the outer and inner mount/net
		// namespaces the Go guard validates. The runner's sudo path can
		// close inherited descriptors, so the regression must not rely
		// on inheritance for a valid handoff.
		null, err := os.Open("/dev/null")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = null.Close() }()
		handoff := []*os.File{ns, null, null} // fds 3–5
		for _, fd := range []int{6, 7, 8, 9} {
			file, err := os.Open("/proc/self/fd/" + strconv.Itoa(fd))
			if err != nil {
				// Standalone runs outside the runner have no namespace
				// descriptors to forward; a placeholder keeps the inner
				// descriptor positions aligned, and the socket-path
				// check still refuses before the guard reaches them.
				file = null
			}
			handoff = append(handoff, file)
		}
		for _, name := range []string{"TestE2ERealKernelHandshakeAuditing", "TestE2EPairSetupCleansUpAfterPartialCreation"} {
			t.Run(name, func(t *testing.T) {
				cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^"+name+"$")
				cmd.ExtraFiles = handoff
				cmd.Env = append(os.Environ(), "E2E_NETNS_FD=3")
				out, err := cmd.CombinedOutput()
				if err == nil || !strings.Contains(string(out), "refusing kernel E2E: socket isolation is not verified: /var/run is not the expected symlink") {
					t.Fatalf("expected the precise socket isolation refusal, got %v: %s", err, out)
				}
			})
		}
		return
	}
	available, err := e2eSocketNamespaceProbe("unshare")
	if err != nil {
		t.Fatalf("socket isolation regression prerequisite: %v", err)
	}
	if !available {
		t.Skip("UNMET PREREQUISITE: nested user/network/mount namespace unavailable; socket isolation regression was not verified")
	}
	ipDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(ipDir, "ip"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	mnt, err := os.Open("/proc/thread-self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mnt.Close() }()
	cmd := exec.Command("unshare", "--user", "--map-root-user", "--net", "--mount", "sh", "-ec", "mount --make-rprivate /; mount -t tmpfs tmpfs /var; exec \"$@\"", "sh", os.Args[0], "-test.v", "-test.run=^TestE2ESocketIsolationGuard$")
	cmd.ExtraFiles = []*os.File{mnt}
	cmd.Env = append(os.Environ(), "E2E_SOCKET_GUARD_CHILD=1", "PATH="+ipDir+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated socket regression: %v: %s", err, out)
	}
}
