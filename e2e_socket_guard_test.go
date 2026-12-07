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
		// namespaces the Go guard validates. The outer descriptors were
		// supplied by the parent on fds 4 and 5 — this process's own
		// pre-nested namespaces, not anything inherited further down —
		// and the inner ones are opened by THIS process, so they
		// identify the nested namespace the scenario runs in.
		null, err := os.Open("/dev/null")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = null.Close() }()
		handoff := []*os.File{ns, null, null} // fds 3–5
		for _, fd := range []int{4, 5} {
			file, err := os.Open("/proc/self/fd/" + strconv.Itoa(fd))
			if err != nil {
				t.Fatalf("reopen the outer namespace descriptor %d: %v", fd, err)
			}
			handoff = append(handoff, file)
		}
		handoff = append(handoff, mnt, ns) // fds 8–9: the nested namespaces
		// The handoff must be verifiably valid: the inner descriptors
		// must identify the namespace THIS process runs in, and the
		// outer ones a different one. A stale descriptor inherited from
		// a previous layer would pass the guard's later socket-path
		// check while validating the wrong namespace.
		var curMnt, curNet syscall.Stat_t
		curMntFile, err := os.Open("/proc/thread-self/ns/mnt")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = curMntFile.Close() }()
		if err := syscall.Fstat(int(curMntFile.Fd()), &curMnt); err != nil {
			t.Fatalf("stat the nested mount namespace: %v", err)
		}
		curNetFile, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = curNetFile.Close() }()
		if err := syscall.Fstat(int(curNetFile.Fd()), &curNet); err != nil {
			t.Fatalf("stat the nested network namespace: %v", err)
		}
		for _, ns := range []struct {
			index int
			kind  uintptr
			name  string
			inner bool
		}{
			{3, syscall.CLONE_NEWNS, "outer mount", false},
			{4, syscall.CLONE_NEWNET, "outer net", false},
			{5, syscall.CLONE_NEWNS, "inner mount", true},
			{6, syscall.CLONE_NEWNET, "inner net", true},
		} {
			file := handoff[ns.index]
			fdKind, _, errno := syscall.Syscall(syscall.SYS_IOCTL, file.Fd(), 0xb703, 0)
			if errno != 0 || fdKind != ns.kind {
				t.Fatalf("invalid %s handoff descriptor", ns.name)
			}
			var stat syscall.Stat_t
			if err := syscall.Fstat(int(file.Fd()), &stat); err != nil {
				t.Fatalf("stat the %s handoff descriptor: %v", ns.name, err)
			}
			if ns.inner {
				currentStat := curMnt
				if ns.kind == syscall.CLONE_NEWNET {
					currentStat = curNet
				}
				if !e2eSameNetns(stat, currentStat) {
					t.Fatalf("the %s handoff descriptor does not identify this nested namespace", ns.name)
				}
			} else if e2eSameNetns(stat, curMnt) || e2eSameNetns(stat, curNet) {
				t.Fatalf("the %s handoff descriptor matches the nested namespace", ns.name)
			}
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
	// The stub `ip` is executed by the nested re-exec, which mounts over
	// /var: the stub must live somewhere those mounts cannot shadow, and
	// somewhere that can execute binaries even with a noexec TMPDIR.
	ipDir := e2eExecutableTempDir(t)
	if err := os.WriteFile(filepath.Join(ipDir, "ip"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	mnt, err := os.Open("/proc/thread-self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mnt.Close() }()
	// Supply the outer descriptors explicitly: fd 3 for this process's
	// mount namespace (the nested child must differ from it), fd 4 the
	// outer mount namespace and fd 5 the outer network namespace. The
	// nested child opens its own current namespaces for the inner
	// descriptors, so a stale descriptor from a previous layer can
	// never reach the handoff.
	cmd := exec.Command("unshare", "--user", "--map-root-user", "--net", "--mount", "sh", "-ec", "mount --make-rprivate /; mount -t tmpfs tmpfs /var; exec \"$@\"", "sh", os.Args[0], "-test.v", "-test.run=^TestE2ESocketIsolationGuard$")
	netns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = netns.Close() }()
	cmd.ExtraFiles = []*os.File{mnt, mnt, netns}
	cmd.Env = append(os.Environ(), "E2E_SOCKET_GUARD_CHILD=1", "PATH="+ipDir+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated socket regression: %v: %s", err, out)
	}
}
