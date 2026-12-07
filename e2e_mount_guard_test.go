//go:build e2e

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// unescapeMountInfo decodes the octal escapes the kernel uses in
// mountinfo path fields: \\040 (space), \\011 (tab), \\012 (newline) and
// \\134 (backslash). A literal backslash is itself escaped as \\134, so
// decoding walks the string left to right.
func unescapeMountInfo(field string) string {
	if !strings.Contains(field, "\\") {
		return field
	}
	var b strings.Builder
	for i := 0; i < len(field); {
		if field[i] == '\\' && i+3 < len(field) {
			switch field[i+1 : i+4] {
			case "040":
				b.WriteByte(' ')
				i += 4
				continue
			case "011":
				b.WriteByte('\t')
				i += 4
				continue
			case "012":
				b.WriteByte('\n')
				i += 4
				continue
			case "134":
				b.WriteByte('\\')
				i += 4
				continue
			}
		}
		b.WriteByte(field[i])
		i++
	}
	return b.String()
}

// e2eCheckWireGuardHandoff checks the literal wgctrl path. The trusted
// runner and daemon must not create or join another mount namespace.
func e2eCheckWireGuardHandoff() error {
	info, err := os.Lstat("/var/run")
	if err != nil {
		return fmt.Errorf("inspect /var/run: %w", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("/var/run is not the expected symlink")
	}
	resolved, err := filepath.EvalSymlinks("/var/run")
	if err != nil || resolved != "/run" {
		return fmt.Errorf("/var/run does not resolve to /run: %q: %v", resolved, err)
	}
	return e2eCheckFixtureHandoff("/var/run/wireguard", "/run")
}

// e2eCheckFixtureHandoff verifies the mount and namespace descriptors in the
// executing process. Callers must supply a trusted expected mountpoint.
func e2eCheckFixtureHandoff(target, mountpoint string) error {
	for _, ns := range []struct {
		outer, inner int
		kind         uintptr
		name         string
	}{
		{6, 8, syscall.CLONE_NEWNS, "mnt"},
		{7, 9, syscall.CLONE_NEWNET, "net"},
	} {
		var outer, inner, current syscall.Stat_t
		for _, fd := range []int{ns.outer, ns.inner} {
			kind, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), 0xb703, 0)
			if errno != 0 || kind != ns.kind {
				return fmt.Errorf("invalid %s namespace descriptor %d", ns.name, fd)
			}
		}
		if err := syscall.Fstat(ns.outer, &outer); err != nil {
			return err
		}
		if err := syscall.Fstat(ns.inner, &inner); err != nil {
			return err
		}
		if err := syscall.Stat("/proc/thread-self/ns/"+ns.name, &current); err != nil {
			return err
		}
		if outer.Dev == inner.Dev && outer.Ino == inner.Ino {
			return fmt.Errorf("%s namespace did not change", ns.name)
		}
		if current.Dev != inner.Dev || current.Ino != inner.Ino {
			return fmt.Errorf("%s namespace handoff does not match", ns.name)
		}
	}
	fd, err := syscall.Open(target, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(fd), target)
	defer func() { _ = dir.Close() }()
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &fs); err != nil {
		return err
	}
	if uint64(fs.Type) != 0x01021994 || fs.Flags&1 == 0 {
		return fmt.Errorf("fixture is not read-only tmpfs")
	}
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("fixture mount is not empty")
	}
	info, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return err
	}
	var mountID string
	for _, line := range strings.Split(string(info), "\n") {
		if strings.HasPrefix(line, "mnt_id:") {
			mountID = strings.TrimSpace(strings.TrimPrefix(line, "mnt_id:"))
		}
	}
	if mountID == "" {
		return fmt.Errorf("fixture mount id missing")
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(mounts), "\n") {
		parts := strings.Split(line, " - ")
		if len(parts) != 2 {
			continue
		}
		left, right := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(left) < 6 || len(right) < 2 || left[0] != mountID {
			continue
		}
		// The kernel escapes spaces, tabs, newlines and backslashes in
		// mountinfo path fields; the expected mountpoint is raw, so the
		// comparison must decode the escaped form first (review).
		if unescapeMountInfo(left[4]) != mountpoint || !strings.Contains(","+left[5]+",", ",ro,") || right[0] != "tmpfs" {
			return fmt.Errorf("fixture mount identity or options mismatch")
		}
		for _, option := range left[6:] {
			if strings.HasPrefix(option, "shared:") || strings.HasPrefix(option, "master:") || strings.HasPrefix(option, "propagate_from:") {
				return fmt.Errorf("fixture mount is not private")
			}
		}
		return nil
	}
	return fmt.Errorf("fixture mount id not found")
}

// e2eFixtureInvocationTimeout bounds every mount-fixture invocation:
// a launcher that never returns (a stuck unshare, a wedged helper) is
// killed with its accumulated output instead of hanging the suite until
// the 30-minute test ceiling.
const e2eFixtureInvocationTimeout = 3 * time.Minute

// e2eRunWithTimeout runs cmd with the fixture invocation timeout and
// returns its combined output; a timeout kills the whole process group
// and surfaces the timeout to the caller for classification.
func e2eRunWithTimeout(t *testing.T, timeout time.Duration, cmd *exec.Cmd) (string, error) {
	t.Helper()
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	// A fixture launcher that spawns descendants must lose the whole
	// tree on the kill path: a surviving descendant keeps holding
	// whatever namespaces and mounts the launcher created (issue #27).
	// The dedicated process group makes the group-wide kill below reach
	// every descendant, not just the direct child.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// On the kill path a grandchild that inherits the output pipe
	// would otherwise keep cmd.Wait blocked past the invocation bound
	// (up to the suite's 30-minute ceiling); WaitDelay bounds the
	// post-kill pipe wait without touching the normal path.
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		return "", err
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	select {
	case err := <-waited:
		return out.String(), err
	case <-time.After(timeout):
		// Kill the group, not just the direct child: the negative pid
		// targets every process in the launcher's dedicated group.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		waitErr := <-waited
		return out.String(), fmt.Errorf("the fixture invocation exceeded %s and was killed (exit status: %v)", timeout, waitErr)
	}
}

// TestE2EFixtureInvocationTimeout pins the invocation timeout of the
// mount-fixture launcher: a fixture invocation that never returns is
// killed instead of hanging the suite until its own 30-minute ceiling.
func TestE2EFixtureInvocationTimeout(t *testing.T) {
	cmd := exec.Command("bash", "-c", "sleep 60")
	start := time.Now()
	out, err := e2eRunWithTimeout(t, 2*time.Second, cmd)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("a hanging fixture invocation must fail: out=%s", out)
	}
	if elapsed >= 60*time.Second {
		t.Fatalf("the invocation was not killed by the timeout; it ran %s until the child returned", elapsed)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("the hanging invocation took %s to kill, want a prompt kill", elapsed)
	}
	if !strings.Contains(err.Error(), "invocation exceeded") {
		t.Fatalf("the timeout error must say the invocation exceeded the limit, got %v", err)
	}

	t.Run("the timeout kills the whole fixture process tree", func(t *testing.T) {
		// A descendant that survives the kill keeps holding whatever
		// namespaces and mounts the fixture launcher created (issue
		// #27): the timeout must clean up the whole process tree.
		marker := filepath.Join(t.TempDir(), "descendant-marker")
		script := fmt.Sprintf("( sleep 1; touch %q ) & wait", marker)
		cmd := exec.Command("bash", "-c", script)
		start := time.Now()
		out, err := e2eRunWithTimeout(t, 300*time.Millisecond, cmd)
		elapsed := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "invocation exceeded") {
			t.Fatalf("a hanging fixture invocation with a descendant must fail: out=%s err=%v", out, err)
		}
		if elapsed >= 900*time.Millisecond {
			t.Fatalf("the timeout returned only after the descendant exited (%s): the kill did not reach the process tree", elapsed)
		}
		// Give the descendant its full lifetime: a process-group kill
		// must have prevented the marker file from ever being created.
		time.Sleep(1500 * time.Millisecond)
		if _, serr := os.Stat(marker); serr == nil {
			t.Fatalf("a descendant survived the fixture timeout kill and created %s", marker)
		}
	})
}

func TestE2ERejectInvalidMountDescriptor(t *testing.T) {
	if os.Getenv("E2E_INVALID_MOUNT_DESCRIPTOR_CHILD") == "1" {
		err := e2eCheckFixtureHandoff("/nonexistent", "/nonexistent")
		if err == nil || !strings.Contains(err.Error(), "invalid mnt namespace descriptor 6") {
			t.Fatalf("expected invalid mount descriptor refusal, got %v", err)
		}
		return
	}
	null, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	cmd := exec.Command(os.Args[0], "-test.run=^TestE2ERejectInvalidMountDescriptor$")
	cmd.ExtraFiles = []*os.File{null, null, null, null}
	cmd.Env = append(os.Environ(), "E2E_INVALID_MOUNT_DESCRIPTOR_CHILD=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("invalid-descriptor child: %v: %s", err, output)
	}
}

func TestE2EMountFixtureHandoff(t *testing.T) {
	childMode := os.Getenv("E2E_MOUNT_FIXTURE_CHILD")
	if childMode == "1" || childMode == "2" {
		target := os.Getenv("E2E_MOUNT_FIXTURE_TARGET")
		mountpoint := os.Getenv("E2E_MOUNT_FIXTURE_MOUNTPOINT")
		if err := e2eCheckFixtureHandoff(target, mountpoint); err != nil {
			t.Fatal(err)
		}
		conn, err := net.Dial("unix", filepath.Join(target, "host.sock"))
		if err == nil {
			_ = conn.Close()
			t.Fatal("fixture host socket reachable")
		}
		f, err := os.OpenFile(filepath.Join(target, "forbidden"), os.O_CREATE|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			t.Fatal("fixture mount accepted a write")
		}
		if err := e2eCheckFixtureHandoff(target, mountpoint+"-wrong"); err == nil {
			t.Fatal("guard accepted an incorrect mountpoint")
		}
		if childMode == "1" {
			// Model the daemon exec: reopen and explicitly pass the four
			// namespace descriptors, then check the view in that child.
			var files []*os.File
			for _, fd := range []int{6, 7, 8, 9} {
				file, err := os.Open("/proc/self/fd/" + strconv.Itoa(fd))
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = file.Close() }()
				files = append(files, file)
			}
			null, err := os.Open("/dev/null")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = null.Close() }()
			cmd := exec.Command(os.Args[0], "-test.run=^TestE2EMountFixtureHandoff$")
			cmd.ExtraFiles = append([]*os.File{null, null, null}, files...)
			cmd.Env = append(os.Environ(), "E2E_MOUNT_FIXTURE_CHILD=2")
			if _, err := e2eRunWithTimeout(t, e2eFixtureInvocationTimeout, cmd); err != nil {
				t.Fatalf("daemon-like exec: %v", err)
			}
		}
		return
	}
	t.Run("mountinfo path escapes decode to raw paths", func(t *testing.T) {
		// The guard compares mountinfo mount-point fields against the
		// raw fixture path: the kernel's octal escapes must decode back
		// to the original bytes (review).
		for _, tc := range []struct{ escaped, want string }{
			{"/run/wireguard", "/run/wireguard"},
			{"/var/tmp/spaced\\040path/wirelogd-45-handoff-fixture.0/target", "/var/tmp/spaced path/wirelogd-45-handoff-fixture.0/target"},
			{"/tab\\011separated", "/tab	separated"},
			{"/new\\012line", "/new\nline"},
			{"/back\\134slash", "/back\\slash"},
			{"/plain\\056escape", "/plain\\056escape"},
		} {
			if got := unescapeMountInfo(tc.escaped); got != tc.want {
				t.Fatalf("unescapeMountInfo(%q) = %q, want %q", tc.escaped, got, tc.want)
			}
		}
	})
	// Both production layouts must run wherever the suite runs —
	// including inside the runner's namespace, where the suite process is
	// root in its user namespace and a nested user namespace is
	// available, so neither layout may be skipped as root.
	t.Run("tmp-fixture", func(t *testing.T) { runMountFixtureLayout(t, false) })
	t.Run("run-fixture", func(t *testing.T) { runMountFixtureLayout(t, true) })
}

// runMountFixtureLayout runs one mount-fixture handoff in its own
// disposable user/network/mount namespace: the plain tmp layout, or the
// /var/run/wireguard layout the daemon's production socket path uses.
func runMountFixtureLayout(t *testing.T, runLayout bool) {
	t.Helper()
	// The nested user/network/mount namespace the fixture runs in is a
	// known environment limitation on some hosts. The probe classifies
	// it the same way the socket-isolation regression does: a
	// permission-family failure (or a missing unshare) is an UNMET
	// skip, an unexpected probe failure is a FAIL — and only an
	// available namespace reaches the fixture invocation, whose own
	// failure then always FAILs.
	available, err := e2eSocketNamespaceProbe("unshare")
	if err != nil {
		t.Fatalf("the mount fixture namespace probe failed unexpectedly: %v", err)
	}
	if !available {
		e2eSkipUnmet(t, "nested user/network/mount namespace unavailable; the mount fixture was not verified")
	}
	// The fixture tree honors TMPDIR: the helper validates the target
	// against E2E_FIXTURE_ROOT, which defaults to /tmp. The path carries
	// a space on purpose: the kernel escapes spaces in mountinfo
	// mount-point fields, so the guard must compare the unescaped form
	// (review).
	holder, err := os.MkdirTemp("", "w45-holder.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(holder) })
	spaced := filepath.Join(holder, "spaced path")
	if err := os.Mkdir(spaced, 0o700); err != nil {
		t.Fatal(err)
	}
	// The names stay short: the fixture path must keep the unix socket
	// paths (host.sock) under the 108-byte sun_path limit, so the space
	// comes from the fixed "spaced path" component, not longer names.
	base, err := os.MkdirTemp(spaced, "w45-fixture.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	mountMode := "--mount-fixture"
	guardTarget := target
	childEnv := []string{
		"E2E_MOUNT_FIXTURE_CHILD=1",
		"E2E_MOUNT_FIXTURE_MOUNTPOINT=" + target,
		"E2E_FIXTURE_ROOT=" + filepath.Dir(base),
	}
	if runLayout {
		mountMode = "--mount-run-fixture"
		if err := os.Mkdir(filepath.Join(target, "wireguard"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(base, "var"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../target", filepath.Join(base, "var", "run")); err != nil {
			t.Fatal(err)
		}
		guardTarget = filepath.Join(base, "var", "run", "wireguard")
		childEnv = append(childEnv, "E2E_MOUNT_FIXTURE_RUN=1")
	}
	childEnv = append(childEnv, "E2E_MOUNT_FIXTURE_TARGET="+guardTarget)
	listener, err := net.Listen("unix", filepath.Join(guardTarget, "host.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	mnt, err := os.Open("/proc/thread-self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mnt.Close() }()
	netns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = netns.Close() }()
	// Reserve 3–5 so ExtraFiles assigns outer mount/net namespaces to 6–7.
	null, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	cmd := exec.Command("unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation", "unchanged", "bash", "scripts/e2e/namespace-helper.sh", mountMode, target, os.Args[0], "-test.run=^TestE2EMountFixtureHandoff$")
	cmd.ExtraFiles = []*os.File{null, null, null, mnt, netns}
	cmd.Env = append(os.Environ(), childEnv...)
	if output, err := e2eRunWithTimeout(t, e2eFixtureInvocationTimeout, cmd); err != nil {
		t.Fatalf("fixture child: %v: %s", err, output)
	}
	if _, err := os.Lstat(filepath.Join(guardTarget, "host.sock")); err != nil {
		t.Fatalf("outer fixture socket lost: %v", err)
	}
	unixListener, ok := listener.(*net.UnixListener)
	if !ok {
		t.Fatal("fixture listener is not Unix")
	}
	if err := unixListener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := unixListener.Accept()
	if err == nil {
		_ = conn.Close()
		t.Fatal("outer fixture socket received a connection")
	}
	if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatalf("check outer fixture socket: %v", err)
	}
}
