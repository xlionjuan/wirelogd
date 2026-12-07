//go:build e2e

package main

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestE2ENamespaceFD(t *testing.T) {
	netns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = netns.Close() }()
	regular, err := os.CreateTemp(t.TempDir(), "regular")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = regular.Close() }()
	uts, err := os.Open("/proc/thread-self/ns/uts")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = uts.Close() }()
	for _, tc := range []struct {
		name, fd string
		want     bool
	}{
		{"matching", strconv.Itoa(int(netns.Fd())), true},
		{"missing", "", false}, {"bad-number", "bad", false},
		{"closed", "999999", false}, {"ordinary-file", strconv.Itoa(int(regular.Fd())), false},
		{"wrong-namespace-type", strconv.Itoa(int(uts.Fd())), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := e2eCheckNetnsFD(tc.fd); (err == nil) != tc.want {
				t.Fatalf("got %v, success wanted %v", err, tc.want)
			}
		})
	}
}

func TestE2ENamespaceIdentity(t *testing.T) {
	current := syscall.Stat_t{Dev: 7, Ino: 11}
	for _, tc := range []struct {
		name  string
		other syscall.Stat_t
		want  bool
	}{
		{"same", current, true}, {"different-inode", syscall.Stat_t{Dev: 7, Ino: 12}, false},
		{"different-device", syscall.Stat_t{Dev: 8, Ino: 11}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := e2eSameNetns(current, tc.other); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestE2ENamespaceHelperHandoff(t *testing.T) {
	if os.Getenv("E2E_TEST_HELPER_HANDOFF") == "1" {
		if err := e2eCheckNetnsFD(os.Getenv(e2eRunnerNetnsEnv)); err != nil {
			t.Fatalf("runner helper descriptor: %v", err)
		}
		return
	}
	if out, err := exec.Command("unshare", "--user", "--map-root-user", "--net", "true").CombinedOutput(); err != nil {
		// The marker keeps the runner's classification honest: a skipped
		// prerequisite is an UNMET run, never a silent green (the runner
		// greps for it in the captured output).
		t.Skipf("UNMET PREREQUISITE: unprivileged user/network namespaces unavailable: %v: %s", err, out)
	}
	cmd := exec.Command("unshare", "--user", "--map-root-user", "--net", "bash", "scripts/e2e/namespace-helper.sh", "/proc/thread-self/ns/net", os.Args[0], "-test.run=^TestE2ENamespaceHelperHandoff$")
	cmd.Env = append(os.Environ(), "E2E_TEST_HELPER_HANDOFF=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("namespace helper handoff: %v: %s", err, out)
	}
}

func TestE2ENamespaceHelperOpenFailure(t *testing.T) {
	regular, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = regular.Close() }()
	cmd := exec.Command("bash", "scripts/e2e/namespace-helper.sh", t.TempDir()+"/missing", "bash", "-c", "echo CHILD-LAUNCHED")
	cmd.ExtraFiles = []*os.File{regular} // Preexisting fd 3 must not make an open failure succeed.
	out, err := cmd.CombinedOutput()
	if err == nil || strings.Contains(string(out), "CHILD-LAUNCHED") {
		t.Fatalf("failed open launched child or succeeded: error=%v output=%s", err, out)
	}
}

func TestE2ENamespaceDifferentProcess(t *testing.T) {
	if os.Getenv("E2E_TEST_DIFFERENT_NETNS") == "1" {
		if err := e2eCheckNetnsFD("3"); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("expected a namespace identity mismatch, got %v", err)
		}
		return
	}
	if out, err := exec.Command("unshare", "--user", "--map-root-user", "--net", "true").CombinedOutput(); err != nil {
		t.Skipf("UNMET PREREQUISITE: unprivileged user/network namespaces unavailable: %v: %s", err, out)
	}
	netns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = netns.Close() }()
	cmd := exec.Command("unshare", "--user", "--map-root-user", "--net", os.Args[0], "-test.run=^TestE2ENamespaceDifferentProcess$")
	cmd.ExtraFiles = []*os.File{netns}
	cmd.Env = append(os.Environ(), "E2E_TEST_DIFFERENT_NETNS=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("different namespace child: %v: %s", err, out)
	}
}

func TestE2EProbeCleanup(t *testing.T) {
	for _, tc := range []struct {
		name           string
		addErr, delErr error
		want           []string
	}{
		{"failed-add-does-not-delete", errors.New("collision"), nil, []string{"add"}},
		{"successful-delete-no-teardown", nil, nil, []string{"add", "del"}},
		{"failed-delete-retries-at-teardown", nil, errors.New("delete"), []string{"add", "del", "del"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			var cleanup func()
			run := func(op string) error {
				calls = append(calls, op)
				if op == "add" {
					return tc.addErr
				}
				return tc.delErr
			}
			_, _ = e2eProbe(run, func(f func()) { cleanup = f })
			if cleanup != nil {
				cleanup()
			}
			if len(calls) != len(tc.want) {
				t.Fatalf("calls = %v, want %v", calls, tc.want)
			}
			for i := range calls {
				if calls[i] != tc.want[i] {
					t.Fatalf("calls = %v, want %v", calls, tc.want)
				}
			}
		})
	}
}
