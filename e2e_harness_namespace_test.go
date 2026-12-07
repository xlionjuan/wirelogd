//go:build e2e

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

// e2eNamespaceProbe probes unprivileged user/network namespace creation
// the same way e2eSocketNamespaceProbe probes the regression's user/
// network/mount namespaces: true, nil — available; false, nil — a known
// environment limitation (missing binary or a permission-family
// failure); false, err — an unexpected failure the caller must FAIL.
func e2eNamespaceProbe(binary string) (bool, error) {
	path, err := exec.LookPath(binary)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("locate unshare: %w", err)
	}
	cmd := exec.Command(path, "--user", "--map-root-user", "--net", "true")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	message := strings.TrimSpace(string(out))
	if errors.As(err, &exitErr) && e2eKnownUnshareMessage(exitErr.ExitCode(), message) {
		return false, nil
	}
	return false, fmt.Errorf("user/network namespace probe failed: %w: %s", err, message)
}

// e2eProbeStubEnv writes one unshare stub under an executable temporary
// directory and returns a PATH placing it first.
func e2eProbeStubEnv(t *testing.T, script string) []string {
	t.Helper()
	stubDir := e2eExecutableTempDir(t)
	stub := filepath.Join(stubDir, "unshare")
	if err := os.WriteFile(stub, []byte("#!/bin/bash\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return []string{"PATH=" + stubDir + ":" + os.Getenv("PATH")}
}

// e2eRunProbeChild runs one probe-classification child scenario and
// asserts its outcome: script is the stub unshare body, wantFail pins
// FAIL with the "unexpected" wording, wantSkip pins an UNMET skip.
func e2eRunProbeChild(t *testing.T, script string, wantFail, wantSkip bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestE2ENamespaceHelperHandoff$", "-test.v")
	cmd.Env = append(os.Environ(),
		"E2E_TEST_HELPER_CHILD=probe",
		e2eProbeStubEnv(t, script)[0],
	)
	out, err := cmd.CombinedOutput()
	if wantFail {
		if err == nil || !strings.Contains(string(out), "unexpected") {
			t.Fatalf("an unexpected probe failure must FAIL, got %v:\n%s", err, out)
		}
		if strings.Contains(string(out), "UNMET PREREQUISITE") {
			t.Fatalf("an unexpected probe failure must not skip:\n%s", out)
		}
	}
	if wantSkip {
		if err != nil {
			t.Fatalf("a known probe failure must skip, got %v:\n%s", err, out)
		}
		if !strings.Contains(string(out), "UNMET PREREQUISITE") {
			t.Fatalf("a known probe failure must report UNMET PREREQUISITE:\n%s", out)
		}
	}
}

func TestE2ENamespaceHelperHandoff(t *testing.T) {
	if mode := os.Getenv("E2E_TEST_HELPER_CHILD"); mode != "" {
		if mode != "handoff" && mode != "probe" {
			t.Fatalf("unknown child mode %q", mode)
		}
		if mode == "handoff" {
			if err := e2eCheckNetnsFD(os.Getenv(e2eRunnerNetnsEnv)); err != nil {
				t.Fatalf("runner helper descriptor: %v", err)
			}
			return
		}
		// Probe classification against the stubbed unshare from PATH:
		// an unexpected failure fails the test, a known limitation
		// skips with UNMET — never the other way around.
		available, err := e2eNamespaceProbe("unshare")
		if err != nil {
			t.Fatalf("the namespace probe failed unexpectedly: %v", err)
		}
		if !available {
			e2eSkipUnmet(t, "unprivileged user/network namespaces unavailable: known environment limitation")
		}
		t.Log("stub probe: namespaces available")
		return
	}
	t.Run("an unexpected unshare failure fails the namespace probe", func(t *testing.T) {
		e2eRunProbeChild(t,
			"echo 'stub unshare: probe subcommand failed unexpectedly' >&2; exit 42",
			true, false)
	})
	t.Run("a known unshare limitation still skips UNMET", func(t *testing.T) {
		e2eRunProbeChild(t,
			"echo 'unshare: unshare failed: Operation not permitted' >&2; exit 1",
			false, true)
	})
	t.Run("handoff", func(t *testing.T) {
		available, err := e2eNamespaceProbe("unshare")
		if err != nil {
			t.Fatalf("the namespace probe failed unexpectedly: %v", err)
		}
		if !available {
			e2eSkipUnmet(t, "unprivileged user/network namespaces unavailable: known environment limitation")
		}
		cmd := exec.Command("unshare", "--user", "--map-root-user", "--net", "bash", "scripts/e2e/namespace-helper.sh", "/proc/thread-self/ns/net", os.Args[0], "-test.run=^TestE2ENamespaceHelperHandoff$")
		cmd.Env = append(os.Environ(), "E2E_TEST_HELPER_CHILD=handoff")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("namespace helper handoff: %v: %s", err, out)
		}
	})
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
	if mode := os.Getenv("E2E_TEST_DIFFERENT_NETNS_CHILD"); mode != "" {
		switch mode {
		case "identity":
			if err := e2eCheckNetnsFD("3"); err == nil || !strings.Contains(err.Error(), "does not match") {
				t.Fatalf("expected a namespace identity mismatch, got %v", err)
			}
		case "probe":
			// Probe classification against the stubbed unshare from
			// PATH: an unexpected failure fails the test.
			if _, err := e2eNamespaceProbe("unshare"); err != nil {
				t.Fatalf("the namespace probe failed unexpectedly: %v", err)
			}
		default:
			t.Fatalf("unknown child mode %q", mode)
		}
		return
	}
	available, err := e2eNamespaceProbe("unshare")
	if err != nil {
		t.Fatalf("the namespace probe failed unexpectedly: %v", err)
	}
	if !available {
		e2eSkipUnmet(t, "unprivileged user/network namespaces unavailable: known environment limitation")
	}
	t.Run("an unexpected unshare failure fails the namespace probe", func(t *testing.T) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestE2ENamespaceDifferentProcess$", "-test.v")
		cmd.Env = append(os.Environ(),
			"E2E_TEST_DIFFERENT_NETNS_CHILD=probe",
			e2eProbeStubEnv(t, "echo 'stub unshare: probe subcommand failed unexpectedly' >&2; exit 42")[0],
		)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "unexpected") {
			t.Fatalf("an unexpected probe failure must FAIL, got %v:\n%s", err, out)
		}
		if strings.Contains(string(out), "UNMET PREREQUISITE") {
			t.Fatalf("an unexpected probe failure must not skip:\n%s", out)
		}
	})
	netns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = netns.Close() }()
	cmd := exec.Command("unshare", "--user", "--map-root-user", "--net", os.Args[0], "-test.run=^TestE2ENamespaceDifferentProcess$")
	cmd.ExtraFiles = []*os.File{netns}
	cmd.Env = append(os.Environ(), "E2E_TEST_DIFFERENT_NETNS_CHILD=identity")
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
