//go:build e2e

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// e2eKnownUnshareMessage reports whether a failed unshare invocation is
// a known environment limitation: the process ran, exited 1 — the
// status every namespace-creation denial carries — and its C-locale
// message matches one of the permission-family patterns the kernel
// reports for namespace creation. Anything else (another exit code, a
// different diagnostic) is unexpected and must FAIL.
func e2eKnownUnshareMessage(exitCode int, message string) bool {
	if exitCode != 1 {
		return false
	}
	for _, suffix := range []string{
		": unshare failed: Operation not permitted",
		": unshare failed: Permission denied",
		": unshare failed: No space left on device",
		": write failed /proc/self/uid_map: Operation not permitted",
		": write failed /proc/self/uid_map: Permission denied",
		": write failed /proc/self/setgroups: Permission denied",
	} {
		if strings.HasSuffix(message, suffix) {
			return true
		}
	}
	return false
}

// e2eSocketNamespaceProbe distinguishes an unavailable prerequisite from an
// unexpected launcher failure. A successful probe is not the regression test.
func e2eSocketNamespaceProbe(binary string) (bool, error) {
	path, err := exec.LookPath(binary)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("locate unshare: %w", err)
	}
	cmd := exec.Command(path, "--user", "--map-root-user", "--net", "--mount", "--propagation", "unchanged", "true")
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
	return false, fmt.Errorf("user/network/mount namespace probe failed: %w: %s", err, message)
}

func TestE2ESocketNamespaceProbeClassification(t *testing.T) {
	for _, tc := range []struct {
		name, script         string
		available, wantError bool
	}{
		{"available", "exit 0", true, false},
		{"permission-denied", "echo 'unshare: unshare failed: Operation not permitted' >&2; exit 1", false, false},
		{"namespace-limit", "echo 'unshare: unshare failed: No space left on device' >&2; exit 1", false, false},
		{"uid-map-denied", "echo 'unshare: write failed /proc/self/uid_map: Operation not permitted' >&2; exit 1", false, false},
		{"unexpected-error", "echo 'unshare: unexpected helper failure' >&2; exit 1", false, true},
		{"wrong-exit-code", "echo 'unshare: unshare failed: Operation not permitted' >&2; exit 42", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The stub is executed directly, so it must live in a
			// directory that can execute binaries even with a noexec
			// caller TMPDIR.
			path := filepath.Join(e2eExecutableTempDir(t), "unshare")
			if err := os.WriteFile(path, []byte("#!/bin/sh\n"+tc.script+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			available, err := e2eSocketNamespaceProbe(path)
			if available != tc.available || (err != nil) != tc.wantError {
				t.Fatalf("available=%t err=%v, want available=%t error=%t", available, err, tc.available, tc.wantError)
			}
		})
	}
	t.Run("missing-unshare", func(t *testing.T) {
		available, err := e2eSocketNamespaceProbe(filepath.Join(t.TempDir(), "missing"))
		if available || err != nil {
			t.Fatalf("missing executable: available=%t err=%v", available, err)
		}
	})
}
