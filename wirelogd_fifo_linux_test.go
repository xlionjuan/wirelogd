//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestVersionWithClosedStdoutPipe(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "wirelogd")
	if output, err := exec.Command("go", "build", "-mod=readonly", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v: %s", err, output)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-version")
	cmd.Stdout = writer
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("version with broken stdout: %v; stderr: %s", err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

func isPipeWriteWait(wchan string) bool {
	return wchan == "pipe_write" || wchan == "anon_pipe_write"
}

func TestPipeWriteWaitNames(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"pipe_write", true}, {"anon_pipe_write", true}, {"0", false}, {"futex_do_wait", false},
	} {
		if got := isPipeWriteWait(tc.name); got != tc.want {
			t.Errorf("isPipeWriteWait(%q) = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestVersionBlockedStdoutTerminatesOnSignal(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "wirelogd")
	if output, err := exec.Command("go", "build", "-mod=readonly", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v: %s", err, output)
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reader.Close(); _ = writer.Close() }()
			fd := int(writer.Fd())
			if err := syscall.SetNonblock(fd, true); err != nil {
				t.Fatal(err)
			}
			for {
				_, err := syscall.Write(fd, make([]byte, 4096))
				if err == syscall.EAGAIN {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := syscall.SetNonblock(int(writer.Fd()), false); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(binary, "-version")
			cmd.Stdout = writer
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			completed := false
			defer func() {
				if !completed {
					_ = cmd.Process.Kill()
					select {
					case err := <-done:
						if err == nil {
							t.Error("version command unexpectedly exited successfully during cleanup")
						}
					case <-time.After(2 * time.Second):
						t.Error("version command did not terminate during cleanup")
					}
				}
			}()
			deadline := time.Now().Add(5 * time.Second)
			blocked := false
			var observed []string
			for time.Now().Before(deadline) && !blocked {
				observed = nil
				paths, _ := filepath.Glob(filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "task", "*", "wchan"))
				for _, path := range paths {
					data, err := os.ReadFile(path)
					if err != nil {
						continue
					}
					wchan := strings.TrimSpace(string(data))
					if wchan != "" && wchan != "0" {
						observed = append(observed, wchan)
					}
					if isPipeWriteWait(wchan) {
						blocked = true
						break
					}
				}
				if !blocked {
					select {
					case err := <-done:
						completed = true
						t.Fatalf("version exited before blocked write was observed: %v", err)
					default:
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			if !blocked && len(observed) == 0 {
				// A zero wchan can also mean a running task. Use the raw
				// syscall as a fallback, or skip only if procfs denies it.
				paths, globErr := filepath.Glob(filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "task", "*", "syscall"))
				inaccessible := globErr == nil
				for _, path := range paths {
					data, err := os.ReadFile(path)
					if err != nil {
						if !os.IsPermission(err) && !os.IsNotExist(err) {
							inaccessible = false
						}
						continue
					}
					inaccessible = false
					fields := strings.Fields(string(data))
					if len(fields) >= 2 {
						number, numErr := strconv.ParseInt(fields[0], 0, 64)
						fd, fdErr := strconv.ParseUint(fields[1], 0, 64)
						if numErr == nil && fdErr == nil && number == syscall.SYS_WRITE && fd == 1 {
							blocked = true
							break
						}
					}
				}
				if !blocked && !inaccessible {
					observed = append(observed, "procfs syscall state accessible; no stdout write observed")
				}
			}
			if !blocked {
				// Reap before skipping: an already-exited child must fail, not
				// be mistaken for an unobservable blocked write.
				killErr := cmd.Process.Kill()
				select {
				case err := <-done:
					completed = true
					exitErr, ok := err.(*exec.ExitError)
					if !ok || killErr != nil {
						t.Fatalf("version exited before blocked write was observed: %v (kill: %v)", err, killErr)
					}
					status, ok := exitErr.Sys().(syscall.WaitStatus)
					if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
						t.Fatalf("version exited before blocked write was observed: %v", err)
					}
					if len(observed) != 0 {
						t.Fatalf("version did not reach pipe write; observed wchans: %q", observed)
					}
					t.Skip("cannot observe a blocked pipe write via procfs wchan or syscall")
				case <-time.After(2 * time.Second):
					t.Fatal("version did not terminate after cleanup kill")
				}
			}
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				completed = true
				exitErr, ok := err.(*exec.ExitError)
				if !ok {
					t.Fatalf("exit = %v, want termination by %v", err, sig)
				}
				status, ok := exitErr.Sys().(syscall.WaitStatus)
				if !ok || !status.Signaled() || status.Signal() != sig {
					t.Fatalf("exit = %v, want termination by %v", err, sig)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("version command did not stop while stdout was blocked")
			}
		})
	}
}

func TestCLIStopsDuringFIFOOpen(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "wirelogd")
	build := exec.Command("go", "build", "-mod=readonly", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v: %s", err, output)
	}

	for _, tt := range []struct {
		name string
		sig  os.Signal
	}{
		{name: "SIGINT", sig: os.Interrupt},
		{name: "SIGTERM", sig: syscall.SIGTERM},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fifo := filepath.Join(t.TempDir(), "log")
			if err := syscall.Mkfifo(fifo, 0o600); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			cmd := exec.Command(binary, "-debug", "-log-destination", fifo)
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			completed := false
			t.Cleanup(func() {
				if !completed {
					_ = cmd.Process.Kill()
					if err := <-done; err == nil {
						t.Error("unexpected successful exit during timeout cleanup")
					}
				}
			})

			deadline := time.Now().Add(5 * time.Second)
			blocked := false
			var observed []string
			var procErr error
			for time.Now().Before(deadline) {
				observed = nil
				paths, err := filepath.Glob(filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "task", "*", "wchan"))
				if err != nil {
					procErr = err
				}
				for _, path := range paths {
					data, err := os.ReadFile(path)
					if err != nil {
						procErr = err
						continue
					}
					wchan := strings.TrimSpace(string(data))
					observed = append(observed, wchan)
					if wchan == "wait_for_partner" {
						blocked = true
						break
					}
				}
				if blocked {
					break
				}
				select {
				case err := <-done:
					completed = true
					t.Fatalf("CLI exited before FIFO open was observed: %v; output: %s", err, output.String())
				default:
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !blocked {
				// A live process without a visible matching wchan is not proof
				// that open is unblocked: procfs can hide kernel symbols or
				// the kernel may use a different internal name. Do not send
				// the signal without a verified synchronization point.
				t.Skipf("cannot verify FIFO open: no wait_for_partner observed; last wchans=%q; procfs error=%v", observed, procErr)
			}
			if err := cmd.Process.Signal(tt.sig); err != nil {
				t.Fatalf("send signal: %v", err)
			}
			select {
			case err := <-done:
				completed = true
				if err != nil {
					t.Fatalf("CLI exit: %v; output: %s", err, output.String())
				}
			case <-time.After(2 * time.Second):
				t.Fatal("CLI did not exit without a FIFO reader")
			}
		})
	}
}
