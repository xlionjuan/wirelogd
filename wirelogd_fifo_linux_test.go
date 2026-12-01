//go:build linux

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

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
