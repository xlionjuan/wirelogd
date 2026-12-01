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
			for time.Now().Before(deadline) {
				paths, _ := filepath.Glob(filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "task", "*", "wchan"))
				for _, path := range paths {
					data, err := os.ReadFile(path)
					if err == nil && strings.TrimSpace(string(data)) == "wait_for_partner" {
						blocked = true
						break
					}
				}
				if blocked {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !blocked {
				t.Fatal("CLI did not block opening the FIFO")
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
