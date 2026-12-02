//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestFIFOOpenHelper runs in a separate process because the startup guard exits
// the process. Its own goroutine stack identifies the actual blocking syscall;
// unlike /proc wchan, this remains observable when the process is not dumpable.
func TestFIFOOpenHelper(t *testing.T) {
	fifo := os.Getenv("WIRELOGD_FIFO_HELPER")
	if fifo == "" {
		return
	}
	if os.Getenv("WIRELOGD_FIFO_FAIL_HELPER") == "1" {
		_, _ = fmt.Fprintln(os.Stdout, "injected stdout")
		_, _ = fmt.Fprintln(os.Stderr, "injected stderr diagnostic")
		os.Exit(37)
	}
	if os.Getenv("WIRELOGD_FIFO_NODUMP") == "1" {
		if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, 4, 0, 0, 0, 0, 0); errno != 0 {
			t.Fatalf("PR_SET_DUMPABLE: %v", errno)
		}
	}
	go func() {
		buf := make([]byte, 1<<20)
		for {
			n := runtime.Stack(buf, true)
			for _, stack := range strings.Split(string(buf[:n]), "\n\n") {
				if strings.Contains(stack, "syscall.Syscall6") && strings.Contains(stack, "openLogger") {
					if _, err := fmt.Fprintln(os.Stdout, "blocked"); err != nil {
						os.Exit(2)
					}
					return
				}
			}
			runtime.Gosched()
		}
	}()
	os.Args = []string{"wirelogd", "-log-destination", fifo}
	main()
	t.Fatal("main unexpectedly returned")
}

func TestFIFOHelperFailureDiagnostics(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGuardStopsDuringFIFOOpenWithoutProcAccess$/dumpable=true/interrupt$")
	cmd.Env = append(os.Environ(), "WIRELOGD_FIFO_FAIL_HELPER=1", "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("diagnostic test timed out: %s", output)
	}
	if err == nil {
		t.Fatal("injected helper failure unexpectedly passed")
	}
	for _, want := range []string{"injected stdout", "injected stderr diagnostic", "exit status 37"} {
		if !strings.Contains(string(output), want) {
			t.Errorf("missing %q in diagnostic: %s", want, output)
		}
	}
}

func TestGuardStopsDuringFIFOOpenWithoutProcAccess(t *testing.T) {
	for _, dumpable := range []bool{true, false} {
		for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
			t.Run(fmt.Sprintf("dumpable=%t/%s", dumpable, sig), func(t *testing.T) {
				fifo := t.TempDir() + "/log"
				if err := syscall.Mkfifo(fifo, 0o600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(os.Args[0], "-test.run=^TestFIFOOpenHelper$")
				// Do not count the race runtime's artificial exit delay as guard latency.
				cmd.Env = append(os.Environ(), "WIRELOGD_FIFO_HELPER="+fifo, "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
				if !dumpable {
					cmd.Env = append(cmd.Env, "WIRELOGD_FIFO_NODUMP=1")
				}
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				// Own both pipe ends so Wait cannot close the reader while it is
				// still collecting the helper's readiness or failure output.
				stdout, writeEnd, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = stdout.Close() }()
				cmd.Stdout = writeEnd
				if err := cmd.Start(); err != nil {
					_ = writeEnd.Close()
					t.Fatal(err)
				}
				_ = writeEnd.Close()
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()
				completed := false
				t.Cleanup(func() {
					if !completed {
						_ = cmd.Process.Kill()
						select {
						case err := <-done:
							if err == nil {
								t.Error("unexpected successful exit during cleanup")
							}
						case <-time.After(2 * time.Second):
							t.Error("helper did not terminate during cleanup")
						}
					}
				})
				type readResult struct {
					line string
					err  error
				}
				reader := bufio.NewReader(stdout)
				ready := make(chan readResult, 1)
				go func() {
					line, err := reader.ReadString('\n')
					ready <- readResult{line: line, err: err}
				}()
				select {
				case result := <-ready:
					if result.line != "blocked\n" || result.err != nil {
						type remainder struct {
							data []byte
							err  error
						}
						remaining := make(chan remainder, 1)
						go func() {
							data, err := io.ReadAll(reader)
							remaining <- remainder{data: data, err: err}
						}()
						var exitErr error
						select {
						case exitErr = <-done:
							completed = true
						case <-time.After(2 * time.Second):
							_ = cmd.Process.Kill()
							select {
							case exitErr = <-done:
								completed = true
							case <-time.After(2 * time.Second):
								t.Fatal("helper did not terminate after invalid readiness")
							}
						}
						select {
						case rest := <-remaining:
							t.Fatalf("helper readiness = %q, read error = %v; remaining stdout = %q, read error = %v; exit = %v; stderr = %s", result.line, result.err, rest.data, rest.err, exitErr, stderr.String())
						case <-time.After(2 * time.Second):
							t.Fatalf("helper stdout did not close; exit = %v; stderr = %s", exitErr, stderr.String())
						}
					}
				case <-time.After(5 * time.Second):
					t.Fatal("helper did not reach FIFO open syscall")
				}
				if err := cmd.Process.Signal(sig); err != nil {
					t.Fatal(err)
				}
				select {
				case err := <-done:
					completed = true
					if err != nil {
						t.Fatalf("helper exit: %v; stderr: %s", err, stderr.String())
					}
				case <-time.After(2 * time.Second):
					t.Fatal("helper did not exit without a FIFO reader")
				}
			})
		}
	}
}
