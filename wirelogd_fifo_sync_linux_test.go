//go:build linux

package main

import (
	"bufio"
	"bytes"
	"fmt"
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

func TestGuardStopsDuringFIFOOpenWithoutProcAccess(t *testing.T) {
	for _, dumpable := range []bool{true, false} {
		for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
			t.Run(fmt.Sprintf("dumpable=%t/%s", dumpable, sig), func(t *testing.T) {
				fifo := t.TempDir() + "/log"
				if err := syscall.Mkfifo(fifo, 0o600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(os.Args[0], "-test.run=^TestFIFOOpenHelper$")
				cmd.Env = append(os.Environ(), "WIRELOGD_FIFO_HELPER="+fifo)
				if !dumpable {
					cmd.Env = append(cmd.Env, "WIRELOGD_FIFO_NODUMP=1")
				}
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				stdout, err := cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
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
							t.Error("unexpected successful exit during cleanup")
						}
					}
				})
				ready := make(chan string, 1)
				go func() {
					line, _ := bufio.NewReader(stdout).ReadString('\n')
					ready <- line
				}()
				select {
				case line := <-ready:
					if line != "blocked\n" {
						t.Fatalf("helper readiness = %q", line)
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
