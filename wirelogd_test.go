package main

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.uber.org/goleak"
)

// auditLines splits an audit stream into its JSON Lines records. Each
// line is decoded with the shared decodeAuditLine from events_test.go
// and asserted with the record helpers there.
func auditLines(t *testing.T, buf string) []string {
	t.Helper()
	trimmed := strings.TrimSuffix(buf, "\n")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

// TestMain fails the test run when any test leaves a goroutine behind.
// The startup signal watcher must be joined before polling begins, and every
// goroutine a test starts to drive the daemon must exit by the end of the run.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestLoadConfigFile(t *testing.T) {
	t.Parallel()

	t.Run("absent fields keep their defaults", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "wirelogd.json")
		if err := os.WriteFile(path, []byte(`{"refresh": 60}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfigFile(path)
		if err != nil {
			t.Fatalf("loadConfigFile: %v", err)
		}
		want := defaultConfig()
		want.Refresh = 60
		if diff := cmp.Diff(want, cfg); diff != "" {
			t.Errorf("loaded config mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("full file overrides every default", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "wirelogd.json")
		content := `{"debug": true, "log_destination": "syslog", "log_format": "text", "refresh": 30, "timeout": 600}`
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfigFile(path)
		if err != nil {
			t.Fatalf("loadConfigFile: %v", err)
		}
		want := wirelogdConfig{
			Debug:          true,
			LogDestination: "syslog",
			LogFormat:      "text",
			Refresh:        30,
			Timeout:        600,
		}
		if diff := cmp.Diff(want, cfg); diff != "" {
			t.Errorf("loaded config mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("unreadable file is a startup error", func(t *testing.T) {
		t.Parallel()
		_, err := loadConfigFile(filepath.Join(t.TempDir(), "missing.json"))
		if err == nil {
			t.Fatal("loadConfigFile accepted an unreadable file")
		}
		if !strings.Contains(err.Error(), "cannot read configuration file") {
			t.Errorf("error = %v, want it to name the configuration file", err)
		}
	})

	t.Run("invalid JSON is a startup error", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "wirelogd.json")
		if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := loadConfigFile(path)
		if err == nil {
			t.Fatal("loadConfigFile accepted invalid JSON")
		}
		if !strings.Contains(err.Error(), "cannot parse configuration file") {
			t.Errorf("error = %v, want it to name the configuration file", err)
		}
	})
}

func TestApplyFlagOverrides(t *testing.T) {
	t.Parallel()

	// The file layer sits on the defaults; only explicitly passed
	// flags replace it.
	fileCfg := wirelogdConfig{
		Debug:          true,
		LogDestination: "from-file.log",
		LogFormat:      "text",
		Refresh:        60,
		Timeout:        600,
	}
	flagCfg := wirelogdConfig{
		Debug:          false,
		LogDestination: "from-flag.log",
		LogFormat:      "json",
		Refresh:        10,
		Timeout:        30,
	}
	nothingPassed := func(string) bool { return false }
	everythingPassed := func(string) bool { return true }

	t.Run("no flags keep the file values", func(t *testing.T) {
		t.Parallel()
		got := applyFlagOverrides(fileCfg, flagCfg, nothingPassed)
		if diff := cmp.Diff(fileCfg, got); diff != "" {
			t.Errorf("overrides mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("explicit flags override the file", func(t *testing.T) {
		t.Parallel()
		got := applyFlagOverrides(fileCfg, flagCfg, everythingPassed)
		if diff := cmp.Diff(flagCfg, got); diff != "" {
			t.Errorf("overrides mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("each flag overrides independently", func(t *testing.T) {
		t.Parallel()
		onlyRefresh := func(name string) bool { return name == "refresh" }
		got := applyFlagOverrides(fileCfg, flagCfg, onlyRefresh)
		want := fileCfg
		want.Refresh = flagCfg.Refresh
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("overrides mismatch (-want +got):\n%s", diff)
		}
	})
}

func TestConfigDurations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		cfg       wirelogdConfig
		refresh   time.Duration
		threshold time.Duration
		err       bool
	}{
		{
			name:      "defaults",
			cfg:       defaultConfig(),
			refresh:   5 * time.Second,
			threshold: 300 * time.Second,
		},
		{
			name:      "minimum refresh",
			cfg:       wirelogdConfig{Refresh: minRefreshSeconds, Timeout: 300},
			refresh:   time.Second,
			threshold: 300 * time.Second,
		},
		{
			name:      "maximum magnitudes",
			cfg:       wirelogdConfig{Refresh: int(maxDurationSeconds), Timeout: maxDurationSeconds},
			refresh:   time.Duration(maxDurationSeconds) * time.Second,
			threshold: time.Duration(maxDurationSeconds) * time.Second,
		},
		{
			name:      "negative threshold within bounds",
			cfg:       wirelogdConfig{Refresh: 5, Timeout: -300},
			refresh:   5 * time.Second,
			threshold: -300 * time.Second,
		},
		{
			name: "zero refresh",
			cfg:  wirelogdConfig{Refresh: 0, Timeout: 300},
			err:  true,
		},
		{
			name: "negative refresh",
			cfg:  wirelogdConfig{Refresh: -5, Timeout: 300},
			err:  true,
		},
		{
			name: "overflowing refresh",
			cfg:  wirelogdConfig{Refresh: int(maxDurationSeconds + 1), Timeout: 300},
			err:  true,
		},
		{
			name: "overflowing threshold",
			cfg:  wirelogdConfig{Refresh: 5, Timeout: maxDurationSeconds + 1},
			err:  true,
		},
		{
			name: "underflowing threshold",
			cfg:  wirelogdConfig{Refresh: 5, Timeout: -maxDurationSeconds - 1},
			err:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			refresh, threshold, err := configDurations(tt.cfg)
			if tt.err {
				if err == nil {
					t.Fatalf("configDurations(%+v) = %v, %v, nil; want a startup error", tt.cfg, refresh, threshold)
				}
				return
			}
			if err != nil {
				t.Fatalf("configDurations(%+v): %v", tt.cfg, err)
			}
			if refresh != tt.refresh || threshold != tt.threshold {
				t.Errorf("configDurations(%+v) = %v, %v; want %v, %v",
					tt.cfg, refresh, threshold, tt.refresh, tt.threshold)
			}
		})
	}
}

func TestRunStartupVersionNeedsNoDestination(t *testing.T) {
	// Not parallel: it mutates the package version variable.
	dest := filepath.Join(t.TempDir(), "wirelogd.log")

	cfg := defaultConfig()
	cfg.LogDestination = dest

	oldVersion := version
	version = "vtest-runstartup"
	defer func() { version = oldVersion }()

	var stdout bytes.Buffer
	// The -version path needs neither a query nor a log destination; the
	// nil opener is never called, and the test asserts the destination
	// was never opened.
	if code := runStartup(cfg, true, &stdout, nil, nil, nil); code != 0 {
		t.Fatalf("runStartup(-version) exit code = %d, want 0", code)
	}
	if got, want := stdout.String(), "wirelogd version vtest-runstartup\n"; got != want {
		t.Errorf("-version output = %q, want %q", got, want)
	}
	// The version path must not touch the log destination: the file
	// was never created.
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("-version must not open the log destination; stat: %v", err)
	}
}

// closeRecorder records that Close was called on the Closer it wraps,
// so a test can observe the daemon closing the destination it opened.
type closeRecorder struct {
	io.Closer
	closed *atomic.Bool
}

func (c closeRecorder) Close() error {
	c.closed.Store(true)
	return c.Closer.Close()
}

func TestRunDaemonStopsOnSignalAndClosesDestination(t *testing.T) {
	// Not parallel: it replaces the default slog logger and drives a
	// real timer loop.
	dest := filepath.Join(t.TempDir(), "wirelogd.log")

	cfg := defaultConfig()
	cfg.LogDestination = dest
	cfg.Refresh = 4 // Longer than the shutdown assertion below.

	signals := make(chan os.Signal, 1)
	queried := make(chan struct{}, 16)
	query := func() (peerSnapshot, error) {
		// An empty successful snapshot: no audit record reaches
		// stdout during the test.
		queried <- struct{}{}
		return testSnapshot(testEpoch), nil
	}

	// Wrap the real opener so the daemon's close of the destination it
	// opened is observable from the test.
	var destClosed atomic.Bool
	openLog := func(cfg wirelogdConfig) (*slog.Logger, io.Closer, error) {
		logger, closer, err := openLogger(cfg)
		if err != nil {
			return nil, nil, err
		}
		return logger, closeRecorder{Closer: closer, closed: &destClosed}, nil
	}

	oldDefault := slog.Default()
	defer slog.SetDefault(oldDefault)

	exited := make(chan int, 1)
	go func() {
		exited <- runDaemon(cfg, signals, query, guardLogOpen(signals, openLog, func(int) {
			t.Error("startup guard exited after the destination was opened")
		}))
	}()

	select {
	case <-queried:
	case <-time.After(2 * time.Second):
		t.Fatal("runDaemon did not start its first query")
	}
	// Observe the daemon blocked inside the refresh wait, not merely the
	// query callback: a queued-before-wait signal is a different path.
	deadline := time.Now().Add(2 * time.Second)
	waiting := false
	buf := make([]byte, 1<<20)
	for time.Now().Before(deadline) {
		n := runtime.Stack(buf, true)
		for _, stack := range strings.Split(string(buf[:n]), "\n\n") {
			if (strings.Contains(stack, "[select]") || strings.Contains(stack, "[chan receive]")) &&
				strings.Contains(stack, ".waitForRefresh(") && strings.Contains(stack, ".runDaemon(") {
				waiting = true
				break
			}
		}
		if waiting {
			break
		}
		runtime.Gosched()
	}
	if !waiting {
		signals <- syscall.SIGTERM
		select {
		case <-exited:
		case <-time.After(6 * time.Second):
			t.Error("daemon did not terminate during cleanup")
		}
		t.Fatal("daemon did not enter refresh wait")
	}
	signals <- syscall.SIGTERM

	var code int
	select {
	case code = <-exited:
	case <-time.After(2 * time.Second):
		t.Error("runDaemon did not return within 2 seconds of SIGTERM")
		// Bound the join even if a regression prevents shutdown entirely.
		select {
		case code = <-exited:
		case <-time.After(6 * time.Second):
			t.Fatal("runDaemon did not terminate during cleanup")
		}
	}
	if code != 0 {
		t.Fatalf("runDaemon exit code = %d, want 0", code)
	}

	// The test's name promises the destination was closed: the daemon
	// must have closed it before returning, not merely exited.
	if !destClosed.Load() {
		t.Errorf("runDaemon returned without closing the log destination")
	}

	// The general log destination saw the startup and shutdown lines,
	// and orderly shutdown closed it after the last line.
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read log destination: %v", err)
	}
	log := string(data)
	if !strings.Contains(log, `"msg":"start wirelogd"`) {
		t.Errorf("log destination misses the start line: %q", log)
	}
	if !strings.Contains(log, `"msg":"stop wirelogd"`) {
		t.Errorf("log destination misses the stop line: %q", log)
	}
}

func TestRunDaemonSignalDuringQuery(t *testing.T) {
	// Not parallel: runDaemon replaces the global logger.
	previous := slog.Default()
	defer slog.SetDefault(previous)
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			cfg := defaultConfig()
			cfg.Refresh = 4
			signals := make(chan os.Signal, 1)
			entered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			var calls atomic.Int32
			query := func() (peerSnapshot, error) {
				if calls.Add(1) == 1 {
					close(entered)
					select {
					case <-release:
					case <-time.After(8 * time.Second):
						return peerSnapshot{}, errors.New("test query was not released")
					}
				}
				return testSnapshot(testEpoch), nil
			}
			open := func(wirelogdConfig) (*slog.Logger, io.Closer, error) {
				return slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil
			}
			done := make(chan int, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				done <- runDaemon(cfg, signals, query, guardLogOpen(signals, open, func(int) { t.Error("startup guard exited") }))
			}()
			defer func() {
				releaseOnce.Do(func() { close(release) })
				select {
				case signals <- sig:
				default:
				}
				select {
				case <-finished:
				case <-time.After(6 * time.Second):
					t.Error("daemon goroutine did not terminate during cleanup")
				}
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("first query did not start")
			}
			signals <- sig
			// Observe the entire bounded interval before releasing the query.
			select {
			case <-done:
				t.Fatal("daemon exited before the query was released")
			case <-time.After(100 * time.Millisecond):
			}
			releaseOnce.Do(func() { close(release) })
			select {
			case code := <-done:
				if code != 0 {
					t.Errorf("exit code = %d, want 0", code)
				}
			case <-time.After(2 * time.Second):
				t.Error("daemon did not stop promptly after query completion")
				select {
				case <-done:
				case <-time.After(6 * time.Second):
					t.Fatal("daemon did not terminate during cleanup")
				}
			}
			if got := calls.Load(); got != 1 {
				t.Errorf("query calls = %d, want 1", got)
			}
		})
	}
}

// TestRunDaemonQueuedSignalStopsBeforeFirstPoll pins the scheduling
// window a delivered stop signal could slip through: the signal is
// delivered — queued on the channel notifyStopSignals captured —
// while runDaemon is still opening the log destination, before the
// polling loop is running. A signal that early must stop scheduling
// before the first query: zero polls, not one more.
func TestRunDaemonQueuedSignalStopsBeforeFirstPoll(t *testing.T) {
	// Not parallel: it pins GOMAXPROCS and replaces the default slog
	// logger.
	prevDefault := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer slog.SetDefault(prevDefault)

	// One P makes the old scheduling window more likely to reproduce,
	// but does not prevent preemption. The injected opener itself queues
	// the signal before the loop starts, so the assertion does not rely
	// on goroutine scheduling.
	prevProcs := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(prevProcs) })

	for _, tt := range []struct {
		name   string
		signal os.Signal
	}{
		{name: "sigint", signal: os.Interrupt},
		{name: "sigterm", signal: syscall.SIGTERM},
	} {
		t.Run(tt.name, func(t *testing.T) {
			signals := make(chan os.Signal, 1)

			var calls int
			query := func() (peerSnapshot, error) {
				calls++
				return testSnapshot(testEpoch), nil
			}

			// The signal arrives while the destination is being
			// opened — queued on the signal channel before runDaemon
			// reaches the loop, exactly as a signal delivered during
			// a slow real open would be.
			openLog := func(cfg wirelogdConfig) (*slog.Logger, io.Closer, error) {
				signals <- tt.signal
				return slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil
			}

			if code := runDaemon(defaultConfig(), signals, query, openLog); code != 0 {
				t.Fatalf("runDaemon exit code = %d, want 0", code)
			}
			if calls != 0 {
				t.Errorf("polls after a queued stop signal = %d, want 0: a delivered signal must stop scheduling before the first query", calls)
			}
		})
	}
}

func TestGuardLogOpenHandoffPreservesStop(t *testing.T) {
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			t.Run("before handoff", func(t *testing.T) {
				signals := make(chan os.Signal, 1)
				exited := make(chan int, 1)
				open := func(wirelogdConfig) (*slog.Logger, io.Closer, error) {
					signals <- sig
					select {
					case code := <-exited:
						if code != 0 {
							t.Errorf("exit code = %d, want 0", code)
						}
					case <-time.After(2 * time.Second):
						t.Error("watcher did not exit before handoff")
					}
					return nil, nil, nil
				}
				guard := guardLogOpen(signals, open, func(code int) { exited <- code })
				if _, _, err := guard(defaultConfig()); err != nil {
					t.Fatal(err)
				}
				select {
				case got := <-signals:
					t.Errorf("unexpected retained signal: %v", got)
				default:
				}
			})
			t.Run("selected before handoff, handled after", func(t *testing.T) {
				signals := make(chan os.Signal, 1)
				selected := make(chan struct{})
				handoff := make(chan struct{})
				var exits atomic.Int32
				open := func(wirelogdConfig) (*slog.Logger, io.Closer, error) {
					signals <- sig
					select {
					case <-selected:
					case <-time.After(2 * time.Second):
						t.Error("watcher did not select signal before handoff")
					}
					return nil, nil, nil
				}
				guard := guardLogOpenWithHooks(signals, open, func(int) { exits.Add(1) },
					func() {
						close(selected)
						select {
						case <-handoff:
						case <-time.After(2 * time.Second):
							t.Error("handoff did not complete after signal selection")
						}
					}, func() { close(handoff) })
				if _, _, err := guard(defaultConfig()); err != nil {
					t.Fatal(err)
				}
				if got := exits.Load(); got != 0 {
					t.Errorf("exit calls = %d, want 0", got)
				}
				select {
				case got := <-signals:
					if got != sig {
						t.Errorf("signal = %v, want %v", got, sig)
					}
				default:
					t.Error("handoff lost the stop signal")
				}
				// A later signal also remains queued after the watcher joins.
				signals <- sig
				if got := <-signals; got != sig {
					t.Errorf("post-handoff signal = %v, want %v", got, sig)
				}
				if got := exits.Load(); got != 0 {
					t.Errorf("exit calls after handoff = %d, want 0", got)
				}
			})
		})
	}
}

func TestOpenLoggerRejectsUnknownFormatBeforeOpening(t *testing.T) {
	t.Parallel()
	dest := filepath.Join(t.TempDir(), "wirelogd.log")

	cfg := defaultConfig()
	cfg.LogFormat = "xml"
	cfg.LogDestination = dest

	if _, _, err := openLogger(cfg); err == nil {
		t.Fatal("openLogger accepted an unsupported log format")
	}
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an unsupported format must not open the destination; stat: %v", err)
	}
}

func TestOpenLoggerFileDestination(t *testing.T) {
	t.Parallel()
	dest := filepath.Join(t.TempDir(), "wirelogd.log")
	cfg := defaultConfig()
	cfg.LogDestination = dest

	logger, closer, err := openLogger(cfg)
	if err != nil {
		t.Fatalf("openLogger: %v", err)
	}
	if closer == nil {
		t.Fatal("a file destination must be closeable")
	}
	logger.Info("hello file destination")
	if err := closer.Close(); err != nil {
		t.Fatalf("close destination: %v", err)
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read destination: %v", err)
	}
	if !strings.Contains(string(data), `"msg":"hello file destination"`) {
		t.Errorf("log destination content = %q", string(data))
	}
}

func TestOpenLoggerStdoutNeedsNoClose(t *testing.T) {
	t.Parallel()
	_, closer, err := openLogger(defaultConfig())
	if err != nil {
		t.Fatalf("openLogger: %v", err)
	}
	if closer != nil {
		t.Errorf("stdout destination closer = %v, want nil", closer)
	}
}

func TestPollLoopRunsAtConfiguredCadence(t *testing.T) {
	// Not parallel: a real-timer scheduling test.
	const refresh = 100 * time.Millisecond
	const wantPolls = 4

	var auditBuf bytes.Buffer
	stop := make(chan struct{})

	var (
		calls       int
		starts      []time.Time
		inFlight    int
		maxInFlight int
	)
	query := func() (peerSnapshot, error) {
		calls++
		starts = append(starts, time.Now())
		inFlight++
		if inFlight > maxInFlight {
			maxInFlight = inFlight
		}
		// Hold the query open briefly: a loop that overlapped polls
		// would start the next query while this one is still in
		// flight.
		time.Sleep(2 * time.Millisecond)
		inFlight--
		if calls == wantPolls {
			// Stop scheduling from inside the poll: the loop must
			// finish this poll and not start another.
			close(stop)
		}
		return testSnapshot(testEpoch), nil
	}

	loop := &pollLoop{
		query:      query,
		handshakes: newHandshakeTracker(testThreshold),
		audit:      newEventWriter(&auditBuf),
		refresh:    refresh,
	}
	loop.run(stop, nil)

	if calls != wantPolls {
		t.Fatalf("polls run = %d, want exactly %d", calls, wantPolls)
	}
	if maxInFlight != 1 {
		t.Errorf("maximum queries in flight = %d, want 1: polls must not overlap", maxInFlight)
	}
	for i := 1; i < len(starts); i++ {
		gap := starts[i].Sub(starts[i-1])
		// The wait is one full timer after each poll, so a poll can
		// never start early; generous slop only on the upper bound,
		// where scheduler noise lands.
		if gap < refresh {
			t.Errorf("gap between poll %d and %d = %v, want at least %v", i-1, i, gap, refresh)
		}
		if limit := refresh + 10*time.Second; gap >= limit {
			t.Errorf("gap between poll %d and %d = %v, want less than %v", i-1, i, gap, limit)
		}
	}
}

func TestPollLoopDoesNotOverlapSlowQuery(t *testing.T) {
	const refresh = 50 * time.Millisecond
	var calls, inFlight atomic.Int32
	var overlapped atomic.Bool
	entered := make(chan struct{})
	second := make(chan struct{})
	release := make(chan struct{})
	stop := make(chan struct{})
	var releaseOnce, stopOnce sync.Once
	loop := &pollLoop{
		query: func() (peerSnapshot, error) {
			if inFlight.Add(1) > 1 {
				overlapped.Store(true)
			}
			defer inFlight.Add(-1)
			switch calls.Add(1) {
			case 1:
				close(entered)
				<-release
			case 2:
				close(second)
				stopOnce.Do(func() { close(stop) })
			}
			return testSnapshot(testEpoch), nil
		},
		handshakes: newHandshakeTracker(testThreshold),
		audit:      newEventWriter(io.Discard),
		refresh:    refresh,
	}
	done := make(chan struct{})
	go func() { loop.run(stop, nil); close(done) }()
	defer func() {
		releaseOnce.Do(func() { close(release) })
		stopOnce.Do(func() { close(stop) })
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("poll loop did not stop during cleanup")
		}
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first query did not start")
	}
	// Keep the first query in flight across several scheduling intervals.
	select {
	case <-second:
		t.Fatal("second query started before the first returned")
	case <-time.After(3 * refresh):
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case <-second:
	case <-time.After(2 * time.Second):
		t.Fatal("second query did not start after the first returned")
	}
	stopOnce.Do(func() { close(stop) })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("poll loop did not stop after the second query")
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("query calls = %d, want 2", got)
	}
	if got := inFlight.Load(); got != 0 {
		t.Errorf("queries still in flight = %d, want 0", got)
	}
	if overlapped.Load() {
		t.Error("queries overlapped")
	}
}

func TestPollLoopRetriesFailuresAndResumes(t *testing.T) {
	// Not parallel: a real-timer cadence test, and it mutates the
	// process's default slog logger. reportQueryFailure logs through
	// that global, and another test in this package leaves the log
	// package's output pointing at its blocking handler after
	// restoring an initial default — so pin a discard logger here
	// instead of depending on shuffle order: the failure path must be
	// exercisable whatever ran before.
	prevDefault := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer slog.SetDefault(prevDefault)

	const refresh = 100 * time.Millisecond

	var auditBuf bytes.Buffer
	stop := make(chan struct{})

	t0 := testEpoch
	qualifying := t0.Add(400 * time.Second)
	resumedAt := t0.Add(time.Hour)

	var (
		calls  int
		starts []time.Time
	)
	query := func() (peerSnapshot, error) {
		calls++
		starts = append(starts, time.Now())
		switch calls {
		case 1, 2:
			// Transient query errors before any successful
			// snapshot: no baseline exists yet.
			return peerSnapshot{}, errors.New("transient query failure")
		case 3:
			// The first success establishes the baseline — failures
			// before it must not turn it into events — and reports
			// the resumption.
			return testSnapshot(resumedAt, testObservation(ifaceMain, keyA, t0)), nil
		case 4:
			// The peer's unchanged handshake after the gap: known
			// state is retained and never replayed.
			return testSnapshot(resumedAt.Add(5*time.Second), testObservation(ifaceMain, keyA, t0)), nil
		default:
			// New handshake evidence after recovery, processed by
			// the normal rules. Stop the loop from inside this poll.
			close(stop)
			return testSnapshot(resumedAt.Add(10*time.Second), testObservation(ifaceMain, keyA, qualifying)), nil
		}
	}

	loop := &pollLoop{
		query:      query,
		handshakes: newHandshakeTracker(testThreshold),
		audit:      newEventWriter(&auditBuf),
		refresh:    refresh,
	}
	loop.run(stop, nil)

	if calls != 5 {
		t.Fatalf("poll attempts = %d, want 5", calls)
	}

	// Failed attempts are retried at the same bounded cadence: no
	// attempt starts before one full refresh interval has passed.
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap < refresh {
			t.Errorf("gap between attempt %d and %d = %v, want at least %v", i-1, i, gap, refresh)
		}
	}

	// The audit stream: two interruptions, one resumption, no events
	// from the baseline or the replayed handshake, then one
	// after-handshake-gap event — in that order.
	lines := auditLines(t, auditBuf.String())
	wantKinds := []string{
		eventObservationInterrupted,
		eventObservationInterrupted,
		eventObservationResumed,
		eventPeerHandshakeObserved,
	}
	if len(lines) != len(wantKinds) {
		t.Fatalf("audit records = %d, want %d: %q", len(lines), len(wantKinds), auditBuf.String())
	}
	for i, want := range wantKinds {
		record := decodeAuditLine(t, lines[i])
		assertStringField(t, record, "event", want)
	}

	// The interrupted records classify the failure and never quote it.
	for _, i := range []int{0, 1} {
		record := decodeAuditLine(t, lines[i])
		assertStringField(t, record, "error", auditErrorQueryFailed)
	}

	resumedRecord := decodeAuditLine(t, lines[2])
	assertUTCTimestamp(t, resumedRecord, "observed_at", resumedAt)

	// The event follows the normal rules: an after-handshake-gap event
	// with the recovery already consumed, so it carries no observation
	// gap of its own.
	event := decodeAuditLine(t, lines[3])
	assertRecordKeys(t, event,
		"schema_version", "event", "reason", "interface", "peer_public_key",
		"handshake_at", "observed_at", "endpoint_observed")
	assertNumberField(t, event, "schema_version", "1")
	assertStringField(t, event, "event", eventPeerHandshakeObserved)
	assertStringField(t, event, "reason", string(reasonAfterHandshakeGap))
	assertStringField(t, event, "interface", ifaceMain)
	assertStringField(t, event, "peer_public_key", keyA)
	assertStringField(t, event, "endpoint_observed", testEndpoint)
	assertUTCTimestamp(t, event, "handshake_at", qualifying)
	assertUTCTimestamp(t, event, "observed_at", resumedAt.Add(10*time.Second))
}

// TestPollLoopResumesWithExistingBaseline covers the recovery round a
// peer with an established baseline goes through: consecutive query
// failures retain its state, and the first successful snapshot after
// them both reports the resumption and classifies the peer's
// qualifying handshake against the retained baseline — an
// after-handshake-gap event carrying the observation-gap flag. A
// regression that resets the tracker from the polling wiring, or
// skips the recovery round's classification, breaks one of the two.
func TestPollLoopResumesWithExistingBaseline(t *testing.T) {
	// Not parallel: a real-timer cadence test, and it mutates the
	// process's default slog logger (see
	// TestPollLoopRetriesFailuresAndResumes for the reasoning).
	prevDefault := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer slog.SetDefault(prevDefault)

	const refresh = 100 * time.Millisecond

	var auditBuf bytes.Buffer
	stop := make(chan struct{})

	t0 := testEpoch
	// The peer's baseline handshake is t0; the qualifying handshake
	// after the failures lies 400 seconds past it, beyond the
	// 300-second suppression threshold.
	qualifying := t0.Add(400 * time.Second)
	resumedAt := t0.Add(time.Hour)

	var calls int
	query := func() (peerSnapshot, error) {
		calls++
		switch calls {
		case 1:
			// A successful snapshot before any failure: the peer's
			// baseline exists when the failures begin. The first
			// successful snapshot only establishes it and reports
			// nothing.
			return testSnapshot(t0, testObservation(ifaceMain, keyA, t0)), nil
		case 2, 3:
			// Consecutive failures with the baseline in place.
			return peerSnapshot{}, errors.New("transient query failure")
		default:
			// The first success after the failures is the recovery
			// round. Stop scheduling from inside this poll: the loop
			// must finish it and not start another.
			close(stop)
			return testSnapshot(resumedAt, testObservation(ifaceMain, keyA, qualifying)), nil
		}
	}

	loop := &pollLoop{
		query:      query,
		handshakes: newHandshakeTracker(testThreshold),
		audit:      newEventWriter(&auditBuf),
		refresh:    refresh,
	}
	loop.run(stop, nil)

	if calls != 4 {
		t.Fatalf("poll attempts = %d, want 4", calls)
	}

	// The audit stream: two interruptions, then the recovery round
	// reporting the resumption and the peer's qualifying handshake
	// from one snapshot — in that order.
	lines := auditLines(t, auditBuf.String())
	wantKinds := []string{
		eventObservationInterrupted,
		eventObservationInterrupted,
		eventObservationResumed,
		eventPeerHandshakeObserved,
	}
	if len(lines) != len(wantKinds) {
		t.Fatalf("audit records = %d, want %d: %q", len(lines), len(wantKinds), auditBuf.String())
	}
	for i, want := range wantKinds {
		record := decodeAuditLine(t, lines[i])
		assertStringField(t, record, "event", want)
	}

	// The interrupted records classify the failure and never quote it.
	for _, i := range []int{0, 1} {
		record := decodeAuditLine(t, lines[i])
		assertStringField(t, record, "error", auditErrorQueryFailed)
	}

	resumedRecord := decodeAuditLine(t, lines[2])
	assertUTCTimestamp(t, resumedRecord, "observed_at", resumedAt)

	// The recovery round's handshake follows the normal rules against
	// the retained baseline — an after-handshake-gap event — and the
	// failed queries in between put the observation-gap flag on it.
	event := decodeAuditLine(t, lines[3])
	assertRecordKeys(t, event,
		"schema_version", "event", "reason", "interface", "peer_public_key",
		"handshake_at", "observed_at", "endpoint_observed", "after_observation_gap")
	assertNumberField(t, event, "schema_version", "1")
	assertStringField(t, event, "event", eventPeerHandshakeObserved)
	assertStringField(t, event, "reason", string(reasonAfterHandshakeGap))
	assertStringField(t, event, "interface", ifaceMain)
	assertStringField(t, event, "peer_public_key", keyA)
	assertStringField(t, event, "endpoint_observed", testEndpoint)
	assertUTCTimestamp(t, event, "handshake_at", qualifying)
	assertUTCTimestamp(t, event, "observed_at", resumedAt)
	if got := event["after_observation_gap"]; got != true {
		t.Errorf("after_observation_gap = %#v, want true", got)
	}
}

func TestPollLoopShutdownWhileWaiting(t *testing.T) {
	// Not parallel: a real-timer shutdown test. The refresh interval
	// is far longer than the test: leaving the wait must come from the
	// stop signal, never from the timer.
	const refresh = 30 * time.Second

	var auditBuf bytes.Buffer
	stop := make(chan struct{})
	polled := make(chan struct{})
	var once sync.Once

	var calls int
	query := func() (peerSnapshot, error) {
		calls++
		once.Do(func() { close(polled) })
		return testSnapshot(testEpoch), nil
	}

	loop := &pollLoop{
		query:      query,
		handshakes: newHandshakeTracker(testThreshold),
		audit:      newEventWriter(&auditBuf),
		refresh:    refresh,
	}
	done := make(chan struct{})
	go func() {
		loop.run(stop, nil)
		close(done)
	}()

	<-polled
	close(stop)

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the loop did not leave its 30-second wait within 10 seconds of the stop signal")
	}

	// The completed poll was processed; no second poll was scheduled.
	if calls != 1 {
		t.Errorf("polls after the stop signal = %d, want 1", calls)
	}
}

func TestWaitForRefreshStopsOnSignal(t *testing.T) {
	const refresh = 30 * time.Second
	loop := &pollLoop{refresh: refresh}
	signals := make(chan os.Signal, 1)
	stop := make(chan struct{})
	done := make(chan bool, 1)
	go func() { done <- loop.waitForRefresh(stop, signals) }()
	signals <- syscall.SIGTERM
	select {
	case stopped := <-done:
		if !stopped {
			t.Error("signal did not stop the refresh wait")
		}
	case <-time.After(2 * time.Second):
		close(stop)
		<-done
		t.Fatal("signal did not interrupt the refresh wait within 2 seconds")
	}
}

func TestPollLoopShutdownWhileQueryInFlight(t *testing.T) {
	// Not parallel: a real-timer shutdown test.
	const refresh = 30 * time.Second

	// Prime the baseline outside the loop so the in-flight query can
	// return a qualifying handshake: its records must be written
	// before the loop exits.
	handshakes := newHandshakeTracker(testThreshold)
	t0 := testEpoch
	qualifying := t0.Add(400 * time.Second)
	resumedAt := t0.Add(time.Hour)
	if _, _, resumed := handshakes.processSnapshot(testSnapshot(t0, testObservation(ifaceMain, keyA, t0))); resumed {
		t.Fatal("test setup: the priming snapshot must not report resumption")
	}

	var auditBuf bytes.Buffer
	signals := make(chan os.Signal, 1)
	entered := make(chan struct{})
	release := make(chan struct{})
	queryDone := make(chan struct{})
	var once, releaseOnce, queryDoneOnce sync.Once

	var calls atomic.Int32
	query := func() (peerSnapshot, error) {
		calls.Add(1)
		once.Do(func() { close(entered) })
		<-release
		queryDoneOnce.Do(func() { close(queryDone) })
		return testSnapshot(resumedAt, testObservation(ifaceMain, keyA, qualifying)), nil
	}

	loop := &pollLoop{
		query:      query,
		handshakes: handshakes,
		audit:      newEventWriter(&auditBuf),
		refresh:    refresh,
	}
	done := make(chan struct{})
	go func() {
		loop.run(nil, signals)
		close(done)
	}()
	defer func() {
		releaseOnce.Do(func() { close(release) })
		select {
		case signals <- syscall.SIGTERM:
		default:
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("loop did not stop during cleanup")
		}
		select {
		case <-entered:
			select {
			case <-queryDone:
			case <-time.After(2 * time.Second):
				t.Error("query did not finish during cleanup")
			}
		default:
		}
	}()

	select {
	case <-entered:
	case <-done:
		t.Fatal("loop returned before the first query started")
	case <-time.After(2 * time.Second):
		t.Fatal("first query did not start")
	}
	// The signal arrives while the query is in flight.
	signals <- syscall.SIGTERM

	// The loop must not return before the in-flight query completed:
	// shutdown is orderly, not an abandonment.
	select {
	case <-done:
		t.Fatal("the loop returned while its query was still in flight")
	case <-time.After(100 * time.Millisecond):
	}

	releaseOnce.Do(func() { close(release) })

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the loop did not finish its in-flight poll within 10 seconds of releasing the query")
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("polls = %d, want 1", got)
	}

	// The in-flight poll's evidence was processed before exit.
	lines := auditLines(t, auditBuf.String())
	if len(lines) != 1 {
		t.Fatalf("audit records = %d, want 1: %q", len(lines), auditBuf.String())
	}
	event := decodeAuditLine(t, lines[0])
	assertRecordKeys(t, event,
		"schema_version", "event", "reason", "interface", "peer_public_key",
		"handshake_at", "observed_at", "endpoint_observed")
	assertNumberField(t, event, "schema_version", "1")
	assertStringField(t, event, "event", eventPeerHandshakeObserved)
	assertStringField(t, event, "reason", string(reasonAfterHandshakeGap))
	assertStringField(t, event, "interface", ifaceMain)
	assertStringField(t, event, "peer_public_key", keyA)
	assertStringField(t, event, "endpoint_observed", testEndpoint)
	assertUTCTimestamp(t, event, "handshake_at", qualifying)
	assertUTCTimestamp(t, event, "observed_at", resumedAt)
}

func TestPollLoopStopsBeforeFirstPoll(t *testing.T) {
	// Not parallel: shutdown-before-start scheduling.
	var auditBuf bytes.Buffer
	stop := make(chan struct{})
	close(stop)

	var calls int
	query := func() (peerSnapshot, error) {
		calls++
		return testSnapshot(testEpoch), nil
	}

	loop := &pollLoop{
		query:      query,
		handshakes: newHandshakeTracker(testThreshold),
		audit:      newEventWriter(&auditBuf),
		refresh:    time.Second,
	}
	loop.run(stop, nil)

	if calls != 0 {
		t.Errorf("polls = %d, want 0: an already-stopped loop must not schedule", calls)
	}
}
