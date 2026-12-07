// Wirelogd is a logging daemon for WireGuard.
//
// Since WireGuard itself does not log the state of its peers (and since it is
// UDP based so, there no concept of "connection state"), Wirelogd relies on
// the latest handshake to audit peer activity. While there is traffic the
// handshake should be renewed every 2 minutes, so routine rekeys are
// suppressed: only the first observation of a valid handshake and a
// handshake that follows a gap longer than the configured suppression
// threshold (default 300 seconds) are reported as events.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"log/syslog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type wirelogdConfig struct {
	Debug          bool   `json:"debug"`
	LogDestination string `json:"log_destination"`
	LogFormat      string `json:"log_format"`
	Refresh        int    `json:"refresh"`
	Timeout        int64  `json:"timeout"`
}

const (
	// minRefreshSeconds is the smallest accepted polling interval in
	// seconds: a zero or negative value would spin the loop with no
	// bound, so it is a startup error instead.
	minRefreshSeconds = 1

	// maxDurationSeconds is the largest value, in seconds, any
	// configured duration may have: converting it to time.Duration
	// must not overflow int64, or the value would wrap and silently
	// flip the interval or the suppression threshold.
	maxDurationSeconds = int64(^uint64(0)>>1) / int64(time.Second)
)

var configFile string
var configFromArgs wirelogdConfig
var version string
var showVersion bool

func init() {
	// Define flags; they are parsed in main so that a test binary, which
	// shares this package, can register its own flags first. The refresh
	// and timeout usage strings name the built-in defaults in the flag
	// package's own format, because those values take effect through the
	// layering in main: a zero flag default keeps an omitted flag from
	// overriding the configuration file or the built-in default.
	flag.StringVar(&configFile, "config", "", "path to JSON configuration file")
	flag.StringVar(&configFromArgs.LogDestination, "log-destination", "stdout", "logging destination, could be \"stdout\", \"syslog\" or a file path")
	flag.StringVar(&configFromArgs.LogFormat, "log-format", "json", "logging format, could be \"json\" or \"text\"")
	flag.BoolVar(&configFromArgs.Debug, "debug", false, "enable debug logging")
	flag.IntVar(&configFromArgs.Refresh, "refresh", 0, "refresh interval in seconds (default 5s)")
	flag.Int64Var(&configFromArgs.Timeout, "timeout", 0, "handshake suppression threshold in seconds (default 300s)")
	flag.BoolVar(&showVersion, "version", false, "show version")
}

func main() {
	// Parse the flags defined in init. Flag errors, including -h, are
	// reported by the flag package itself; nothing below runs for them.
	flag.Parse()

	cfg := defaultConfig()
	if configFile != "" {
		fileCfg, err := loadConfigFile(configFile)
		if err != nil {
			startupFailure(err)
		}
		cfg = fileCfg
	}
	// Explicit flags win over the configuration file, which wins over
	// the built-in defaults: defaults, then file, then flags.
	cfg = applyFlagOverrides(cfg, configFromArgs, isFlagPassed)

	// Version output must retain the default stop-signal disposition even
	// when stdout blocks; only the daemon consumes notified stop signals.
	if showVersion {
		// Preserve best-effort output on a broken pipe without intercepting
		// SIGINT or SIGTERM while a live pipe is blocked.
		signal.Ignore(syscall.SIGPIPE)
		os.Exit(runStartup(cfg, true, os.Stdout, nil, nil, nil))
	}
	signals := notifyStopSignals()
	os.Exit(runStartup(cfg, showVersion, os.Stdout, signals, queryPeerSnapshot, guardLogOpen(signals, openLogger, os.Exit)))
}

// defaultConfig returns the built-in configuration every layering step
// starts from: a 5-second polling interval, a 300-second suppression
// threshold, JSON logging to stdout.
func defaultConfig() wirelogdConfig {
	return wirelogdConfig{
		Debug:          false,
		LogDestination: "stdout",
		LogFormat:      "json",
		Refresh:        5,
		Timeout:        300,
	}
}

// loadConfigFile reads path and unmarshals it onto a fresh default
// configuration, so fields absent from the file keep their defaults
// and the file only overrides what it actually mentions. An unreadable
// file or invalid JSON is a startup error.
func loadConfigFile(path string) (wirelogdConfig, error) {
	cfg := defaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("cannot read configuration file: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("cannot parse configuration file: %w", err)
	}
	return cfg, nil
}

// applyFlagOverrides layers the explicitly passed command-line flags
// over cfg: a flag that was not passed leaves the value beneath it,
// from the configuration file or the built-in default, in place.
func applyFlagOverrides(cfg, flags wirelogdConfig, passed func(string) bool) wirelogdConfig {
	if passed("debug") {
		cfg.Debug = flags.Debug
	}
	if passed("log-destination") {
		cfg.LogDestination = flags.LogDestination
	}
	if passed("log-format") {
		cfg.LogFormat = flags.LogFormat
	}
	if passed("refresh") {
		cfg.Refresh = flags.Refresh
	}
	if passed("timeout") {
		cfg.Timeout = flags.Timeout
	}
	return cfg
}

// configDurations validates the configured polling interval and
// suppression threshold and returns them as durations. Both values are
// bounded above so their nanosecond conversion cannot overflow int64
// and silently flip the configured duration; the polling interval must
// also be at least one second, because a smaller value would spin the
// loop with no bound, and the suppression threshold must not be
// negative, because any gap would exceed a negative threshold and
// suppress nothing.
func configDurations(cfg wirelogdConfig) (refresh, threshold time.Duration, err error) {
	if int64(cfg.Refresh) < minRefreshSeconds || int64(cfg.Refresh) > maxDurationSeconds {
		return 0, 0, fmt.Errorf("refresh interval %d seconds is out of range (minimum %d, maximum %d)",
			cfg.Refresh, minRefreshSeconds, maxDurationSeconds)
	}
	if cfg.Timeout < 0 || cfg.Timeout > maxDurationSeconds {
		return 0, 0, fmt.Errorf("handshake suppression threshold %d seconds is out of range (minimum 0, maximum %d)",
			cfg.Timeout, maxDurationSeconds)
	}
	return time.Duration(cfg.Refresh) * time.Second, time.Duration(cfg.Timeout) * time.Second, nil
}

// printVersion writes the version line to w. It is the whole -version
// startup path: no WireGuard query, no log destination, no signal
// handling. The write's error is deliberately discarded, matching the
// previous fmt.Printf behavior: -version is best effort on whatever
// standard output it was given.
func printVersion(w io.Writer) {
	_, _ = fmt.Fprintf(w, "wirelogd version %s\n", version)
}

// startupFailure reports a startup error on standard error and
// terminates the process with a failure exit code. Standard error is
// used directly, never the configured log destination: the destination
// may be the very thing that failed to open, and the report must
// survive it.
func startupFailure(err error) {
	fmt.Fprintf(os.Stderr, "wirelogd: %v\n", err)
	os.Exit(1)
}

// runStartup selects the startup path. The version line is the whole
// -version path — it runs before any log destination is opened and
// needs no WireGuard query, so help and version work without WireGuard
// query permissions; the flag package handles -h the same way, before
// anything here runs. The daemon path configures logging and polls
// until a stop signal arrives, opening the log destination through
// openLog.
func runStartup(cfg wirelogdConfig, showVersion bool, stdout io.Writer, signals <-chan os.Signal, query func() (peerSnapshot, error), openLog logOpener) int {
	if showVersion {
		printVersion(stdout)
		return 0
	}
	return runDaemon(cfg, signals, query, openLog)
}

// runDaemon validates the merged configuration, opens the general log
// destination through openLog and drives the polling loop until a stop
// signal arrives. It returns the process exit code; an orderly
// shutdown writes the stop line and closes the log destination after
// the loop's last record.
func runDaemon(cfg wirelogdConfig, signals <-chan os.Signal, query func() (peerSnapshot, error), openLog logOpener) int {
	refresh, threshold, err := configDurations(cfg)
	if err != nil {
		startupFailure(err)
	}

	logger, logClose, err := openLog(cfg)
	if err != nil {
		startupFailure(err)
	}
	slog.SetDefault(logger)

	configJSON, _ := json.Marshal(cfg)
	slog.Debug("", slog.String("config", string(configJSON)))
	slog.Info("start wirelogd")

	handshakes := newHandshakeTracker(threshold)
	// Audit records go to stdout as JSON Lines whatever the general
	// log destination and format are (docs/audit-events.md).
	audit := newEventWriter(os.Stdout)

	// The debug dump of a whole snapshot is only marshaled when debug
	// logging is enabled; it carries no key material because the
	// projection has no fields for it.
	debugSnapshot := func(snapshot peerSnapshot) {
		if !logger.Enabled(context.TODO(), slog.LevelDebug) {
			return
		}
		peersJSON, marshalErr := json.Marshal(snapshot.Peers)
		if marshalErr != nil {
			slog.Warn("marshal peer snapshot for debug output", slog.Any("error", marshalErr))
			return
		}
		slog.Debug("", slog.String("peers", string(peersJSON)))
	}

	loop := &pollLoop{
		query:         query,
		handshakes:    handshakes,
		audit:         audit,
		debugSnapshot: debugSnapshot,
		refresh:       refresh,
	}
	// The loop observes the stop signals directly. The startup guard
	// has joined before this point, and returns any signal it consumed
	// after the log destination was handed off to the same channel.
	// Thus a queued signal stops scheduling before the first query.
	// Production has no separate stop channel; only tests drive one.
	loop.run(nil, signals)

	slog.Info("stop wirelogd")
	// Orderly cleanup: the stop line above is written before the
	// destination is closed, so it reaches the log it names.
	if logClose != nil {
		if err := logClose.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "wirelogd: close log destination: %v\n", err)
		}
	}
	return 0
}

// logOpener opens the general log destination for the daemon path.
// main wraps openLogger with the startup signal guard; passing a different
// opener also lets tests observe the destination's close.
type logOpener func(cfg wirelogdConfig) (*slog.Logger, io.Closer, error)

// guardLogOpen permits a stop to terminate the process while the destination
// is still opening. Open is deliberately unchanged: in particular, FIFO and
// device opens retain their blocking semantics. Before returning the opened
// resource to runDaemon, the opener commits the handoff under mu and joins
// the watcher; after that point only the normal ordered shutdown can run.
// A signal selected after the handoff is returned to the signal queue before
// the watcher exits. If another signal already filled the queue, that signal
// is sufficient to stop scheduling. Before the handoff no daemon records
// have been written; process exit lets the OS close any acquired descriptors.
func guardLogOpen(signals chan os.Signal, open logOpener, exit func(int)) logOpener {
	return guardLogOpenWithHooks(signals, open, exit, nil, nil)
}

// guardLogOpenWithHooks exposes synchronization points for testing the handoff.
func guardLogOpenWithHooks(signals chan os.Signal, open logOpener, exit func(int), selected, handoff func()) logOpener {
	return func(cfg wirelogdConfig) (*slog.Logger, io.Closer, error) {
		var mu sync.Mutex
		handedOff := false
		finished := make(chan struct{})
		joined := make(chan struct{})
		go func() {
			defer close(joined)
			select {
			case sig := <-signals:
				if selected != nil {
					selected()
				}
				mu.Lock()
				if !handedOff {
					exit(0)
					mu.Unlock()
					return
				}
				mu.Unlock()
				select {
				case signals <- sig:
				default:
				}
			case <-finished:
			}
		}()

		logger, closer, err := open(cfg)
		mu.Lock()
		handedOff = true
		mu.Unlock()
		if handoff != nil {
			handoff()
		}
		close(finished)
		<-joined
		return logger, closer, err
	}
}

// openLogger validates the general log configuration and opens its
// destination. The log format is validated before anything is opened,
// so an unsupported format never creates a file or connects to
// syslog. The returned closer is nil when the destination needs no
// closing.
func openLogger(cfg wirelogdConfig) (*slog.Logger, io.Closer, error) {
	if cfg.LogFormat != "json" && cfg.LogFormat != "text" {
		return nil, nil, fmt.Errorf("unsupported log format %q", cfg.LogFormat)
	}

	logHandlerOptions := &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}
	if cfg.Debug {
		logHandlerOptions.Level = slog.LevelDebug
	}

	var logWriter io.Writer
	var logClose io.Closer
	switch cfg.LogDestination {
	case "stdout":
		logWriter = os.Stdout
	case "syslog":
		syslogPriority := syslog.LOG_INFO
		if cfg.Debug {
			syslogPriority = syslog.LOG_DEBUG
		}
		syslogWriter, syslogErr := syslog.New(syslogPriority, "wirelogd")
		if syslogErr != nil {
			return nil, nil, fmt.Errorf("cannot connect to syslog: %w", syslogErr)
		}
		logWriter, logClose = syslogWriter, syslogWriter
	default:
		logFile, logFileErr := os.OpenFile(cfg.LogDestination, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if logFileErr != nil {
			return nil, nil, fmt.Errorf("cannot open log destination %q: %w", cfg.LogDestination, logFileErr)
		}
		logWriter, logClose = logFile, logFile
	}

	var logHandler slog.Handler
	if cfg.LogFormat == "json" {
		logHandler = slog.NewJSONHandler(logWriter, logHandlerOptions)
	} else {
		logHandler = slog.NewTextHandler(logWriter, logHandlerOptions)
	}
	return slog.New(logHandler), logClose, nil
}

// pollLoop wires the snapshot reader, the state model and the audit
// writer into the daemon's main loop: query one snapshot, process it,
// report what it produced, wait one refresh interval, repeat. Its
// fields are the seams the tests drive; production wires
// queryPeerSnapshot, the real tracker, the stdout audit writer and the
// debug dump of runDaemon.
type pollLoop struct {
	// query reads one snapshot. It receives no context and cannot be
	// cancelled: wgctrl-go's client takes none (see queryPeerSnapshot),
	// so a stop signal waits for an in-flight query to return instead
	// of abandoning it — the loop finishes that poll, writes its
	// records and exits. A genuinely stuck kernel dump would delay
	// shutdown until it returns; that is the accepted first-release
	// limit.
	query func() (peerSnapshot, error)
	// handshakes is the state model; audit writes the audit records.
	handshakes *handshakeTracker
	audit      *eventWriter
	// debugSnapshot dumps the peers of a successful snapshot when
	// debug logging is enabled; nil disables the dump.
	debugSnapshot func(peerSnapshot)
	// refresh is the polling interval. It bounds both routine polling
	// and the retry cadence of failed queries: every attempt, success
	// or failure, is followed by one full wait, so failures are
	// retried at a bounded cadence and never spin.
	refresh time.Duration
}

// run polls until a stop request is observed: stop closed, or one stop
// signal arriving on signals. Polls never overlap: the next query
// starts only after the previous one returned and its records were
// written. A stop request stops scheduling — no further poll is
// started, and the one already in flight still completes.
func (p *pollLoop) run(stop <-chan struct{}, signals <-chan os.Signal) {
	for {
		select {
		case <-stop:
			return
		case <-signals:
			return
		default:
		}
		p.pollOnce()
		if p.waitForRefresh(stop, signals) {
			return
		}
	}
}

// waitForRefresh waits one refresh interval and reports whether a stop
// request — stop closed, or a stop signal on signals — was observed
// while waiting: the wait is the part of scheduling a stop request can
// always interrupt, so a signal that arrived during a poll is honored
// before the next one is scheduled.
func (p *pollLoop) waitForRefresh(stop <-chan struct{}, signals <-chan os.Signal) (stopped bool) {
	timer := time.NewTimer(p.refresh)
	defer timer.Stop()
	select {
	case <-stop:
		return true
	case <-signals:
		return true
	case <-timer.C:
		return false
	}
}

// pollOnce reads one snapshot and reports the outcome on every output
// channel. A failed query is reported as an interruption — never as
// an empty snapshot — and peer state is retained. A successful
// snapshot's records are written in a fixed order: the resumption
// first, then anomalies, then handshake events.
func (p *pollLoop) pollOnce() {
	snapshot, err := p.query()
	if err != nil {
		reportQueryFailure(p.handshakes, p.audit)
		return
	}
	if p.debugSnapshot != nil {
		p.debugSnapshot(snapshot)
	}

	// One resumed record per recovery, before the snapshot's own
	// findings; the snapshot's events carry the gap context.
	events, diagnostics, resumed := p.handshakes.processSnapshot(snapshot)
	if resumed {
		reportAuditWrite(os.Stderr, eventObservationResumed, p.audit.writeObservationResumed(snapshot.ObservedAt))
	}
	for _, diagnostic := range diagnostics {
		reportAuditWrite(os.Stderr, eventPeerHandshakeAnomaly, p.audit.writePeerHandshakeAnomaly(diagnostic))
	}
	for _, event := range events {
		reportAuditWrite(os.Stderr, eventPeerHandshakeObserved, p.audit.writeHandshakeEvent(event))
	}
}

// notifyStopSignals installs the daemon's stop-signal handling and
// returns the channel its stop signals arrive on: os.Interrupt and
// SIGTERM, nothing else. SIGPIPE is ignored first, so a write to
// stdout or stderr that hits EPIPE returns the error to the writer —
// reported like any write error — instead of the Go runtime's
// default SIGPIPE death for writes to fd 1 and 2. Ignoring SIGPIPE
// before installing the stop notifications also keeps their one-slot
// channel free of the kernel's duplicate EPIPE notices: with SIGPIPE
// notified instead, a queued EPIPE notice could crowd out the SIGTERM
// that stops the daemon.
func notifyStopSignals() chan os.Signal {
	signal.Ignore(syscall.SIGPIPE)
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	return c
}

// reportQueryFailure reports one failed WireGuard query on every
// output channel. It must be called as soon as the query returns its
// error, with nothing in between: observed_at is defined as when the
// failure was observed (docs/audit-events.md), so the moment is
// sampled first — before the general log write, which a stalled log
// destination could otherwise bake into the record's timestamp.
//
// The failed query is reported as such and never feeds the state
// model an empty snapshot masquerading as a valid one: peer state is
// retained, the tracker notes the observation gap, and the polling
// loop retries at its bounded cadence. The failure is classified,
// never serialized: a wgctrl
// error chain can quote a raw control response verbatim, and
// deployments forward and index the general log too, so no output
// may carry the error text.
func reportQueryFailure(handshakes *handshakeTracker, audit *eventWriter) {
	observedAt := time.Now()
	slog.Error("WireGuard query failed", slog.String("error", auditErrorQueryFailed))
	handshakes.noteQueryFailure()
	reportAuditWrite(os.Stderr, eventObservationInterrupted, audit.writeObservationInterrupted(observedAt))
}

// reportAuditWrite surfaces one failed audit write as a single
// greppable line naming the record kind and the error. The polling
// loop passes os.Stderr: the report must not go through the slog
// handler, because the configured -log-destination may be the very
// stdout the audit write just failed on, and slog does not return
// handler write errors — a handler-based report could vanish
// silently. Standard error is plain-text diagnostics, never audit
// records. The report is best effort: if stderr is broken as well
// the error is dropped — SIGPIPE is ignored, so this write cannot
// kill the daemon either — and monitoring continues either way.
func reportAuditWrite(w io.Writer, record string, err error) {
	if err != nil {
		// Best effort and deliberately unchecked: if stderr is
		// broken as well, there is nowhere left to report.
		_, _ = fmt.Fprintf(w, "wirelogd: failed to write %s record: %v\n", record, err)
	}
}
