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

var configFile string
var config wirelogdConfig
var configFromArgs wirelogdConfig
var version string
var showVersion bool

func init() {
	// Set default values
	config = wirelogdConfig{
		Debug:          false,
		LogDestination: "stdout",
		LogFormat:      "json",
		Refresh:        5,
		Timeout:        300,
	}

	// Define flags; they are parsed in main so that a test binary, which
	// shares this package, can register its own flags first.
	flag.StringVar(&configFile, "config", "", "path to JSON configuration file")
	flag.StringVar(&configFromArgs.LogDestination, "log-destination", "stdout", "logging destination, could be \"stdout\", \"syslog\" or a file path")
	flag.StringVar(&configFromArgs.LogFormat, "log-format", "json", "logging format, could be \"json\" or \"text\"")
	flag.BoolVar(&configFromArgs.Debug, "debug", false, "enable debug logging")
	flag.IntVar(&configFromArgs.Refresh, "refresh", 0, "refresh interval in seconds")
	flag.Int64Var(&configFromArgs.Timeout, "timeout", 0, "handshake suppression threshold in seconds")
	flag.BoolVar(&showVersion, "version", false, "show version")
}

func main() {
	// Parse the flags defined in init
	flag.Parse()

	// Fail closed on the netlink package's debug switch before any
	// WireGuard query can run (docs/audit-events.md, "NLDEBUG").
	if err := refuseNetlinkDebug(os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "wirelogd: "+err.Error())
		os.Exit(1)
	}

	// Read config file
	if configFile != "" {
		if data, errRead := os.ReadFile(configFile); errRead == nil {
			if errParse := json.Unmarshal(data, &config); errParse != nil {
				panic(fmt.Sprintf("cannot parse configuration file: %s", errParse.Error()))
			}
		} else {
			panic(fmt.Sprintf("cannot read configuration file: %s", errRead.Error()))
		}
	}

	// Apply config from flags
	if isFlagPassed("debug") {
		config.Debug = configFromArgs.Debug
	}
	if isFlagPassed("log-destination") {
		config.LogDestination = configFromArgs.LogDestination
	}
	if isFlagPassed("log-format") {
		config.LogFormat = configFromArgs.LogFormat
	}
	if isFlagPassed("refresh") {
		config.Refresh = configFromArgs.Refresh
	}
	if isFlagPassed("timeout") {
		config.Timeout = configFromArgs.Timeout
	}

	// Configure logging level
	logHandlerOptions := &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}
	if config.Debug {
		logHandlerOptions.Level = slog.LevelDebug
	}
	// Configure logging destination
	var logWriter io.Writer
	switch config.LogDestination {
	case "stdout":
		logWriter = os.Stdout
	case "syslog":
		syslogPriority := syslog.LOG_INFO
		if config.Debug {
			syslogPriority = syslog.LOG_DEBUG
		}
		if syslogWriter, syslogErr := syslog.New(syslogPriority, "wirelogd"); syslogErr == nil {
			logWriter = syslogWriter
		} else {
			panic(syslogErr.Error())
		}
	default:
		if logFile, logFileErr := os.OpenFile(config.LogDestination, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644); logFileErr == nil {
			logWriter = logFile
		} else {
			panic(logFileErr.Error())
		}
	}
	// Configure logging format
	var logHandler slog.Handler
	switch config.LogFormat {
	case "json":
		logHandler = slog.NewJSONHandler(logWriter, logHandlerOptions)
	case "text":
		logHandler = slog.NewTextHandler(logWriter, logHandlerOptions)
	default:
		panic("unsupported log format")
	}
	// Configure logger
	logger := slog.New(logHandler)
	slog.SetDefault(logger)

	// Catch shutdown signals; SIGPIPE is ignored so a broken output
	// pipe never kills the daemon and never competes with the stop
	// signals (notifyStopSignals).
	c := notifyStopSignals()
	go func() {
		for range c {
			slog.Info("stop wirelogd")
			os.Exit(0)
		}
	}()

	configJSON, _ := json.Marshal(config)
	slog.Debug("", slog.String("config", string(configJSON)))

	if showVersion {
		fmt.Printf("wirelogd version %s\n", version)
		os.Exit(0)
	}

	slog.Info("start wirelogd")

	// init handshake state; the suppression threshold is the configured
	// handshake timeout in seconds. Reject values whose nanosecond
	// conversion would overflow int64 in either direction and silently
	// flip the threshold.
	const maxTimeoutSeconds = int64(^uint64(0)>>1) / int64(time.Second)
	if config.Timeout > maxTimeoutSeconds || config.Timeout < -maxTimeoutSeconds {
		slog.Error("handshake suppression threshold out of range",
			slog.Int64("timeout_seconds", config.Timeout),
			slog.Int64("max_seconds", maxTimeoutSeconds))
		os.Exit(1)
	}
	handshakes := newHandshakeTracker(time.Duration(config.Timeout) * time.Second)

	// Audit records go to stdout as JSON Lines whatever the general
	// log destination and format are (docs/audit-events.md).
	audit := newEventWriter(os.Stdout)

	for {
		snapshot, err := queryPeerSnapshot()
		if err != nil {
			reportQueryFailure(handshakes, audit)
		} else {
			// The debug dump of the whole snapshot is only marshaled
			// when debug logging is enabled; it carries no key
			// material because the projection has no fields for it.
			// A marshal failure is impossible for this projection
			// (strings and times only) and the dump is best effort
			// anyway: the debug line is simply dropped.
			if logger.Enabled(context.TODO(), slog.LevelDebug) {
				peersJSON, _ := json.Marshal(snapshot.Peers)
				slog.Debug("", slog.String("peers", string(peersJSON)))
			}

			// One resumed record per recovery, before the snapshot's
			// own findings; the snapshot's events carry the gap
			// context.
			gap := handshakes.observationGapPending()
			events, diagnostics := handshakes.processSnapshot(snapshot)
			if gap {
				reportAuditWrite(os.Stderr, eventObservationResumed, audit.writeObservationResumed(snapshot.ObservedAt))
			}
			for _, diagnostic := range diagnostics {
				reportAuditWrite(os.Stderr, eventPeerHandshakeAnomaly, audit.writePeerHandshakeAnomaly(diagnostic))
			}
			for _, event := range events {
				reportAuditWrite(os.Stderr, eventPeerHandshakeObserved, audit.writeHandshakeEvent(event))
			}
		}

		// wait
		time.Sleep(time.Duration(config.Refresh) * time.Second)
	}
}

// netlinkDebugEnv is the debug switch of the mdlayher/netlink package
// underneath wgctrl. When it is set, that package logs raw kernel
// responses straight to standard error — and the kernel's WireGuard
// GET response can carry the interface private key and peer preshared
// keys — before wgctrl decodes them and before the snapshot projection
// can exclude key material. Nothing in wirelogd can intercept or
// filter that output, whatever -debug and the destination settings
// say (docs/audit-events.md, "NLDEBUG").
const netlinkDebugEnv = "NLDEBUG"

// refuseNetlinkDebug returns the startup error that fails closed when
// the netlink package's debug switch is set in the environment: raw
// Netlink responses would reach standard error ahead of every
// exclusion rule the daemon applies to its own output, so the daemon
// must not start. env is passed so tests can drive the check without
// touching the process environment.
func refuseNetlinkDebug(env func(string) string) error {
	if env(netlinkDebugEnv) != "" {
		return fmt.Errorf(
			"refusing to start: %s is set; the netlink package would write raw kernel responses, which can carry WireGuard key material, to standard error before the snapshot projection can exclude them — unset %s in the daemon environment to run wirelogd (see docs/audit-events.md, NLDEBUG)",
			netlinkDebugEnv, netlinkDebugEnv)
	}
	return nil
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
// retained, the tracker notes the observation gap, and retry handling
// is #24. The failure is classified, never serialized: wgctrl can
// quote a raw control response verbatim, so no output may carry the
// error text (docs/audit-events.md, "Field policy").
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
