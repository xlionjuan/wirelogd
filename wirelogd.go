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

	configJSON, _ := json.Marshal(config)
	slog.Debug("", slog.String("config", string(configJSON)))

	if showVersion {
		fmt.Printf("wirelogd version %s\n", version)
		os.Exit(0)
	}

	slog.Info("start wirelogd")

	// catch sigterm signal
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-c
		slog.Info("stop wirelogd")
		os.Exit(0)
	}()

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

	for {
		snapshot, err := queryPeerSnapshot(time.Now())
		if err != nil {
			// A failed query is reported as such and never feeds the
			// state model an empty snapshot masquerading as a valid
			// one. Peer state is retained and the observation gap is
			// recorded; retry handling is #24.
			slog.Error("WireGuard query failed", slog.Any("error", err))
			handshakes.noteQueryFailure()
		} else {
			peersJSON, _ := json.Marshal(snapshot.Peers)
			slog.Debug("", slog.String("peers", string(peersJSON)))

			events, diagnostics := handshakes.processSnapshot(snapshot)
			for _, diagnostic := range diagnostics {
				slog.Warn("",
					slog.String("interface", diagnostic.Interface),
					slog.String("public_key", diagnostic.PublicKey),
					slog.String("diagnostic", string(diagnostic.Kind)),
					slog.Time("handshake", diagnostic.Handshake),
					slog.Time("baseline", diagnostic.Baseline),
					slog.Time("observed_at", diagnostic.ObservedAt),
				)
			}
			for _, event := range events {
				slog.Info("",
					slog.String("interface", event.Interface),
					slog.String("public_key", event.PublicKey),
					slog.String("endpoint", event.Endpoint),
					slog.String("reason", string(event.Reason)),
					slog.Time("handshake_at", event.HandshakeAt),
					slog.Time("observed_at", event.ObservedAt),
					slog.Bool("after_observation_gap", event.AfterObservationGap),
				)
			}
		}

		// wait
		time.Sleep(time.Duration(config.Refresh) * time.Second)
	}
}
