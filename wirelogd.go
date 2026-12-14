// Wirelogd is a logging daemon for WireGuard.
//
// Since WireGuard itself does not log the state of its peers (and since it is
// UDP based so there is no concept of "connection state"), Wirelogd relies on
// the latest handshake to determine if a peer is active or inactive. While
// there is traffic the handshake is renewed roughly every 2 minutes. Based on
// this behavior, if no new handshake occurs within the configured timeout
// (default 300 seconds), Wirelogd marks the peer inactive.
package main

import (
	"context"
	"encoding/json"
	"errors"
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

const (
	// minRefreshSeconds avoids busy-spinning the polling loop.
	minRefreshSeconds = 1

	// maxDurationSeconds prevents int64 overflow when converting seconds to time.Duration.
	maxDurationSeconds = int64(^uint64(0)>>1) / int64(time.Second)

	netlinkDebugEnv = "NLDEBUG"
)

var (
	configFile     string
	configFromArgs wirelogdConfig
	version        string
	showVersion    bool
)

func init() {
	// Define flags; parsed in main so test binaries sharing package main can
	// register test flags first. Zero defaults for refresh/timeout keep omitted
	// flags from overriding config-file values.
	flag.StringVar(&configFile, "config", "", "path to JSON configuration file")
	flag.StringVar(&configFromArgs.LogDestination, "log-destination", "stdout", "logging destination, could be \"stdout\", \"syslog\" or a file path")
	flag.StringVar(&configFromArgs.LogFormat, "log-format", "json", "logging format, could be \"json\" or \"text\"")
	flag.BoolVar(&configFromArgs.Debug, "debug", false, "enable debug logging")
	flag.IntVar(&configFromArgs.Refresh, "refresh", 0, "refresh interval in seconds (default 5)")
	flag.Int64Var(&configFromArgs.Timeout, "timeout", 0, "wireguard handshake timeout in seconds (default 300)")
	flag.BoolVar(&showVersion, "version", false, "show version")
}

type daemonDeps struct {
	env     func(string) string
	query   func() (peerSnapshot, error)
	openLog logOpener
	out     io.Writer
	errOut  io.Writer
}

func main() {
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := runMain(ctx, showVersion, configFile, configFromArgs, isFlagPassed, daemonDeps{
		env:     os.Getenv,
		query:   queryPeerSnapshot,
		openLog: openLogger,
		out:     os.Stdout,
		errOut:  os.Stderr,
	})
	if err != nil {
		fatalStartup(err)
	}
}

func printVersion(w io.Writer) {
	_, _ = fmt.Fprintf(w, "wirelogd version %s\n", version)
}

func resolveConfig(configPath string, flagCfg wirelogdConfig, passed func(string) bool) (wirelogdConfig, error) {
	cfg := defaultConfig()
	if configPath != "" {
		fileCfg, err := loadConfigFile(configPath)
		if err != nil {
			return wirelogdConfig{}, err
		}
		cfg = fileCfg
	}
	return applyFlagOverrides(cfg, flagCfg, passed), nil
}

func runMain(
	ctx context.Context,
	versionOnly bool,
	configPath string,
	flagCfg wirelogdConfig,
	passed func(string) bool,
	deps daemonDeps,
) error {
	if versionOnly {
		printVersion(deps.out)
		return nil
	}

	cfg, err := resolveConfig(configPath, flagCfg, passed)
	if err != nil {
		return err
	}
	return runDaemon(ctx, cfg, deps.env, deps.query, deps.openLog, deps.errOut)
}

func fatalStartup(err error) {
	_, _ = fmt.Fprintf(os.Stderr, "wirelogd: %v\n", err)
	os.Exit(1)
}

func defaultConfig() wirelogdConfig {
	return wirelogdConfig{
		Debug:          false,
		LogDestination: "stdout",
		LogFormat:      "json",
		Refresh:        5,
		Timeout:        300,
	}
}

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

func configDurations(cfg wirelogdConfig) (refresh, timeout time.Duration, err error) {
	if int64(cfg.Refresh) < minRefreshSeconds || int64(cfg.Refresh) > maxDurationSeconds {
		return 0, 0, fmt.Errorf("refresh interval %d seconds is out of range (minimum %d, maximum %d)",
			cfg.Refresh, minRefreshSeconds, maxDurationSeconds)
	}
	if cfg.Timeout < 0 || cfg.Timeout > maxDurationSeconds {
		return 0, 0, fmt.Errorf("handshake timeout %d seconds is out of range (minimum 0, maximum %d)",
			cfg.Timeout, maxDurationSeconds)
	}
	return time.Duration(cfg.Refresh) * time.Second, time.Duration(cfg.Timeout) * time.Second, nil
}

// refuseNetlinkDebug fails closed when mdlayher/netlink's NLDEBUG environment
// variable is set, because it logs raw Netlink responses (including WireGuard
// private and preshared keys) directly to stderr before snapshot projection.
func refuseNetlinkDebug(env func(string) string) error {
	if env(netlinkDebugEnv) != "" {
		return fmt.Errorf("refusing to start with %s set: raw Netlink debug logs can expose WireGuard key material", netlinkDebugEnv)
	}
	return nil
}

type logOpener func(cfg wirelogdConfig) (*slog.Logger, io.Closer, error)

func openLogger(cfg wirelogdConfig) (*slog.Logger, io.Closer, error) {
	if cfg.LogFormat != "json" && cfg.LogFormat != "text" {
		return nil, nil, fmt.Errorf("unsupported log format %q", cfg.LogFormat)
	}
	if cfg.LogDestination == "" {
		return nil, nil, errors.New("log destination must not be empty")
	}

	var (
		logWriter io.Writer
		logClose  io.Closer
	)
	switch cfg.LogDestination {
	case "stdout":
		logWriter = os.Stdout
	case "syslog":
		syslogPriority := syslog.LOG_INFO
		if cfg.Debug {
			syslogPriority = syslog.LOG_DEBUG
		}
		w, err := syslog.New(syslogPriority, "wirelogd")
		if err != nil {
			return nil, nil, fmt.Errorf("open syslog: %w", err)
		}
		logWriter = w
		logClose = w
	default:
		f, err := os.OpenFile(cfg.LogDestination, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
		if err != nil {
			return nil, nil, fmt.Errorf("open log file %q: %w", cfg.LogDestination, err)
		}
		logWriter = f
		logClose = f
	}

	logger, err := buildLogger(cfg, logWriter)
	if err != nil {
		if logClose != nil {
			_ = logClose.Close()
		}
		return nil, nil, err
	}
	return logger, logClose, nil
}

func buildLogger(cfg wirelogdConfig, w io.Writer) (*slog.Logger, error) {
	level := slog.LevelInfo
	if cfg.Debug {
		level = slog.LevelDebug
	}

	opts := &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
				a.Value = slog.StringValue(a.Value.Time().UTC().Format(time.RFC3339))
			}
			return a
		},
	}

	var handler slog.Handler
	switch cfg.LogFormat {
	case "json":
		handler = slog.NewJSONHandler(w, opts)
	case "text":
		handler = slog.NewTextHandler(w, opts)
	default:
		return nil, fmt.Errorf("unsupported log format %q", cfg.LogFormat)
	}
	return slog.New(handler), nil
}

func logPeerEvent(logger *slog.Logger, ev peerEvent) {
	msg := "peer active"
	if ev.State == stateInactive {
		msg = "peer inactive"
	}

	attrs := make([]slog.Attr, 0, 7)
	attrs = append(attrs, slog.String("state", ev.State))
	if ev.Reason != "" {
		attrs = append(attrs, slog.String("reason", ev.Reason))
	}
	attrs = append(attrs,
		slog.String("interface", ev.Interface),
		slog.String("public_key", ev.PublicKey),
	)
	if ev.Endpoint != "" {
		attrs = append(attrs, slog.String("endpoint", ev.Endpoint))
	}
	if len(ev.AllowedIPs) > 0 {
		attrs = append(attrs, slog.Any("allowed_ips", ev.AllowedIPs))
	}
	if !ev.LastHandshake.IsZero() {
		attrs = append(attrs, slog.String("last_handshake", ev.LastHandshake.UTC().Format(time.RFC3339)))
	}

	logger.LogAttrs(context.Background(), slog.LevelInfo, msg, attrs...)
}

func runDaemon(
	ctx context.Context,
	cfg wirelogdConfig,
	env func(string) string,
	query func() (peerSnapshot, error),
	openLog logOpener,
	errOut io.Writer,
) error {
	refresh, timeout, err := configDurations(cfg)
	if err != nil {
		return err
	}
	if err := refuseNetlinkDebug(env); err != nil {
		return err
	}

	logger, logClose, err := openLog(cfg)
	if err != nil {
		return err
	}

	if logger.Enabled(context.Background(), slog.LevelDebug) {
		logger.Debug("wirelogd configuration", slog.Any("config", cfg))
	}
	logger.Info("start wirelogd")

	loop := &pollLoop{
		query:   query,
		tracker: newActivityTracker(timeout),
		logger:  logger,
		refresh: refresh,
	}
	loop.run(ctx)

	logger.Info("stop wirelogd")
	if logClose != nil {
		if err := logClose.Close(); err != nil {
			_, _ = fmt.Fprintf(errOut, "wirelogd: close log destination: %v\n", err)
		}
	}
	return nil
}

type pollLoop struct {
	query     func() (peerSnapshot, error)
	tracker   *activityTracker
	logger    *slog.Logger
	refresh   time.Duration
	inFailure bool
}

// run executes non-overlapping polls separated by refresh until ctx is cancelled.
// Note: wgctrl-go's Devices() does not accept a context, so an in-flight kernel
// query completes before run exits.
func (p *pollLoop) run(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		p.pollOnce()
		if p.waitForRefresh(ctx) {
			return
		}
	}
}

func (p *pollLoop) pollOnce() {
	snapshot, err := p.query()
	if err != nil {
		p.inFailure = true
		p.logger.Error("wireguard query failed", slog.Any("error", err))
		return
	}
	if p.inFailure {
		p.inFailure = false
		p.logger.Info("wireguard query recovered")
	}
	if p.logger.Enabled(context.Background(), slog.LevelDebug) {
		p.logger.Debug("wireguard snapshot", slog.Any("peers", snapshot.Peers))
	}
	for _, ev := range p.tracker.processSnapshot(snapshot) {
		logPeerEvent(p.logger, ev)
	}
}

func (p *pollLoop) waitForRefresh(ctx context.Context) bool {
	timer := time.NewTimer(p.refresh)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-timer.C:
		return false
	}
}
