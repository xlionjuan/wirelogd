package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type spyCloser struct{ closed atomic.Bool }

func (s *spyCloser) Close() error { s.closed.Store(true); return nil }

func decodeJSONLogs(t *testing.T, data string) []map[string]any {
	t.Helper()
	var records []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal %q: %v", line, err)
		}
		records = append(records, rec)
	}
	return records
}

func logMessages(t *testing.T, data string) []string {
	t.Helper()
	var msgs []string
	for _, rec := range decodeJSONLogs(t, data) {
		msg, _ := rec["msg"].(string)
		msgs = append(msgs, msg)
	}
	return msgs
}

func TestConfigPrecedence(t *testing.T) {
	t.Parallel()
	noFlags := func(string) bool { return false }

	got, err := resolveConfig("", wirelogdConfig{}, noFlags)
	if err != nil {
		t.Fatalf("default resolveConfig: %v", err)
	}
	if diff := cmp.Diff(defaultConfig(), got); diff != "" {
		t.Fatalf("defaults mismatch (-want +got):\n%s", diff)
	}

	cfgPath := filepath.Join(t.TempDir(), "wirelogd.json")
	if err := os.WriteFile(cfgPath, []byte(`{"debug":true,"log_destination":"/var/log/wg.log","refresh":15}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	got, err = resolveConfig(cfgPath, wirelogdConfig{}, noFlags)
	if err != nil {
		t.Fatalf("file resolveConfig: %v", err)
	}
	wantFile := wirelogdConfig{Debug: true, LogDestination: "/var/log/wg.log", LogFormat: "json", Refresh: 15, Timeout: 300}
	if diff := cmp.Diff(wantFile, got); diff != "" {
		t.Fatalf("partial JSON mismatch (-want +got):\n%s", diff)
	}

	passed := map[string]bool{"debug": true, "log-format": true, "timeout": true}
	flags := wirelogdConfig{Debug: false, LogFormat: "text", Timeout: 0}
	got, err = resolveConfig(cfgPath, flags, func(name string) bool { return passed[name] })
	if err != nil {
		t.Fatalf("flags resolveConfig: %v", err)
	}
	wantFlags := wirelogdConfig{Debug: false, LogDestination: "/var/log/wg.log", LogFormat: "text", Refresh: 15, Timeout: 0}
	if diff := cmp.Diff(wantFlags, got); diff != "" {
		t.Fatalf("flag override mismatch (-want +got):\n%s", diff)
	}
}

func TestStartupValidation(t *testing.T) {
	t.Parallel()

	emptyEnv := func(string) string { return "" }
	neverQuery := func() (peerSnapshot, error) { t.Fatal("query called"); return peerSnapshot{}, nil }
	badJSON := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badJSON, []byte("{bad"), 0o600); err != nil {
		t.Fatalf("write bad config: %v", err)
	}
	for _, tc := range []struct{ name, path, want string }{
		{"unreadable config", filepath.Join(t.TempDir(), "missing.json"), "cannot read configuration file"},
		{"invalid JSON config", badJSON, "cannot parse configuration file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := resolveConfig(tc.path, wirelogdConfig{}, func(string) bool { return false }); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}

	t.Run("unsupported log format creates no file", func(t *testing.T) {
		t.Parallel()
		target := filepath.Join(t.TempDir(), "uncreated.log")
		cfg := defaultConfig()
		cfg.LogFormat, cfg.LogDestination = "xml", target
		if err := runDaemon(context.Background(), cfg, emptyEnv, neverQuery, openLogger, io.Discard); err == nil || !strings.Contains(err.Error(), "unsupported log format") {
			t.Fatalf("err = %v, want unsupported log format", err)
		}
		if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no file at %q, stat err = %v", target, err)
		}
	})

	for _, tc := range []struct {
		name   string
		mutate func(*wirelogdConfig)
		env    func(string) string
		want   string
	}{
		{"empty destination", func(c *wirelogdConfig) { c.LogDestination = "" }, emptyEnv, "must not be empty"},
		{"refresh zero", func(c *wirelogdConfig) { c.Refresh = 0 }, emptyEnv, "refresh interval"},
		{"refresh negative", func(c *wirelogdConfig) { c.Refresh = -1 }, emptyEnv, "refresh interval"},
		{"refresh overflow", func(c *wirelogdConfig) { c.Refresh = int(maxDurationSeconds + 1) }, emptyEnv, "refresh interval"},
		{"timeout negative", func(c *wirelogdConfig) { c.Timeout = -1 }, emptyEnv, "handshake timeout"},
		{"timeout overflow", func(c *wirelogdConfig) { c.Timeout = maxDurationSeconds + 1 }, emptyEnv, "handshake timeout"},
		{"NLDEBUG set", func(*wirelogdConfig) {}, func(k string) string { return map[string]string{netlinkDebugEnv: "all"}[k] }, netlinkDebugEnv},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := defaultConfig()
			tc.mutate(&cfg)
			if err := runDaemon(context.Background(), cfg, tc.env, neverQuery, openLogger, io.Discard); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}

	for _, cfg := range []wirelogdConfig{{Refresh: 1, Timeout: 0}, {Refresh: int(maxDurationSeconds), Timeout: maxDurationSeconds}} {
		if _, _, err := configDurations(cfg); err != nil {
			t.Fatalf("configDurations(%+v): %v", cfg, err)
		}
	}
}

func TestVersionIsolation(t *testing.T) {
	orig := version
	version = "1.2.3-test"
	defer func() { version = orig }()

	var direct, out bytes.Buffer
	printVersion(&direct)
	if direct.String() != "wirelogd version 1.2.3-test\n" {
		t.Fatalf("printVersion = %q", direct.String())
	}
	err := runMain(context.Background(), true, filepath.Join(t.TempDir(), "missing.json"),
		wirelogdConfig{LogFormat: "invalid"}, func(string) bool { return true },
		daemonDeps{
			env:     func(string) string { return "1" },
			openLog: func(wirelogdConfig) (*slog.Logger, io.Closer, error) { t.Fatal("openLog called"); return nil, nil, nil },
			query:   func() (peerSnapshot, error) { t.Fatal("query called"); return peerSnapshot{}, nil },
			out:     &out, errOut: io.Discard,
		})
	if err != nil || out.String() != "wirelogd version 1.2.3-test\n" {
		t.Fatalf("runMain(-version) = (%v, %q)", err, out.String())
	}
}

func TestLogPeerEventFormats(t *testing.T) {
	t.Parallel()

	rfc3339UTC := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
	hs := time.Date(2025, 3, 15, 18, 45, 9, 987654321, time.FixedZone("UTC+8", 8*3600))
	const wantHS = "2025-03-15T10:45:09Z"

	t.Run("json format", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		logger, err := buildLogger(wirelogdConfig{LogFormat: "json"}, &buf)
		if err != nil {
			t.Fatalf("buildLogger: %v", err)
		}
		cases := []struct {
			ev       peerEvent
			wantMsg  string
			wantKeys []string
		}{
			{peerEvent{"wg0", "k1", "[2001:db8::1]:51820", []string{"192.0.2.0/24", "2001:db8::/64"}, hs, stateActive, ""}, "peer active", []string{"time", "level", "msg", "state", "interface", "public_key", "endpoint", "allowed_ips", "last_handshake"}},
			{peerEvent{Interface: "wg0", PublicKey: "k2", LastHandshake: hs, State: stateInactive, Reason: reasonTimeout}, "peer inactive", []string{"time", "level", "msg", "state", "reason", "interface", "public_key", "last_handshake"}},
			{peerEvent{Interface: "wg0", PublicKey: "k3", State: stateInactive, Reason: reasonHandshakeReset}, "peer inactive", []string{"time", "level", "msg", "state", "reason", "interface", "public_key"}},
			{peerEvent{"wg1", "k4", "192.0.2.10:51820", []string{"10.0.0.0/8"}, hs, stateInactive, reasonPeerRemoved}, "peer inactive", []string{"time", "level", "msg", "state", "reason", "interface", "public_key", "endpoint", "allowed_ips", "last_handshake"}},
		}
		for _, tc := range cases {
			logPeerEvent(logger, tc.ev)
		}
		records := decodeJSONLogs(t, buf.String())
		if len(records) != len(cases) {
			t.Fatalf("got %d records, want %d", len(records), len(cases))
		}
		for i, tc := range cases {
			rec := records[i]
			if len(rec) != len(tc.wantKeys) {
				t.Errorf("record %d keys = %v, want %v", i, rec, tc.wantKeys)
			}
			for _, k := range tc.wantKeys {
				if _, ok := rec[k]; !ok {
					t.Errorf("record %d missing key %q", i, k)
				}
			}
			if rec["msg"] != tc.wantMsg || rec["level"] != "INFO" || rec["state"] != tc.ev.State ||
				rec["interface"] != tc.ev.Interface || rec["public_key"] != tc.ev.PublicKey ||
				(tc.ev.Reason != "" && rec["reason"] != tc.ev.Reason) ||
				(tc.ev.Endpoint != "" && rec["endpoint"] != tc.ev.Endpoint) {
				t.Errorf("record %d unexpected fields: %v", i, rec)
			}
			if ts, _ := rec["time"].(string); !rfc3339UTC.MatchString(ts) {
				t.Errorf("record %d time = %q, want RFC3339 UTC", i, rec["time"])
			}
			if !tc.ev.LastHandshake.IsZero() {
				if gotHS, _ := rec["last_handshake"].(string); gotHS != wantHS || !rfc3339UTC.MatchString(gotHS) {
					t.Errorf("record %d last_handshake = %q, want %q", i, gotHS, wantHS)
				}
			}
			if len(tc.ev.AllowedIPs) > 0 {
				raw, ok := rec["allowed_ips"].([]any)
				if !ok {
					t.Fatalf("record %d allowed_ips = %T, want JSON array", i, rec["allowed_ips"])
				}
				got := make([]string, len(raw))
				for j, v := range raw {
					got[j], _ = v.(string)
				}
				if diff := cmp.Diff(tc.ev.AllowedIPs, got); diff != "" {
					t.Errorf("record %d allowed_ips mismatch (-want +got):\n%s", i, diff)
				}
			}
		}
	})

	t.Run("text format", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		logger, err := buildLogger(wirelogdConfig{LogFormat: "text"}, &buf)
		if err != nil {
			t.Fatalf("buildLogger: %v", err)
		}
		logPeerEvent(logger, peerEvent{"wg0", "kText", "[2001:db8::1]:51820", []string{"2001:db8::/64"}, hs, stateActive, ""})
		logPeerEvent(logger, peerEvent{Interface: "wg0", PublicKey: "kText", LastHandshake: hs, State: stateInactive, Reason: reasonTimeout})
		out := buf.String()
		if !regexp.MustCompile(`time=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z`).MatchString(out) {
			t.Errorf("text log %q missing whole-second UTC time", out)
		}
		for _, want := range []string{
			"level=INFO", `msg="peer active"`, "state=active", "interface=wg0", "public_key=kText",
			"endpoint=[2001:db8::1]:51820", "allowed_ips=[2001:db8::/64]", "last_handshake=" + wantHS,
			`msg="peer inactive"`, "state=inactive", "reason=timeout",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("text log %q missing %q", out, want)
			}
		}
	})
}

func TestPollLoopCadenceAndFailureRecovery(t *testing.T) {
	t.Parallel()

	t.Run("non-overlapping polling cadence", func(t *testing.T) {
		t.Parallel()
		var buf syncBuffer
		logger, _ := buildLogger(wirelogdConfig{LogFormat: "json"}, &buf)
		var inFlight, maxInFlight, calls atomic.Int32
		enteredFirst, releaseFirst, threePolls := make(chan struct{}), make(chan struct{}), make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		loop := &pollLoop{
			tracker: newActivityTracker(300 * time.Second), logger: logger, refresh: 5 * time.Millisecond,
			query: func() (peerSnapshot, error) {
				cur := inFlight.Add(1)
				for prev := maxInFlight.Load(); cur > prev && !maxInFlight.CompareAndSwap(prev, cur); prev = maxInFlight.Load() {
				}
				defer inFlight.Add(-1)
				switch calls.Add(1) {
				case 1:
					close(enteredFirst)
					<-releaseFirst
				case 3:
					close(threePolls)
				}
				return peerSnapshot{ObservedAt: testEpoch}, nil
			},
		}
		done := make(chan struct{})
		go func() { loop.run(ctx); close(done) }()
		<-enteredFirst
		time.Sleep(15 * time.Millisecond)
		if calls.Load() != 1 {
			t.Fatalf("calls while poll 1 blocked = %d, want 1", calls.Load())
		}
		close(releaseFirst)
		<-threePolls
		cancel()
		<-done
		if maxInFlight.Load() != 1 {
			t.Fatalf("max concurrent polls = %d, want 1", maxInFlight.Load())
		}
	})

	t.Run("transient query failure retains state and recovers cleanly", func(t *testing.T) {
		t.Parallel()
		var buf syncBuffer
		logger, _ := buildLogger(wirelogdConfig{LogFormat: "json"}, &buf)
		peer := peerObservation{Interface: "wg0", PublicKey: "pubA", Handshake: testEpoch}
		responses := []struct {
			snap peerSnapshot
			err  error
		}{
			{snap: peerSnapshot{ObservedAt: testEpoch, Peers: []peerObservation{peer}}},
			{snap: peerSnapshot{ObservedAt: testEpoch.Add(5 * time.Second)}},
			{err: errors.New("netlink temporary failure")},
			{err: errors.New("netlink temporary failure")},
			{snap: peerSnapshot{ObservedAt: testEpoch.Add(10 * time.Second)}},
			{snap: peerSnapshot{ObservedAt: testEpoch.Add(15 * time.Second), Peers: []peerObservation{peer}}},
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var idx atomic.Int32
		loop := &pollLoop{
			tracker: newActivityTracker(300 * time.Second), logger: logger, refresh: time.Millisecond,
			query: func() (peerSnapshot, error) {
				i := int(idx.Add(1)) - 1
				if i >= len(responses) {
					cancel()
					return peerSnapshot{ObservedAt: testEpoch.Add(20 * time.Second), Peers: []peerObservation{peer}}, nil
				}
				return responses[i].snap, responses[i].err
			},
		}
		loop.run(ctx)
		counts := map[string]int{}
		for _, m := range logMessages(t, buf.String()) {
			counts[m]++
		}
		if counts["peer active"] != 1 || counts["peer inactive"] != 0 ||
			counts["wireguard query failed"] != 2 || counts["wireguard query recovered"] != 1 {
			t.Fatalf("unexpected log counts: %v", counts)
		}
	})
}

func TestRunDaemonShutdown(t *testing.T) {
	t.Parallel()

	t.Run("while waiting on refresh timer", func(t *testing.T) {
		t.Parallel()
		logPath := filepath.Join(t.TempDir(), "wirelogd.log")
		cfg := defaultConfig()
		cfg.LogDestination, cfg.Refresh, cfg.Debug = logPath, 1, true

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		polled, done := make(chan struct{}), make(chan error, 1)
		go func() {
			done <- runDaemon(ctx, cfg, func(string) string { return "" }, func() (peerSnapshot, error) {
				defer close(polled)
				return peerSnapshot{ObservedAt: testEpoch, Peers: []peerObservation{{Interface: "wg0", PublicKey: "pubA", Handshake: testEpoch}}}, nil
			}, openLogger, io.Discard)
		}()
		<-polled
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("runDaemon: %v", err)
		}
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read log file: %v", err)
		}
		recs := decodeJSONLogs(t, string(data))
		if _, ok := recs[0]["config"].(map[string]any); !ok {
			t.Fatalf("expected structured config object, got %T", recs[0]["config"])
		}
		if _, ok := recs[2]["peers"].([]any); !ok {
			t.Fatalf("expected structured peers array, got %T", recs[2]["peers"])
		}
		want := []string{"wirelogd configuration", "start wirelogd", "wireguard snapshot", "peer active", "stop wirelogd"}
		if diff := cmp.Diff(want, logMessages(t, string(data))); diff != "" {
			t.Errorf("messages mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("while query is in flight", func(t *testing.T) {
		t.Parallel()
		var buf syncBuffer
		closer := &spyCloser{}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		entered, release := make(chan struct{}), make(chan struct{})
		var calls atomic.Int32
		done := make(chan error, 1)
		go func() {
			done <- runDaemon(ctx, defaultConfig(), func(string) string { return "" },
				func() (peerSnapshot, error) {
					calls.Add(1)
					close(entered)
					<-release
					return peerSnapshot{ObservedAt: testEpoch, Peers: []peerObservation{{Interface: "wg0", PublicKey: "pubA", Handshake: testEpoch}}}, nil
				},
				func(cfg wirelogdConfig) (*slog.Logger, io.Closer, error) {
					l, err := buildLogger(cfg, &buf)
					return l, closer, err
				}, io.Discard)
		}()
		<-entered
		cancel()
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("runDaemon: %v", err)
		}
		if calls.Load() != 1 || !closer.closed.Load() {
			t.Fatalf("calls=%d closed=%v, want (1, true)", calls.Load(), closer.closed.Load())
		}
		if diff := cmp.Diff([]string{"start wirelogd", "peer active", "stop wirelogd"}, logMessages(t, buf.String())); diff != "" {
			t.Errorf("messages mismatch (-want +got):\n%s", diff)
		}
	})
}
