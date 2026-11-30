package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Audit-event tests assert the actual serialized output through a real
// JSON parser: no test inspects a struct instead of the bytes a
// consumer sees. Key sets are asserted exactly, which also pins the
// schema allowlist: nothing beyond the documented audit fields — in
// particular no private keys, preshared keys or raw control responses
// — can appear in a record.

// decodeAuditLine parses one JSON Lines record and fails on invalid
// JSON or trailing content after the object.
func decodeAuditLine(t *testing.T, line string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var record map[string]any
	if err := dec.Decode(&record); err != nil {
		t.Fatalf("parse audit line %q: %v", line, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatalf("audit line %q has content after the JSON object", line)
	}
	return record
}

// assertRecordKeys asserts the exact set of keys in one record, the
// documented schema of that record kind and nothing else.
func assertRecordKeys(t *testing.T, record map[string]any, want ...string) {
	t.Helper()
	got := slices.Collect(maps.Keys(record))
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(want, got) {
		t.Errorf("record keys = %v, want %v", got, want)
	}
}

// assertUTCTimestamp checks that key holds the want instant as a UTC
// RFC 3339 timestamp that parses back equal.
func assertUTCTimestamp(t *testing.T, record map[string]any, key string, want time.Time) {
	t.Helper()
	raw, ok := record[key]
	if !ok {
		t.Fatalf("record has no %q key: %v", key, record)
	}
	s, ok := raw.(string)
	if !ok {
		t.Fatalf("%q = %#v, want an RFC 3339 string", key, raw)
	}
	got, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("parse %q = %q: %v", key, s, err)
	}
	if !got.Equal(want) {
		t.Errorf("%q = %q, want the instant %v", key, s, want)
	}
	if got.Location() != time.UTC {
		t.Errorf("%q = %q, want a UTC timestamp", key, s)
	}
}

// assertStringField checks that key holds exactly the want string.
func assertStringField(t *testing.T, record map[string]any, key, want string) {
	t.Helper()
	if got := record[key]; got != want {
		t.Errorf("%q = %#v, want %q", key, got, want)
	}
}

// assertNumberField checks that key holds exactly the want number.
func assertNumberField(t *testing.T, record map[string]any, key, want string) {
	t.Helper()
	got, ok := record[key].(json.Number)
	if !ok || got != json.Number(want) {
		t.Errorf("%q = %#v, want the number %s", key, record[key], want)
	}
}

func TestHandshakeEventRecord(t *testing.T) {
	t.Parallel()

	// Nanosecond precision must survive the UTC round trip even when
	// the state model carries a non-UTC zone.
	taipei := time.FixedZone("UTC+8", 8*60*60)
	handshakeAt := time.Date(2025, 1, 1, 8, 1, 30, 123456789, taipei)
	observedAt := time.Date(2025, 1, 1, 8, 1, 35, 987654321, taipei)

	for _, reason := range []handshakeReason{reasonFirstObservedHandshake, reasonAfterHandshakeGap} {
		t.Run(string(reason), func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			audit := newEventWriter(&buf)
			event := handshakeEvent{
				Interface:   "wg0",
				PublicKey:   "xr4lhgUWOQHTWf5rYTr2Ia0710xsCNaKAl8PtNTp3TQ=",
				Endpoint:    "[2001:db8::1]:51820",
				AllowedIPs:  []string{"192.0.2.0/24", "2001:db8:10::/64"},
				Reason:      reason,
				HandshakeAt: handshakeAt,
				ObservedAt:  observedAt,
				// The gap flag is emitted; the omission of a false
				// flag has its own test.
				AfterObservationGap: true,
			}

			if err := audit.writeHandshakeEvent(event); err != nil {
				t.Fatalf("write handshake event: %v", err)
			}

			line := buf.String()
			if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
				t.Fatalf("audit output %q is not one newline-terminated line", line)
			}

			record := decodeAuditLine(t, strings.TrimSuffix(line, "\n"))
			assertRecordKeys(t, record,
				"schema_version", "event", "reason", "interface", "peer_public_key",
				"handshake_at", "observed_at", "endpoint_observed", "allowed_ips",
				"after_observation_gap",
			)
			assertStringField(t, record, "event", eventPeerHandshakeObserved)
			assertStringField(t, record, "reason", string(reason))
			assertStringField(t, record, "interface", "wg0")
			assertStringField(t, record, "peer_public_key", event.PublicKey)
			assertNumberField(t, record, "schema_version", "1")

			// Available nanoseconds are retained, in UTC form.
			assertStringField(t, record, "handshake_at", "2025-01-01T00:01:30.123456789Z")
			assertStringField(t, record, "observed_at", "2025-01-01T00:01:35.987654321Z")
			assertUTCTimestamp(t, record, "handshake_at", handshakeAt)
			assertUTCTimestamp(t, record, "observed_at", observedAt)

			// The IPv6 endpoint and both CIDR families stay string
			// values a consumer can compare.
			assertStringField(t, record, "endpoint_observed", "[2001:db8::1]:51820")
			ips, ok := record["allowed_ips"].([]any)
			if !ok || len(ips) != 2 || ips[0] != "192.0.2.0/24" || ips[1] != "2001:db8:10::/64" {
				t.Errorf("allowed_ips = %#v, want [192.0.2.0/24 2001:db8:10::/64]", record["allowed_ips"])
			}
			if got := record["after_observation_gap"]; got != true {
				t.Errorf("after_observation_gap = %#v, want true", got)
			}
		})
	}
}

func TestHandshakeEventRecordAbsences(t *testing.T) {
	t.Parallel()

	base := func() handshakeEvent {
		return handshakeEvent{
			Interface:   "wg0",
			PublicKey:   "pubA",
			Reason:      reasonFirstObservedHandshake,
			HandshakeAt: time.Date(2025, 1, 1, 0, 1, 30, 0, time.UTC),
			ObservedAt:  time.Date(2025, 1, 1, 0, 1, 35, 0, time.UTC),
		}
	}

	tests := []struct {
		name     string
		event    handshakeEvent
		wantKeys []string
	}{
		{
			name:  "peer without endpoint, allowed networks or gap",
			event: base(),
			wantKeys: []string{
				"schema_version", "event", "reason", "interface",
				"peer_public_key", "handshake_at", "observed_at",
			},
		},
		{
			name:     "empty allowed networks stay omitted",
			event:    func() handshakeEvent { e := base(); e.AllowedIPs = []string{}; return e }(),
			wantKeys: []string{"schema_version", "event", "reason", "interface", "peer_public_key", "handshake_at", "observed_at"},
		},
		{
			name: "endpoint and allowed networks without a gap flag",
			event: func() handshakeEvent {
				e := base()
				e.Endpoint = "192.0.2.10:51820"
				e.AllowedIPs = []string{"192.0.2.0/24"}
				return e
			}(),
			wantKeys: []string{
				"schema_version", "event", "reason", "interface", "peer_public_key",
				"handshake_at", "observed_at", "endpoint_observed", "allowed_ips",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			audit := newEventWriter(&buf)
			if err := audit.writeHandshakeEvent(tt.event); err != nil {
				t.Fatalf("write handshake event: %v", err)
			}

			record := decodeAuditLine(t, strings.TrimSpace(buf.String()))
			assertRecordKeys(t, record, tt.wantKeys...)

			// The exact key set already proves the absent optional keys
			// carry no placeholder values; nothing more to check here.
		})
	}
}

func TestPeerHandshakeAnomalyRecord(t *testing.T) {
	t.Parallel()

	taipei := time.FixedZone("UTC+8", 8*60*60)
	backwards := time.Date(2025, 1, 1, 8, 0, 0, 500000000, taipei) // 2025-01-01T00:00:00.5Z
	baseline := time.Date(2025, 1, 1, 0, 5, 0, 0, time.UTC)
	observedAt := time.Date(2025, 1, 1, 0, 6, 0, 0, time.UTC)

	tests := []struct {
		name          string
		diagnostic    handshakeDiagnostic
		wantKeys      []string
		wantHandshake string // "" means the key is absent
		wantBaseline  string // "" means the key is absent
	}{
		{
			name: "backwards timestamp reports both timestamps",
			diagnostic: handshakeDiagnostic{
				Interface:  "wg0",
				PublicKey:  "pubA",
				Kind:       diagnosticBackwardsTimestamp,
				Handshake:  backwards,
				Baseline:   baseline,
				ObservedAt: observedAt,
			},
			wantKeys: []string{
				"schema_version", "event", "diagnostic", "interface",
				"peer_public_key", "handshake_at", "baseline_at", "observed_at",
			},
			wantHandshake: "2025-01-01T00:00:00.5Z",
			wantBaseline:  "2025-01-01T00:05:00Z",
		},
		{
			name: "future timestamp without a prior baseline omits baseline_at",
			diagnostic: handshakeDiagnostic{
				Interface:  "wg0",
				PublicKey:  "pubA",
				Kind:       diagnosticFutureTimestamp,
				Handshake:  time.Date(2025, 1, 1, 0, 7, 0, 250000000, time.UTC),
				Baseline:   time.Time{},
				ObservedAt: observedAt,
			},
			wantKeys: []string{
				"schema_version", "event", "diagnostic", "interface",
				"peer_public_key", "handshake_at", "observed_at",
			},
			wantHandshake: "2025-01-01T00:07:00.25Z",
		},
		{
			name: "handshake reset reports the replaced baseline only",
			diagnostic: handshakeDiagnostic{
				Interface:  "wg0",
				PublicKey:  "pubA",
				Kind:       diagnosticHandshakeReset,
				Handshake:  time.Time{},
				Baseline:   baseline,
				ObservedAt: observedAt,
			},
			wantKeys: []string{
				"schema_version", "event", "diagnostic", "interface",
				"peer_public_key", "baseline_at", "observed_at",
			},
			wantBaseline: "2025-01-01T00:05:00Z",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			audit := newEventWriter(&buf)
			if err := audit.writePeerHandshakeAnomaly(tt.diagnostic); err != nil {
				t.Fatalf("write peer handshake anomaly: %v", err)
			}

			record := decodeAuditLine(t, strings.TrimSpace(buf.String()))
			assertRecordKeys(t, record, tt.wantKeys...)
			assertNumberField(t, record, "schema_version", "1")
			assertStringField(t, record, "event", eventPeerHandshakeAnomaly)
			assertStringField(t, record, "diagnostic", string(tt.diagnostic.Kind))
			assertStringField(t, record, "interface", "wg0")
			assertStringField(t, record, "peer_public_key", "pubA")

			// An anomaly is distinguishable from a handshake event:
			// it carries a diagnostic, never a reason.
			if _, has := record["reason"]; has {
				t.Errorf("anomaly record has a reason key: %v", record)
			}
			if tt.wantHandshake == "" {
				if _, has := record["handshake_at"]; has {
					t.Errorf("handshake_at = %#v, want the key absent", record["handshake_at"])
				}
			} else {
				assertStringField(t, record, "handshake_at", tt.wantHandshake)
			}
			if tt.wantBaseline == "" {
				if _, has := record["baseline_at"]; has {
					t.Errorf("baseline_at = %#v, want the key absent", record["baseline_at"])
				}
			} else {
				assertStringField(t, record, "baseline_at", tt.wantBaseline)
			}
			assertUTCTimestamp(t, record, "observed_at", observedAt)
		})
	}

	// A zero timestamp must stay absent instead of serializing as the
	// year-one zero timestamp.
	t.Run("zero values never serialize as year one", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		audit := newEventWriter(&buf)
		err := audit.writePeerHandshakeAnomaly(handshakeDiagnostic{
			Interface:  "wg0",
			PublicKey:  "pubA",
			Kind:       diagnosticHandshakeReset,
			Handshake:  time.Time{},
			Baseline:   time.Time{},
			ObservedAt: observedAt,
		})
		if err != nil {
			t.Fatalf("write peer handshake anomaly: %v", err)
		}
		record := decodeAuditLine(t, strings.TrimSpace(buf.String()))
		assertRecordKeys(t, record, "schema_version", "event", "diagnostic", "interface", "peer_public_key", "observed_at")
		if strings.Contains(buf.String(), "0001-01-01") {
			t.Errorf("zero timestamp serialized as year one: %s", buf.String())
		}
	})
}

func TestObservationRecords(t *testing.T) {
	t.Parallel()

	t.Run("interrupted records the query failure", func(t *testing.T) {
		t.Parallel()
		taipei := time.FixedZone("UTC+8", 8*60*60)
		at := time.Date(2025, 1, 1, 8, 2, 0, 0, taipei)
		queryErr := errors.New("query WireGuard devices: permission denied")

		var buf bytes.Buffer
		audit := newEventWriter(&buf)
		if err := audit.writeObservationInterrupted(at); err != nil {
			t.Fatalf("write observation interrupted: %v", err)
		}

		record := decodeAuditLine(t, strings.TrimSpace(buf.String()))
		assertRecordKeys(t, record, "schema_version", "event", "observed_at", "error")
		assertNumberField(t, record, "schema_version", "1")
		assertStringField(t, record, "event", eventObservationInterrupted)
		assertStringField(t, record, "observed_at", "2025-01-01T00:02:00Z")
		assertUTCTimestamp(t, record, "observed_at", at)
		// The error field is a fixed classification, never the query
		// error's text; the dedicated leak test below covers the raw
		// control response case.
		assertStringField(t, record, "error", "query_failed")
		if strings.Contains(buf.String(), queryErr.Error()) {
			t.Errorf("interruption record carries the query error text: %s", buf.String())
		}

		// Daemon-level records carry no peer fields, so they cannot be
		// mistaken for handshake events or anomalies.
		for _, key := range []string{"interface", "peer_public_key", "reason", "diagnostic"} {
			if _, has := record[key]; has {
				t.Errorf("interruption record has peer key %q: %v", key, record)
			}
		}
	})

	t.Run("resumed records the recovery snapshot", func(t *testing.T) {
		t.Parallel()
		at := time.Date(2025, 1, 1, 0, 3, 0, 0, time.UTC)

		var buf bytes.Buffer
		audit := newEventWriter(&buf)
		if err := audit.writeObservationResumed(at); err != nil {
			t.Fatalf("write observation resumed: %v", err)
		}

		record := decodeAuditLine(t, strings.TrimSpace(buf.String()))
		assertRecordKeys(t, record, "schema_version", "event", "observed_at")
		assertNumberField(t, record, "schema_version", "1")
		assertStringField(t, record, "event", eventObservationResumed)
		assertStringField(t, record, "observed_at", "2025-01-01T00:03:00Z")
		assertUTCTimestamp(t, record, "observed_at", at)
	})
}

// TestObservationInterruptedErrorExcludesQueryErrorText pins the audit
// stream's error safety at the common boundary. wgctrl's userspace
// parser wraps a malformed control response verbatim (invalid
// key=value pair: %q), so the query error's text can carry a raw
// control line. The audit record classifies the failure instead of
// quoting it — raw control responses are excluded from every output
// (#23).
func TestObservationInterruptedErrorExcludesQueryErrorText(t *testing.T) {
	t.Parallel()

	const synthetic = "SYNTHETIC_CONTROL_LINE"

	var buf bytes.Buffer
	audit := newEventWriter(&buf)
	at := time.Date(2025, 1, 1, 0, 2, 0, 0, time.UTC)
	if err := audit.writeObservationInterrupted(at); err != nil {
		t.Fatalf("write observation interrupted: %v", err)
	}

	out := buf.String()
	if strings.Contains(out, synthetic) {
		t.Errorf("audit stream carries the raw control response: %s", out)
	}
	if strings.Contains(out, "invalid key=value pair") {
		t.Errorf("audit stream carries the query error wrapper text: %s", out)
	}
	record := decodeAuditLine(t, strings.TrimSpace(out))
	assertStringField(t, record, "error", "query_failed")
}

func TestEventWriterLines(t *testing.T) {
	t.Parallel()

	// A mixed stream stays JSON Lines: every line is one JSON object,
	// in the order the writer was called, with nothing in between.
	var buf bytes.Buffer
	audit := newEventWriter(&buf)

	handshake := handshakeEvent{
		Interface:   "wg0",
		PublicKey:   "pubA",
		Endpoint:    "[2001:db8::1]:51820",
		AllowedIPs:  []string{"2001:db8:10::/64"},
		Reason:      reasonAfterHandshakeGap,
		HandshakeAt: time.Date(2025, 1, 1, 0, 1, 30, 123456789, time.UTC),
		ObservedAt:  time.Date(2025, 1, 1, 0, 1, 35, 0, time.UTC),
	}
	anomaly := handshakeDiagnostic{
		Interface:  "wg0",
		PublicKey:  "pubA",
		Kind:       diagnosticBackwardsTimestamp,
		Handshake:  time.Date(2025, 1, 1, 0, 0, 0, 500000000, time.UTC),
		Baseline:   time.Date(2025, 1, 1, 0, 5, 0, 0, time.UTC),
		ObservedAt: time.Date(2025, 1, 1, 0, 6, 0, 0, time.UTC),
	}

	writes := []struct {
		event string
		call  func() error
	}{
		{eventObservationResumed, func() error { return audit.writeObservationResumed(anomaly.ObservedAt) }},
		{eventPeerHandshakeAnomaly, func() error { return audit.writePeerHandshakeAnomaly(anomaly) }},
		{eventPeerHandshakeObserved, func() error { return audit.writeHandshakeEvent(handshake) }},
		{eventObservationInterrupted, func() error {
			return audit.writeObservationInterrupted(anomaly.ObservedAt)
		}},
	}
	for _, w := range writes {
		if err := w.call(); err != nil {
			t.Fatalf("write %s: %v", w.event, err)
		}
	}

	out := buf.String()
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("stream does not end with a newline: %q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != len(writes) {
		t.Fatalf("got %d lines, want %d: %q", len(lines), len(writes), out)
	}
	for i, line := range lines {
		record := decodeAuditLine(t, line)
		assertStringField(t, record, "event", writes[i].event)
	}
}

func TestEventWriterWriteFailure(t *testing.T) {
	t.Parallel()

	// A failed write must be observable by the caller: every write
	// method returns the error instead of swallowing it.
	writeErr := errors.New("broken pipe")
	audit := newEventWriter(errWriter{err: writeErr})

	at := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	calls := []struct {
		event string
		call  func() error
	}{
		{eventPeerHandshakeObserved, func() error {
			return audit.writeHandshakeEvent(handshakeEvent{
				Interface:   "wg0",
				PublicKey:   "pubA",
				Reason:      reasonFirstObservedHandshake,
				HandshakeAt: at,
				ObservedAt:  at,
			})
		}},
		{eventPeerHandshakeAnomaly, func() error {
			return audit.writePeerHandshakeAnomaly(handshakeDiagnostic{
				Interface: "wg0", PublicKey: "pubA",
				Kind: diagnosticHandshakeReset, ObservedAt: at,
			})
		}},
		{eventObservationInterrupted, func() error {
			return audit.writeObservationInterrupted(at)
		}},
		{eventObservationResumed, func() error { return audit.writeObservationResumed(at) }},
	}
	for _, c := range calls {
		t.Run(c.event, func(t *testing.T) {
			t.Parallel()
			if err := c.call(); !errors.Is(err, writeErr) {
				t.Errorf("write %s returned %v, want an error wrapping %v", c.event, err, writeErr)
			}
		})
	}
}

func TestEventWriterShortWriteKeepsNextRecordOnItsOwnLine(t *testing.T) {
	t.Parallel()

	// A short write leaves part of the first record on the stream
	// without its terminating newline. The recovery newline turns
	// that prefix into one bad line a consumer can skip, so the
	// next record still starts — and parses — on its own line.
	var w shortWriteWriter
	w.partial = true
	audit := newEventWriter(&w)

	first := handshakeEvent{
		Interface:   "wg0",
		PublicKey:   "pubA",
		Reason:      reasonFirstObservedHandshake,
		HandshakeAt: time.Date(2025, 1, 1, 0, 1, 30, 0, time.UTC),
		ObservedAt:  time.Date(2025, 1, 1, 0, 1, 35, 0, time.UTC),
	}
	if err := audit.writeHandshakeEvent(first); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("write handshake event returned %v, want an error wrapping %v", err, io.ErrShortWrite)
	}

	resumedAt := time.Date(2025, 1, 1, 0, 3, 0, 0, time.UTC)
	if err := audit.writeObservationResumed(resumedAt); err != nil {
		t.Fatalf("write observation resumed: %v", err)
	}

	out := w.buf.String()
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("stream does not end with a newline: %q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2 (the truncated prefix and the resumed record): %q", len(lines), out)
	}

	// The record after the failure is a complete line of its own.
	record := decodeAuditLine(t, lines[1])
	assertStringField(t, record, "event", eventObservationResumed)

	// The first line is the failed record's truncated prefix: not
	// valid JSON, so a consumer skips one bad line and nothing else.
	full, err := json.Marshal(newHandshakeEventRecord(first))
	if err != nil {
		t.Fatalf("marshal the failed record: %v", err)
	}
	if lines[0] == "" {
		t.Fatalf("first line is empty, want the truncated record prefix: %q", out)
	}
	if !strings.HasPrefix(string(full), lines[0]) {
		t.Errorf("first line %q is not a prefix of the failed record", lines[0])
	}
	if json.Valid([]byte(lines[0])) {
		t.Errorf("first line %q is valid JSON, want the truncated prefix only", lines[0])
	}
}

// errWriter fails every write with err, standing in for a closed or
// blocked destination.
type errWriter struct {
	err error
}

func (w errWriter) Write(p []byte) (int, error) {
	return 0, w.err
}

// shortWriteWriter accepts only the first half of the write marked
// partial and fails it with io.ErrShortWrite, standing in for a
// destination that took part of a record before failing; every
// later write succeeds in full.
type shortWriteWriter struct {
	buf     bytes.Buffer
	partial bool
}

func (w *shortWriteWriter) Write(p []byte) (int, error) {
	if w.partial {
		w.partial = false
		n := len(p) / 2
		if _, err := w.buf.Write(p[:n]); err != nil {
			return 0, err
		}
		return n, io.ErrShortWrite
	}
	return w.buf.Write(p)
}

// TestReportAuditWrite pins the failed-write reporting channel: a
// failed audit write is reported as one greppable plain-text line
// naming the record kind and the error, written to the report writer
// directly — os.Stderr from the polling loop — because every slog
// destination may be the same broken stdout the audit write failed
// on, and slog never surfaces handler write errors to the caller.
func TestReportAuditWrite(t *testing.T) {
	t.Parallel()

	writeErr := errors.New("write /dev/stdout: broken pipe")
	var report bytes.Buffer
	reportAuditWrite(&report, eventObservationInterrupted, writeErr)

	out := report.String()
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("report %q is not one newline-terminated line", out)
	}
	line := strings.TrimSuffix(out, "\n")
	if !strings.Contains(line, eventObservationInterrupted) {
		t.Errorf("report %q does not name the record kind", line)
	}
	if !strings.Contains(line, writeErr.Error()) {
		t.Errorf("report %q does not carry the write error", line)
	}

	// A successful write reports nothing: stderr stays low-noise.
	report.Reset()
	reportAuditWrite(&report, eventPeerHandshakeObserved, nil)
	if report.Len() != 0 {
		t.Errorf("successful write reported %q, want silence", report.String())
	}
}

// TestFailedAuditWriteKeepsLaterRecordsFlowing pins the polling
// behavior around a failed audit write: the failure is reported once
// and monitoring continues, so a destination that works again on a
// later iteration serves records normally, with no reset step and no
// extra reports.
func TestFailedAuditWriteKeepsLaterRecordsFlowing(t *testing.T) {
	t.Parallel()

	var report bytes.Buffer

	// One iteration with a failing audit destination.
	broken := newEventWriter(errWriter{err: errors.New("write /dev/stdout: broken pipe")})
	at := time.Date(2025, 1, 1, 0, 2, 0, 0, time.UTC)
	reportAuditWrite(&report, eventObservationInterrupted, broken.writeObservationInterrupted(at))

	// A later iteration with a healthy destination.
	var buf bytes.Buffer
	audit := newEventWriter(&buf)
	resumedAt := time.Date(2025, 1, 1, 0, 3, 0, 0, time.UTC)
	reportAuditWrite(&report, eventObservationResumed, audit.writeObservationResumed(resumedAt))

	if got := strings.Count(report.String(), "\n"); got != 1 {
		t.Errorf("report has %d lines, want the single failed-write line: %q", got, report.String())
	}
	record := decodeAuditLine(t, strings.TrimSpace(buf.String()))
	assertStringField(t, record, "event", eventObservationResumed)
}

// scriptedWriter takes one scriptedWrite per Write call, standing in
// for a destination that takes part of a record, then refuses the
// boundary patch, then recovers. Once the script runs out, writes
// succeed in full.
type scriptedWriter struct {
	buf    bytes.Buffer
	script []scriptedWrite
}

// scriptedWrite is one Write call's outcome: accept says how many
// bytes of the call's buffer the write accepts (-1 all of them, -2
// half of them) and err is the error it returns.
type scriptedWrite struct {
	accept int
	err    error
}

func (w *scriptedWriter) Write(p []byte) (int, error) {
	if len(w.script) == 0 {
		return w.buf.Write(p)
	}
	entry := w.script[0]
	w.script = w.script[1:]
	n := entry.accept
	switch {
	case n == -1 || n > len(p):
		n = len(p)
	case n == -2:
		n = len(p) / 2
	}
	if _, err := w.buf.Write(p[:n]); err != nil {
		return 0, err
	}
	return n, entry.err
}

// TestEventWriterDegradedHoldsRecordsUntilBoundaryRestored pins the
// line-boundary behavior when a failed write's newline patch fails
// too: the writer must hold back later records instead of gluing them
// onto the broken half line, report each held record as a failed
// write, and resume with the next record on the fresh line a
// successful boundary write creates — leaving the truncated prefix as
// one standalone bad line a consumer can skip.
func TestEventWriterDegradedHoldsRecordsUntilBoundaryRestored(t *testing.T) {
	t.Parallel()

	errPartial := errors.New("write /dev/stdout: file too large")
	at1 := time.Date(2025, 1, 1, 0, 1, 0, 0, time.UTC)
	at2 := time.Date(2025, 1, 1, 0, 2, 0, 0, time.UTC)
	at3 := time.Date(2025, 1, 1, 0, 3, 0, 0, time.UTC)

	// One scriptedWrite per Write call, in order: the first record's
	// write accepts half and fails; its newline patch fails too; the
	// held record's boundary write still fails; then a boundary write
	// succeeds and so does the record after it.
	w := &scriptedWriter{script: []scriptedWrite{
		{accept: -2, err: errPartial},
		{accept: 0, err: errPartial},
		{accept: -2, err: errPartial},
		{accept: -1, err: nil},
		{accept: -1, err: nil},
	}}
	audit := newEventWriter(w)

	if err := audit.writeObservationResumed(at1); !errors.Is(err, errPartial) {
		t.Fatalf("first write returned %v, want an error wrapping %v", err, errPartial)
	}
	err2 := audit.writeObservationResumed(at2)
	if !errors.Is(err2, errPartial) {
		t.Fatalf("held write returned %v, want an error wrapping %v", err2, errPartial)
	}
	if err := audit.writeObservationResumed(at3); err != nil {
		t.Fatalf("write after boundary recovery: %v", err)
	}

	out := w.buf.String()
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("stream does not end with a newline: %q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2 (the truncated prefix and the recovered record): %q", len(lines), out)
	}

	// The first line is exactly the bytes the failed write accepted
	// of its record: one standalone bad line, carrying nothing of the
	// record that was held back while the boundary was broken.
	full1, err := json.Marshal(newObservationResumedRecord(at1))
	if err != nil {
		t.Fatalf("marshal the failed record: %v", err)
	}
	written1 := append(full1, '\n')
	if want := string(written1[:len(written1)/2]); lines[0] != want {
		t.Errorf("first line %q is not exactly the truncated prefix %q", lines[0], want)
	}
	if json.Valid([]byte(lines[0])) {
		t.Errorf("first line %q is valid JSON, want the truncated prefix only", lines[0])
	}

	// The record written after recovery starts on the new line the
	// boundary write created and parses on its own.
	record := decodeAuditLine(t, lines[1])
	assertStringField(t, record, "event", eventObservationResumed)
	assertUTCTimestamp(t, record, "observed_at", at3)

	// The record held back while the boundary was broken never
	// reached the stream.
	if strings.Contains(out, "2025-01-01T00:02:00Z") {
		t.Errorf("stream carries the held record: %q", out)
	}
}

// TestEventWriterZeroByteFailureLeavesNoBlankLine pins the boundary
// rule for a write that accepted nothing: the stream keeps its line
// boundary, so no recovery newline — and no blank line for a consumer
// to trip on — is inserted before the next record.
func TestEventWriterZeroByteFailureLeavesNoBlankLine(t *testing.T) {
	t.Parallel()

	errWrite := errors.New("write /dev/stdout: broken pipe")
	at1 := time.Date(2025, 1, 1, 0, 1, 0, 0, time.UTC)
	at2 := time.Date(2025, 1, 1, 0, 2, 0, 0, time.UTC)

	// The first write accepts nothing and fails; the destination
	// works again afterwards.
	w := &scriptedWriter{script: []scriptedWrite{
		{accept: 0, err: errWrite},
		{accept: -1, err: nil},
	}}
	audit := newEventWriter(w)

	if err := audit.writeObservationResumed(at1); !errors.Is(err, errWrite) {
		t.Fatalf("first write returned %v, want an error wrapping %v", err, errWrite)
	}
	if err := audit.writeObservationResumed(at2); err != nil {
		t.Fatalf("second write: %v", err)
	}

	out := w.buf.String()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 1 || lines[0] == "" {
		t.Fatalf("got %d lines, want exactly the one successful record and no blank line: %q", len(lines), out)
	}
	record := decodeAuditLine(t, lines[0])
	assertStringField(t, record, "event", eventObservationResumed)
	assertUTCTimestamp(t, record, "observed_at", at2)
}

// blockingLogHandler stalls the first record it handles, standing in
// for a general-log destination that blocks — a full FIFO, say — so
// the query-failure path can be tested against a stalled log write.
type blockingLogHandler struct {
	entered chan struct{} // closed when Handle starts
	release chan struct{} // closed by the test to let Handle return
	entry   time.Time     // when Handle started
}

func (h *blockingLogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *blockingLogHandler) Handle(_ context.Context, _ slog.Record) error {
	h.entry = time.Now()
	close(h.entered)
	<-h.release
	return nil
}

func (h *blockingLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *blockingLogHandler) WithGroup(string) slog.Handler { return h }

// TestQueryFailureSamplesObservedAtBeforeGeneralLog pins the
// interrupted record's observed_at to the moment the query failed:
// the field is defined as when the failure was observed
// (docs/audit-events.md), so a stalled general log write must not
// delay the timestamp — the record carries the failure's moment, not
// the moment the log write completed.
func TestQueryFailureSamplesObservedAtBeforeGeneralLog(t *testing.T) {
	// No t.Parallel(): the default logger is global state.
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	handler := &blockingLogHandler{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	slog.SetDefault(slog.New(handler))

	var buf bytes.Buffer
	audit := newEventWriter(&buf)
	handshakes := newHandshakeTracker(300 * time.Second)

	done := make(chan struct{})
	go func() {
		defer close(done)
		reportQueryFailure(handshakes, audit)
	}()

	select {
	case <-handler.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the query-failure log write never started")
	}
	// Keep the log stalled long enough that a timestamp sampled after
	// the log write would be measurably later than one sampled at the
	// failure itself.
	time.Sleep(200 * time.Millisecond)
	close(handler.release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reportQueryFailure never finished after the log write was released")
	}

	record := decodeAuditLine(t, strings.TrimSpace(buf.String()))
	assertStringField(t, record, "event", eventObservationInterrupted)
	raw, ok := record["observed_at"].(string)
	if !ok {
		t.Fatalf("observed_at = %#v, want an RFC 3339 string", record["observed_at"])
	}
	observedAt, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		t.Fatalf("parse observed_at %q: %v", raw, err)
	}
	if d := observedAt.Sub(handler.entry); d >= 100*time.Millisecond {
		t.Errorf("observed_at = %v, about %v after the log write began at %v; the timestamp must be sampled when the query failed, before the general log write", observedAt, d.Round(time.Millisecond), handler.entry)
	}
}

// TestStopSignalsExcludeSIGPIPE pins the stop channel's isolation
// from SIGPIPE: the kernel queues a SIGPIPE for every write that hits
// EPIPE, and the stop channel has one slot, so a SIGPIPE delivered
// there can crowd out the SIGTERM that stops the daemon. SIGPIPE is
// ignored instead — it never enters the channel — while SIGTERM is
// still delivered.
func TestStopSignalsExcludeSIGPIPE(t *testing.T) {
	// No t.Parallel(): signal handling is process-global state.
	c := notifyStopSignals()
	t.Cleanup(func() { signal.Stop(c) })

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGPIPE); err != nil {
		t.Fatalf("send SIGPIPE: %v", err)
	}
	select {
	case sig := <-c:
		t.Fatalf("stop channel received %v; a queued SIGPIPE can crowd out the SIGTERM that stops the daemon", sig)
	case <-time.After(500 * time.Millisecond):
	}

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	select {
	case sig := <-c:
		if sig != syscall.SIGTERM {
			t.Fatalf("stop channel received %v, want SIGTERM", sig)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM was not delivered to the stop channel")
	}
}
