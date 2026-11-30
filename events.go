// The event output layer turns state-model results into audit records
// and writes them as JSON Lines: one JSON object per line, on the
// daemon's stdout. The audit fields sit at the top level of each
// object — no log scaffolding such as level or message, and no peer
// data escaped inside a string — so consumers can parse and index
// every line. The schema is documented in docs/audit-events.md, and
// schema_version lets consumers gate parsing when it changes (#23).

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// eventSchemaVersion is stamped on every audit record so consumers can
// gate parsing before reading the rest of the line. The first release
// may still change the schema (#23); the version follows it.
const eventSchemaVersion = 1

// Audit record names. Handshake events and the three diagnostic
// categories — query interruption, recovery and anomalous timestamps —
// are distinguishable by this field alone.
const (
	// eventPeerHandshakeObserved reports one handshake worth auditing.
	eventPeerHandshakeObserved = "peer_handshake_observed"
	// eventPeerHandshakeAnomaly reports one anomalous peer timestamp
	// observation. Anomalies never emit a handshake event.
	eventPeerHandshakeAnomaly = "peer_handshake_anomaly"
	// eventObservationInterrupted reports one failed WireGuard query:
	// monitoring is interrupted and peer state is retained.
	eventObservationInterrupted = "observation_interrupted"
	// eventObservationResumed reports the first successful snapshot
	// after one or more failed queries.
	eventObservationResumed = "observation_resumed"
)

// handshakeEventRecord is the JSON Lines form of one handshake event.
// The endpoint and allowed networks are the values observed with the
// handshake, not a later re-read. Absent optional fields are
// documented in docs/audit-events.md.
type handshakeEventRecord struct {
	SchemaVersion int    `json:"schema_version"`
	Event         string `json:"event"`
	// Reason uses the state model's values.
	Reason        string `json:"reason"`
	Interface     string `json:"interface"`
	PeerPublicKey string `json:"peer_public_key"`
	// HandshakeAt is the kernel's handshake timestamp at full
	// precision; ObservedAt is when the snapshot reporting it was
	// taken. Both are UTC RFC 3339 with available nanosecond
	// precision.
	HandshakeAt time.Time `json:"handshake_at"`
	ObservedAt  time.Time `json:"observed_at"`
	// EndpointObserved is the peer's endpoint at observation time;
	// omitted when the peer has none.
	EndpointObserved string `json:"endpoint_observed,omitempty"`
	// AllowedIPs are the peer's allowed networks as complete CIDR
	// strings; omitted when the peer has none.
	AllowedIPs []string `json:"allowed_ips,omitempty"`
	// AfterObservationGap is true when failed queries happened
	// between the previous successful snapshot and this one; omitted
	// when false.
	AfterObservationGap bool `json:"after_observation_gap,omitempty"`
}

// peerHandshakeAnomalyRecord is the JSON Lines form of one anomalous
// peer observation. The anomalous value became the peer's new baseline
// instead of generating a handshake event, so later handshakes are
// recorded normally.
type peerHandshakeAnomalyRecord struct {
	SchemaVersion int            `json:"schema_version"`
	Event         string         `json:"event"`
	Diagnostic    diagnosticKind `json:"diagnostic"`
	Interface     string         `json:"interface"`
	PeerPublicKey string         `json:"peer_public_key"`
	// HandshakeAt is the anomalous observed timestamp; omitted for a
	// handshake reset, where the kernel reported no completed
	// handshake at all.
	HandshakeAt *time.Time `json:"handshake_at,omitempty"`
	// BaselineAt is the baseline the anomaly replaced; omitted when
	// the peer had no baseline yet.
	BaselineAt *time.Time `json:"baseline_at,omitempty"`
	ObservedAt time.Time  `json:"observed_at"`
}

// auditErrorQueryFailed is the fixed `error` value of every
// observation_interrupted record and of the general log's query
// failure line: a stable classification that never carries error
// text (see observationInterruptedRecord).
const auditErrorQueryFailed = "query_failed"

// observationInterruptedRecord reports one failed WireGuard query.
type observationInterruptedRecord struct {
	SchemaVersion int       `json:"schema_version"`
	Event         string    `json:"event"`
	ObservedAt    time.Time `json:"observed_at"`
	// Error is a fixed failure classification, never the error text:
	// a wgctrl error chain can quote a raw control response verbatim,
	// and those are excluded from every output. The record says
	// query_failed instead.
	Error string `json:"error"`
}

// observationResumedRecord reports that monitoring resumed with a
// successful snapshot after one or more failed queries.
type observationResumedRecord struct {
	SchemaVersion int       `json:"schema_version"`
	Event         string    `json:"event"`
	ObservedAt    time.Time `json:"observed_at"`
}

func newHandshakeEventRecord(e handshakeEvent) handshakeEventRecord {
	return handshakeEventRecord{
		SchemaVersion:       eventSchemaVersion,
		Event:               eventPeerHandshakeObserved,
		Reason:              string(e.Reason),
		Interface:           e.Interface,
		PeerPublicKey:       e.PublicKey,
		HandshakeAt:         e.HandshakeAt.UTC(),
		ObservedAt:          e.ObservedAt.UTC(),
		EndpointObserved:    e.Endpoint,
		AllowedIPs:          e.AllowedIPs,
		AfterObservationGap: e.AfterObservationGap,
	}
}

func newPeerHandshakeAnomalyRecord(d handshakeDiagnostic) peerHandshakeAnomalyRecord {
	return peerHandshakeAnomalyRecord{
		SchemaVersion: eventSchemaVersion,
		Event:         eventPeerHandshakeAnomaly,
		Diagnostic:    d.Kind,
		Interface:     d.Interface,
		PeerPublicKey: d.PublicKey,
		HandshakeAt:   utcOptional(d.Handshake),
		BaselineAt:    utcOptional(d.Baseline),
		ObservedAt:    d.ObservedAt.UTC(),
	}
}

// newObservationInterruptedRecord stamps the moment the failure was
// observed. err is the failed query's error and must be non-nil; it is
// deliberately not serialized — its text can quote a raw control
// response — so the record classifies the failure instead.
func newObservationInterruptedRecord(at time.Time, err error) observationInterruptedRecord {
	return observationInterruptedRecord{
		SchemaVersion: eventSchemaVersion,
		Event:         eventObservationInterrupted,
		ObservedAt:    at.UTC(),
		Error:         auditErrorQueryFailed,
	}
}

func newObservationResumedRecord(at time.Time) observationResumedRecord {
	return observationResumedRecord{
		SchemaVersion: eventSchemaVersion,
		Event:         eventObservationResumed,
		ObservedAt:    at.UTC(),
	}
}

// utcOptional returns t in UTC, or nil when t is the zero time, so an
// absent value stays absent in the record instead of serializing as
// the year-one zero timestamp.
func utcOptional(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	utc := t.UTC()
	return &utc
}

// eventWriter writes audit records as JSON Lines to one stream: one
// JSON object per line and nothing else. It is separate from the slog
// handler, so event records never gain log scaffolding and general log
// lines never gain event fields. It never logs: a write failure is
// returned so the caller owns reporting it once.
//
// The writer tracks the stream's line boundary by the bytes each
// write actually accepts (docs/audit-events.md, Write failures): a
// failed write may have taken part of a record, leaving an
// unterminated prefix that a best-effort standalone newline patches
// into one bad line a consumer can skip. When that patch fails too,
// the writer is degraded: no record is sent — each attempt returns a
// failure for the caller to report — until a boundary write succeeds
// again, so a record is never glued onto a broken half line.
type eventWriter struct {
	w io.Writer
	// degraded is set while the stream may hold an unterminated
	// fragment and the last boundary patch failed: the boundary must
	// be repaired before the next record can be delivered.
	degraded bool
}

func newEventWriter(w io.Writer) *eventWriter {
	return &eventWriter{w: w}
}

func (ew *eventWriter) writeHandshakeEvent(e handshakeEvent) error {
	return ew.writeLine(newHandshakeEventRecord(e))
}

func (ew *eventWriter) writePeerHandshakeAnomaly(d handshakeDiagnostic) error {
	return ew.writeLine(newPeerHandshakeAnomalyRecord(d))
}

func (ew *eventWriter) writeObservationInterrupted(at time.Time, err error) error {
	return ew.writeLine(newObservationInterruptedRecord(at, err))
}

func (ew *eventWriter) writeObservationResumed(at time.Time) error {
	return ew.writeLine(newObservationResumedRecord(at))
}

// writeLine marshals one record and writes it with a single Write
// call, so a successful line is never split or interleaved
// mid-record. A failed write may still have accepted part of the
// record, and the line boundary is tracked by the bytes that write
// accepted. A nonzero partial write leaves an unterminated prefix,
// which a best-effort standalone newline patches into one bad line a
// consumer can skip; a zero-byte failure leaves the stream untouched
// and gets no patch — no blank line either. If a prefix needs
// patching and the patch fails as well, the writer is degraded: it
// holds back every record — each call returns an error for the
// caller to report once — and retries one standalone newline first,
// so once a boundary write succeeds, this call's record starts on
// the fresh line that write created.
func (ew *eventWriter) writeLine(record any) error {
	line, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal audit event: %w", err)
	}
	if ew.degraded {
		// The stream may still hold an unterminated fragment from
		// the failed write that degraded this writer. Only a write
		// that succeeds here restores the boundary this record —
		// the next complete one — needs to start on a line of its
		// own; another failure keeps holding records back.
		if _, err := ew.w.Write([]byte{'\n'}); err != nil {
			return fmt.Errorf("write audit event: %w", err)
		}
		ew.degraded = false
	}
	n, err := ew.w.Write(append(line, '\n'))
	if err != nil {
		// The reported error is the record write's own; the
		// boundary bookkeeping only decides what the stream looks
		// like afterwards.
		if n > 0 && n < len(line)+1 {
			// A nonzero partial write left an unterminated prefix on
			// the stream: patch it into one standalone bad line. If
			// the patch fails too, hold back later records until a
			// boundary write succeeds.
			if _, err := ew.w.Write([]byte{'\n'}); err != nil {
				ew.degraded = true
			}
		}
		// A zero-byte failure wrote nothing: the stream keeps its
		// boundary, so no patch — and no blank line — is needed.
		return fmt.Errorf("write audit event: %w", err)
	}
	return nil
}
