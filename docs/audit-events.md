# Audit events

Wirelogd emits audit records as JSON Lines: one JSON object per line,
newline-terminated, on the daemon's standard output. Every record is a
self-contained object with `schema_version` and `event` keys, so a
consumer can parse and index each line directly, without unescaping
peer data embedded in a string.

Audit records are separate from the general log lines (startup,
shutdown, query failures). General lines go to the configured
`-log-destination` with the configured `-log-format` and never carry
audit fields; audit records never carry log scaffolding such as
`level` or a message. A failed audit write is reported on standard
error as plain text — never through the general log destination and
never on stdout.

## Schema

Every record carries `schema_version` (currently the number `1`) and
`event`. Timestamps are UTC RFC 3339 with available nanosecond
precision, for example `2025-01-01T00:01:30.123456789Z`; trailing
fractional zeros are trimmed.

### `peer_handshake_observed`

One handshake worth auditing.

| Field | Meaning |
| ----- | ------- |
| `schema_version` | Schema version, currently `1`. |
| `event` | `peer_handshake_observed`. |
| `reason` | Why the handshake was emitted: `first_observed_handshake` or `after_handshake_gap`, the state model's values. |
| `interface` | WireGuard interface name. |
| `peer_public_key` | Peer public key in base64. |
| `handshake_at` | The kernel's handshake timestamp at full precision. |
| `observed_at` | The daemon's clock sampled after the `Devices()` query returned successfully. |
| `endpoint_observed` | The peer's endpoint from that query's snapshot, in UDP address form (IPv6 stays bracketed). For an IPv6 link-local endpoint the zone/scope ID cannot be recovered — the wgctrl-go Linux parser discards it — so the field alone does not identify the interface the address is scoped to. Omitted when the peer has no endpoint. |
| `allowed_ips` | The peer's allowed networks from that query's snapshot, as complete CIDR strings, prefix length included. Omitted when the peer has none. |
| `after_observation_gap` | `true` when detected query failures happened between the previous successful snapshot and this one. Omitted when false; an unreported truncated dump does not set it. |

An absent `endpoint_observed` or `allowed_ips` means the query's snapshot
reported no endpoint or no allowed networks for the peer; it is not an
unknown value. These fields need not reflect the handshake moment, and
`observed_at` is not the exact time the kernel obtained the endpoint.

The two records below were captured from a live run on a setup with two
kernel WireGuard interfaces; both records are from the wg0 interface, and
the suppression threshold was lowered to 5 seconds. The observed handshake
timestamps are about 121 seconds apart, producing a gap event:

```json
{"schema_version":1,"event":"peer_handshake_observed","reason":"first_observed_handshake","interface":"wg0","peer_public_key":"NpmkklWMRlPLQr/cMPDHyk0rdZtgJcLe1UYy0Wshyi8=","handshake_at":"2026-12-01T00:39:47.386248462Z","observed_at":"2026-12-01T00:39:47.390013919Z","endpoint_observed":"127.0.0.1:20001","allowed_ips":["10.99.0.2/32"]}
{"schema_version":1,"event":"peer_handshake_observed","reason":"after_handshake_gap","interface":"wg0","peer_public_key":"NpmkklWMRlPLQr/cMPDHyk0rdZtgJcLe1UYy0Wshyi8=","handshake_at":"2026-12-01T00:41:48.248525629Z","observed_at":"2026-12-01T00:41:48.521907008Z","endpoint_observed":"127.0.0.1:20001","allowed_ips":["10.99.0.2/32"]}
```

Read the first record as: the peer `NpmkklW…` of interface `wg0` completed
a handshake the kernel stamped at `00:39:47.386248462`, and the poll that
reported it sampled its observation clock at `00:39:47.390013919` — about
four milliseconds later, because the kernel stamps the handshake and the
daemon samples its observation clock separately. The second record is the
same peer about 121 seconds later, a cadence consistent with routine
rekeying but not proof of its cause or direction. The observed gap exceeds
the experiment's 5-second threshold, so the handshake was recorded again with `reason`
`after_handshake_gap`.

### `peer_handshake_anomaly`

An anomalous peer timestamp observation. Anomalies never emit a
handshake event; the observed value still becomes the peer's new
baseline, so later handshakes are recorded normally.

| Field | Meaning |
| ----- | ------- |
| `schema_version` | Schema version, currently `1`. |
| `event` | `peer_handshake_anomaly`. |
| `diagnostic` | `backwards_timestamp`, `future_timestamp` or `handshake_reset`, the state model's values. |
| `interface` | WireGuard interface name. |
| `peer_public_key` | Peer public key in base64. |
| `handshake_at` | The anomalous observed timestamp. Omitted for `handshake_reset`, where the kernel reported no completed handshake at all. |
| `baseline_at` | The baseline the anomaly replaced. Omitted when the peer had no baseline yet. |
| `observed_at` | The daemon's clock sampled after the `Devices()` query returned successfully. |

### `observation_interrupted`

A WireGuard query failed: monitoring is interrupted and peer state is
retained until a snapshot succeeds again. One record is written per
failed poll attempt. The example shows the record shape with the unit
tests' assertion values (`events_test.go`), not a captured run:

| Field | Meaning |
| ----- | ------- |
| `schema_version` | Schema version, currently `1`. |
| `event` | `observation_interrupted`. |
| `observed_at` | When the failure was observed. |
| `error` | The fixed classification `query_failed`, never the error text: a wgctrl error chain can quote a raw control response verbatim, which Wirelogd excludes from its own audit and general logs. |

```json
{"schema_version":1,"event":"observation_interrupted","observed_at":"2025-01-01T00:02:00Z","error":"query_failed"}
```

### `observation_resumed`

The first successful snapshot after one or more failed queries. The
handshake events from that snapshot carry `after_observation_gap`:
`true`, because handshakes during the interruption may have been
coalesced or missed. Like the interrupted example above, the record
below shows the unit tests' assertion values (`events_test.go`):

| Field | Meaning |
| ----- | ------- |
| `schema_version` | Schema version, currently `1`. |
| `event` | `observation_resumed`. |
| `observed_at` | The daemon's clock sampled after the resuming `Devices()` query returned successfully. |

```json
{"schema_version":1,"event":"observation_resumed","observed_at":"2025-01-01T00:03:00Z"}
```

## Field policy

Records contain only the fields listed above. Wirelogd's own audit,
general log and projected debug output exclude interface private keys,
peer preshared keys and raw control responses: the projected snapshot
has no fields for them. The debug dump of the full peer snapshot is
marshaled only when debug logging is
enabled (`-debug`), and it carries only the interface name, public
key, endpoint, allowed CIDRs and handshake timestamp.

Failed queries get the same exclusion at their boundary: the
`observation_interrupted` record and the general log's
`WireGuard query failed` line both carry the fixed classification
`query_failed`, never the error text. Wirelogd therefore does not record
why a query failed; diagnose the query with `wg` itself.

One environment variable can defeat the exclusion in practice: a
non-empty `NLDEBUG` enables the netlink debugger underneath the
WireGuard query, and level 1 or higher can write raw netlink payloads —
which can carry the interface private key and peer preshared keys — to
standard error, while `NLDEBUG=level=0` suppresses the message dumps.
Wirelogd fails closed on this hazard: started with any non-empty
`NLDEBUG` — including `level=0` — it refuses to start and exits with
status 1 before any WireGuard query runs. Never set `NLDEBUG` on a
production daemon, and treat any output produced with it as
secret-bearing; the [security notes in the
README](../README.md#security-notes) carry the full hazard treatment
(#25, #26).

## Write failures

A record that cannot be written — for example when stdout is closed,
or is a pipe whose reader has exited — never stops the daemon, and a
failed write can still leave a mark: the write may have accepted part
of the record before failing. The writer tracks the line boundary by
the bytes each write actually accepted. A partial record is patched
with one standalone newline, so the residual prefix stays one bad
line a consumer can skip — but the already-written half line itself
cannot be recalled. When that patch fails too, the writer holds back
every further record, reporting each as a failed write, until a
boundary write succeeds again; the next record then starts on the
new line that write created. A write that fails before accepting any
byte leaves nothing on the stream: no blank line is inserted.

The state model retains a handshake timestamp when it selects an event,
before attempting the stdout write. If that write fails, the missing
event may not be retried: a later observation of the same timestamp can
be deduplicated while it remains in the peer's retained history.

Each failed write is reported once on standard error as one
plain-text line naming the record kind and the error — best effort:
if stderr is broken as well, there is nowhere left to report and the
line is dropped. For example:

    wirelogd: failed to write observation_interrupted record: write audit event: write /dev/stdout: broken pipe

The report goes to stderr directly, not through the general log
destination: every `-log-destination` may be the same broken stdout
the audit write failed on, so the report cannot depend on the general
log writer succeeding. Wirelogd writes these diagnostics to standard
error; dependency debug output can also appear there if enabled.

Broken pipes do not kill the daemon: SIGPIPE is ignored, so a write
to a pipe without a reader returns `EPIPE` to the writer — reported
like any write error — instead of terminating the process. A full
pipe with a live reader behaves differently: the write blocks until
the consumer drains the pipe, no error is returned and nothing is
reported, and the daemon then waits on that write. Once #24's orderly
shutdown is integrated, a stop signal also waits for the blocked audit
write to return. Synchronous general log writes and stderr diagnostics can
block shutdown too. While the general log destination is still opening,
SIGINT or SIGTERM can instead exit with status 0 before daemon records are
written. Consumers should keep draining stdout and other output destinations.

Shutdown waits for an in-flight WireGuard query to finish (#24);
wgctrl-go's query has no cancellation or deadline imposed by wirelogd.
On Linux, wgctrl-go's `Devices()` also queries visible userspace devices
before wirelogd projects them out, so an unresponsive userspace control
socket can delay polling — and, once that shutdown is integrated, the
shutdown wait as well — even when only kernel devices are audited.
There is no fixed deadline on the query or the shutdown.

## Destinations and modes

- Audit records always go to standard output, always as JSON Lines.
  `-log-format` does not change them.
- `-log-destination stdout` (the default): general log lines share
  stdout with the audit records. With the default `-log-format json`
  every line on stdout is a JSON object as long as each write
  completes normally; a failed write can leave one truncated bad line
  (see Write failures). Audit records are the lines with an `event`
  key, general lines the ones with `level`. General lines never carry
  an `event` key, and audit write failures are reported on stderr —
  never on stdout — so keying on `event` alone cannot misclassify a
  general line. The sharing has a limit the audit writer cannot
  repair: the general log is written by its own slog handler,
  without the audit writer's line-boundary tracking, so a failed
  general log write can truncate its line and whatever follows on
  the shared stream — including the start of the next audit record.
  Consumers who need every stdout line parseable should send the
  general log elsewhere with `-log-destination syslog` or a file
  path. The sharing has one limit in the other direction, which the
  audit writer cannot repair either: when a failed audit write's
  newline patch fails too, the audit writer holds back its own
  records, but the general log keeps writing — the general log line
  that follows is appended to the residual half line, so that one
  general log line is glued onto the bad line and a line-oriented
  consumer loses it (see Write failures).
- `-log-destination syslog` or a file path: general log lines go there
  and stdout carries only audit records. The file and stdout must be
  different destinations: if stdout is redirected to the very file
  the general log has open for appending, the two writers hold
  independent file descriptors and write at independent offsets, so
  an audit write can overwrite general log content while both writes
  report success. Point them at different files.
- `-log-format text` turns the general log lines into non-JSON
  text; audit records stay JSON Lines. Under the default
  `-log-destination stdout` the shared stream then mixes text log
  lines with audit JSON, and a consumer that parses every stdout
  line as JSON will trip on the text lines. Audit consumers should
  send the general log elsewhere with `-log-destination syslog` or
  a file path and keep stdout purely audit records.
- Under systemd the journal receives the stdout JSON Lines. Read them back
  with `journalctl -u wirelogd.service -f -o cat`, which prints each
  journal message's text, one message per line; `-u` selects every message
  of the unit, so general log lines (under the default shared stdout),
  stderr diagnostics and systemd's own service messages can appear too.
  Journald's `LineMax=` can split a long stdout record across messages
  (default 48 KiB); skipping unparseable fragments can lose an audit record.
  Configure the limit and collection strategy for the largest expected
  records. Filter identified non-audit messages and select records by their
  `event` and `schema_version` keys; monitor and handle unparseable messages
  as possible fragments or lost records instead of silently discarding them.
  The journal's retention and rate limits are configured in journald.conf.
- Retention, rotation, indexing, forwarding and access control are owned
  by the deployment environment (journald, rsyslog or a log shipper).
  Wirelogd does not rotate, index or forward anything.

## Migrating old JSON consumers

Previous releases reported peer activity as slog records whose `peer`
attribute held the peer data escaped inside a JSON string, with a
`state` of `active` or `inactive`. The old record below is a format
illustration: the `...` values stand for the real key and endpoint
elided here, and the timestamp comes from the old documentation's
example:

```json
{"level":"info","peer":"{\"interface\":\"wg0\",\"public_key\":\"...\",\"endpoint\":\"...\",\"allowed_ips\":[\"192.0.2.10\",\"2001:db8:10::2\"]}","state":"active","time":"2022-06-12T11:28:01+02:00"}
```

In the first-release schema the same activity is one self-contained JSON
object per line. The two records are a schema comparison, not one
captured run converted; the new-format record below shows the shape with
the unit tests' assertion values (`events_test.go`):

```json
{"schema_version":1,"event":"peer_handshake_observed","reason":"after_handshake_gap","interface":"wg0","peer_public_key":"xr4lhgUWOQHTWf5rYTr2Ia0710xsCNaKAl8PtNTp3TQ=","handshake_at":"2025-01-01T00:01:30.123456789Z","observed_at":"2025-01-01T00:01:35.987654321Z","endpoint_observed":"[2001:db8::1]:51820","allowed_ips":["192.0.2.0/24","2001:db8:10::/64"],"after_observation_gap":true}
```

Select a parsing mode by `schema_version` and read it before any other
field: version `1` is the first-release schema, which the first release
may still change (#23); a consumer should follow the version rather
than assume a fixed field set.

The first release replaces that output (#23):

- Peer activity is now `peer_handshake_observed` records with the audit
  fields at the top level. There is no `state` field:
  classification moved to `reason`. A peer observed for the first
  time with a valid handshake, or an already tracked peer changing from an
  empty handshake to a valid one (including after a reset), reports
  `first_observed_handshake`. An `after_handshake_gap` event requires a
  gap longer than the suppression threshold, but that alone does not
  guarantee an event: a timestamp previously selected for an event and
  still retained for that peer is deduplicated, including after a
  backwards timestamp rebases the comparison. Selection precedes the
  stdout write, so a failed write can leave an event missing without a
  later retry. The first snapshot after startup only establishes the
  baselines, so a handshake already visible there produces no handshake
  event. The baseline can still produce a future timestamp anomaly or an
  observation-resumed diagnostic after failures; routine rekeys within
  the threshold are likewise suppressed. Inactivity transitions are no
  longer inferred: the last recorded `handshake_at` is the last handshake
  that met the audit conditions and was written, not the peer's latest
  handshake.
- Field mapping: `peer.interface` maps to `interface`;
  `peer.public_key` to `peer_public_key`; `peer.endpoint` to
  `endpoint_observed`; `peer.allowed_ips` to `allowed_ips` (an array of
  complete CIDRs instead of bare addresses). The old log `time` is a
  separate matter: it was the moment the log line was emitted, not a
  kernel handshake time, and it has no exact counterpart.
  `observed_at`, sampled after the snapshot query succeeds, is the closest
  equivalent; `handshake_at` is new information — the kernel's handshake
  timestamp, which the old output never carried.
- Consumers that read peer activity from a `-log-destination syslog`
  or file destination must read stdout instead: audit records no
  longer follow `-log-destination`.
- Consumers that parsed every line of stdout must select records by
  the `event` key: under the default destination, general log lines
  share the stream.
