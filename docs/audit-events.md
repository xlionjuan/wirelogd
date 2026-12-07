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
| `observed_at` | When the snapshot reporting the handshake was taken. |
| `endpoint_observed` | The peer's endpoint at observation time, UDP address form (IPv6 stays bracketed). For an IPv6 link-local endpoint the zone/scope ID cannot be recovered — wgctrl-go discards it — so the field alone does not identify the interface the address is scoped to. Omitted when the peer has no endpoint. |
| `allowed_ips` | The peer's allowed networks as complete CIDR strings, prefix length included. Omitted when the peer has none. |
| `after_observation_gap` | `true` when failed queries happened between the previous successful snapshot and this one. Omitted when false. |

An absent `endpoint_observed` or `allowed_ips` means the peer had no
endpoint or no allowed networks at observation time; it is not an
unknown value.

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
| `observed_at` | When the snapshot was taken. |

### `observation_interrupted`

A WireGuard query failed: monitoring is interrupted and peer state is
retained until a snapshot succeeds again. One record is written per
failed poll attempt.

| Field | Meaning |
| ----- | ------- |
| `schema_version` | Schema version, currently `1`. |
| `event` | `observation_interrupted`. |
| `observed_at` | When the failure was observed. |
| `error` | The fixed classification `query_failed`, never the error text: a wgctrl error chain can quote a raw control response verbatim, and those are excluded from every output. |

### `observation_resumed`

The first successful snapshot after one or more failed queries. The
handshake events from that snapshot carry `after_observation_gap`:
`true`, because handshakes during the interruption may have been
coalesced or missed.

| Field | Meaning |
| ----- | ------- |
| `schema_version` | Schema version, currently `1`. |
| `event` | `observation_resumed`. |
| `observed_at` | When the resuming snapshot was taken. |

## Field policy

Records contain only the fields listed above. Private keys, preshared
keys and raw control responses never appear: the projected snapshot
has no fields for them, so no code path can serialize them. The debug
dump of the full peer snapshot is marshaled only when debug logging is
enabled (`-debug`), and it carries only the interface name, public
key, endpoint, allowed CIDRs and handshake timestamp.

Failed queries get the same exclusion at their boundary: the
`observation_interrupted` record and the general log's
`WireGuard query failed` line both carry the fixed classification
`query_failed`, never the error text — the error text never appears
in any output. Wirelogd therefore does not record why a query failed;
diagnose the query with `wg` itself.

### NLDEBUG

The exclusions above hold for wirelogd's own output. The netlink
package underneath wgctrl reads the `NLDEBUG` environment variable of
its own: when it is set, that package logs raw kernel responses
straight to standard error — and the kernel's WireGuard GET response
can carry the interface private key and peer preshared keys — before
wgctrl decodes them and before the snapshot projection can exclude
them. No setting in wirelogd (`-debug` included) can intercept or
filter that output. Wirelogd therefore fails closed: it refuses to
start when `NLDEBUG` is set, with an error that points at this
section. Unset `NLDEBUG` in the daemon's environment (the systemd
unit's `Environment=`, or the deployment equivalent) to run wirelogd;
this is a deployment requirement, not a configuration option.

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

Each failed write is reported once on standard error as one
plain-text line naming the record kind and the error — best effort:
if stderr is broken as well, there is nowhere left to report and the
line is dropped. For example:

    wirelogd: failed to write observation_interrupted record: write audit event: write /dev/stdout: broken pipe

The report goes to stderr directly, not through the general log
destination: every `-log-destination` may be the same broken stdout
the audit write failed on, so the report cannot depend on the general
log writer succeeding. Standard error carries diagnostics only.

Broken pipes do not kill the daemon: SIGPIPE is ignored, so a write
to a pipe without a reader returns `EPIPE` to the writer — reported
like any write error — instead of terminating the process. A full
pipe with a live reader behaves differently: the write blocks until
the consumer drains the pipe, no error is returned and nothing is
reported, and the daemon then waits on that write. Consumers should
keep draining stdout.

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
- Retention, rotation, indexing and forwarding are owned by the
  deployment environment (journald, rsyslog or a log shipper).
  Wirelogd does not rotate, index or forward anything.

## Migrating old JSON consumers

Previous releases reported peer activity as slog records whose `peer`
attribute held the peer data escaped inside a JSON string, with a
`state` of `active` or `inactive`:

```json
{"level":"info","peer":"{\"interface\":\"wg0\",\"public_key\":\"...\",\"endpoint\":\"...\",\"allowed_ips\":[\"192.0.2.10\",\"2001:db8:10::2\"]}","state":"active","time":"2022-06-12T11:28:01+02:00"}
```

The first release replaces that output (#23):

- Peer activity is now `peer_handshake_observed` records with the audit
  fields at the top level. There is no `state` field:
  classification moved to `reason`. A peer observed for the first
  time reports `first_observed_handshake`, and a handshake that
  follows a gap longer than the suppression threshold reports
  `after_handshake_gap`. The first snapshot after startup only
  establishes the baselines, so a handshake already visible there
  produces no record; routine rekeys within the threshold are
  likewise suppressed without one. Inactivity transitions are no
  longer inferred: the last recorded `handshake_at` is the last
  handshake that met the audit conditions and was written, not the
  peer's latest handshake.
- Field mapping: `peer.interface` maps to `interface`;
  `peer.public_key` to `peer_public_key`; `peer.endpoint` to
  `endpoint_observed`; `peer.allowed_ips` to `allowed_ips` (an array of
  complete CIDRs instead of bare addresses). The old log `time` is a
  separate matter: it was the moment the log line was emitted, not a
  kernel handshake time, and it has no exact counterpart.
  `observed_at`, the snapshot time, is the closest equivalent;
  `handshake_at` is new information — the kernel's handshake
  timestamp, which the old output never carried.
- Consumers that read peer activity from a `-log-destination syslog`
  or file destination must read stdout instead: audit records no
  longer follow `-log-destination`.
- Consumers that parsed every line of stdout must select records by
  the `event` key: under the default destination, general log lines
  share the stream.
