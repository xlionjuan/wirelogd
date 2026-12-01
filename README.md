# Wirelogd

Wirelogd is a logging daemon for WireGuard. Since WireGuard itself does not log
the state of its peers (and since it is UDP based so there is no concept of
"connection state"), Wirelogd relies on the latest completed handshake to
audit peer activity. The kernel records a handshake time only once a
handshake completes, so every written record is evidence that the peer's
session was re-established at that moment, and RX/TX traffic counters do not
participate in any decision. While there is traffic the handshake should be
renewed every 2 minutes, so routine rekeys are suppressed: only the first
observation of a valid handshake and a handshake that follows a gap longer
than the configured suppression threshold (default 300 seconds) are reported
as audit events.
The first snapshot after startup only establishes the baselines, so a handshake
already present then is not reported as a first observation.

Audit records are written to the daemon's standard output as JSON Lines, one
JSON object per line. `docs/audit-events.md` documents the full record
schema, worked examples taken from real output, and the migration guide
from the old JSON format. Raw daemon output looks like this:

```
{"schema_version":1,"event":"peer_handshake_observed","reason":"first_observed_handshake","interface":"wg0","peer_public_key":"xr4lhgUWOQHTWf5rYTr2Ia0710xsCNaKAl8PtNTp3TQ=","handshake_at":"2025-01-01T00:01:30.123456789Z","observed_at":"2025-01-01T00:01:35.987654321Z","endpoint_observed":"[2001:db8::1]:51820","allowed_ips":["192.0.2.0/24","2001:db8:10::/64"],"after_observation_gap":true}
```

## Audit model

Wirelogd polls the kernel every `-refresh` seconds (default 5) and reads one
snapshot of every Linux kernel WireGuard interface in the daemon's network
namespace. Each peer appears with its latest completed handshake time at
full precision.

- **Startup baseline.** The first successful snapshot establishes the
  baselines and emits nothing, including when it is empty. A handshake
  already visible in that snapshot is not reported.
- **Suppression.** Every observed handshake advances the peer's baseline,
  but a record is written only when the gap since the peer's previously
  observed handshake is strictly greater than the suppression threshold
  (`-timeout`, default 300 seconds). A gap of at most the threshold — equal
  included — is suppressed without a record, so short reconnections within
  the threshold never appear.
- **Coalescing.** A snapshot carries each peer's *latest* handshake, so
  several handshakes that happen between two polls coalesce into one
  timestamp; the intermediate ones leave no separate record.
- **Monitoring gaps.** A failed query writes one `observation_interrupted`
  record and keeps every peer's state. The first successful snapshot
  afterwards writes `observation_resumed`, and the handshake records from
  that snapshot carry `after_observation_gap: true`, because handshakes
  during the outage may have been coalesced or missed.
- **What a record does not say.** The kernel does not report who initiated
  a handshake, so the direction of a recorded handshake is unknown. There
  is no disconnect moment either: the absence of further records after a
  handshake is not a disconnect, and the last written `handshake_at` is the
  last handshake that met the audit conditions, not necessarily the peer's
  latest one.
- **Observation-time fields.** `endpoint_observed` and `allowed_ips` are the
  values the snapshot reported at observation time, not values from the
  moment of the handshake.
- **Disappearing peers.** A peer absent from three consecutive snapshots
  loses its state; when it reappears, its next handshake counts as a first
  observation again.

## Usage

```
# wirelogd -h
Usage of ./wirelogd:
  -config string
        path to JSON configuration file
  -debug
        enable debug logging
  -log-destination string
        logging destination, could be "stdout", "syslog" or a file path (default "stdout")
  -log-format string
        logging format, could be "json" or "text" (default "json")
  -refresh int
        refresh interval in seconds
  -timeout int
        handshake suppression threshold in seconds
  -version
        show version
```

`-version` prints the version embedded at build time; `just build` stamps it
from `git describe`:

```
# wirelogd -version
wirelogd version 4501768
```

Help and version run without WireGuard query permissions and without opening
the log destination (#24).

## Installation

### Build from source

```
$ git clone <repo-url> <dest-path>
$ cd <dest-path>
$ just build
```

`just build` produces `./wirelogd`; building itself needs no WireGuard
permissions.

### Install from source

`just install` installs the executable, the sample configuration, the
manual page and the systemd unit. It uses the existing build product: the
recipe stops and asks for `just build` first when the binary is missing.
The executable, the sample configuration and the manual page go under the
default prefix, or a custom prefix passed to the recipe, while the unit
always goes to `/etc/systemd/system`, which every systemd searches
independently of the prefix, with `ExecStart` rendered for the chosen
prefix (#26). The live configuration `/etc/wirelogd/wirelogd.json` is
created from the sample only when absent, so re-installing or upgrading
preserves it. A fresh installation and an upgrade on a supported Debian
system succeed without `/etc/wireguard`, without `setfacl` and without a
pre-existing service account (#26).

### systemd service

The service runs as a dedicated `wirelogd` account with the required Linux
kernel query permission — the shipped unit grants `CAP_NET_ADMIN`, which the
kernel's `WG_CMD_GET_DEVICE` operation is governed by ([kernel query
permissions](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireguard/netlink.c#L610-L634)).
Installation needs neither the old sudoers snippet nor read access to the
WireGuard key configuration under `/etc/wireguard`, and the service
environment keeps raw Netlink debug output out of the logs (#26).

Under systemd the daemon's stdout JSON Lines arrive in the journal.
`journalctl -u wirelogd.service -f -o cat` streams each record as one line.

### Debian package

`.goreleaser.yml` packages a `deb` carrying the same artifacts under their
packaged paths — `/usr/bin/wirelogd`, `/etc/wirelogd/config.json`,
`/lib/systemd/system/wirelogd.service` and
`/usr/share/man/man1/wirelogd.1` — for Linux `amd64` and `arm64`.

## Configuration

Wirelogd can take a JSON configuration file via the `-config` command-line
flag. The sample configuration `contrib/config.json` carries the default
values:

```json
{
  "debug": false,
  "log_destination": "stdout",
  "log_format": "json",
  "refresh": 5,
  "timeout": 300
}
```

Keys absent from the file keep their defaults. `refresh` is the polling
interval in seconds and `timeout` is the handshake suppression threshold in
seconds — the 5-second and 300-second defaults above.

Configuration precedence is, by lowest (most easily overridden) to highest
(overrides all others):

- hard-coded defaults
- configuration file
- command-line arguments passed explicitly

A configuration file that cannot be read or parsed is a startup error, and
an invalid or overflowing duration produces a clear startup error (#24); a
suppression threshold whose conversion to nanoseconds would overflow is
rejected before the daemon starts monitoring.

## Output and destinations

- Audit records always go to the daemon's standard output, always as JSON
  Lines. `-log-destination` and `-log-format` do not change them.
- The general log (startup, shutdown, query failures) follows
  `-log-destination` and `-log-format`. With the default
  `-log-destination stdout` it shares the stream with the audit records;
  consumers that need every stdout line parseable should send the general
  log to syslog or a file path, and select records by their `event` key
  (see `docs/audit-events.md`).
- Retention, rotation, indexing, forwarding and access control are
  deployment responsibilities: wirelogd only writes the records and leaves
  storage to journald, rsyslog or a log shipper. The journal's own retention
  and rate limits are configured in
  [journald.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html).

## Security notes

- No key material appears in any output. The projected snapshot has no
  fields for interface private keys or peer preshared keys, so no code path
  can serialize them. Failed queries are reported with the fixed
  classification `query_failed`, never with error text, which could
  otherwise quote raw control responses.
- Debug logging (`-debug`) dumps the projected snapshot — interface name,
  public key, endpoint, allowed CIDRs and handshake time only — to the
  general log.
- **Never set `NLDEBUG` on a production daemon.** The WireGuard query goes
  through the `github.com/mdlayher/netlink` package underneath wgctrl-go,
  which parses a non-empty `NLDEBUG` environment variable and then logs
  every Netlink message, payload included, to standard error. WireGuard
  device dumps can carry the interface private key and per-peer preshared
  keys, so `NLDEBUG` output is secret-bearing: keep it access-restricted,
  destroy it, and never forward it to the journal or a log shipper. The
  dependency baseline (#25) records the hazard, and deployment verification
  (#26) checks that the service environment does not set `NLDEBUG`.

## Supported platforms

Wirelogd audits Linux kernel WireGuard interfaces in the daemon's network
namespace — one namespace per daemon. Devices that wgctrl-go reports as
userspace or unknown implementations are skipped. Release builds target
Linux `amd64` and `arm64`.

## Development

Build, test, and check the project with `just`:

```
$ just build
$ just test
$ just lint
$ just verify   # full pipeline: CI checks plus module verification
```

CI (`.github/workflows/ci.yml`) runs these same recipes on pushes to `main`
and on pull requests; the E2E workflow is manual-only. See
`docs/agents/verification.md` for the full recipe list, the local and CI
entry points, and the recipe-to-job mapping.
