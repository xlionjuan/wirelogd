# Wirelogd

Wirelogd is a logging daemon for WireGuard. Since WireGuard itself does not log
the state of its peers (and, being UDP based, it has no concept of
"connection state"), Wirelogd relies on the latest completed handshake to
audit peer activity. The kernel records a handshake time only once a
handshake completes, and RX/TX traffic counters do not participate in any
decision, so every `peer_handshake_observed` record is evidence that the
peer completed a handshake at that moment — the first observed handshake
may be the session's initial establishment rather than a re-establishment,
and the other record kinds (timestamp anomalies, observation interruption
and resumption) are diagnostics, not handshake evidence. While there is
traffic the handshake should be renewed every 2 minutes, so routine rekeys
are suppressed: only the first observation of a valid handshake and a
handshake that follows a gap longer than the configured suppression
threshold (default 300 seconds) are reported as audit events.

Audit records are written to the daemon's standard output as JSON Lines, one
JSON object per line. [Audit events](docs/audit-events.md) documents the full record
schema, worked examples, and the migration guide
from the old JSON format. The record below shows the full shape; its
values are the unit tests' assertion values (`events_test.go`), chosen to
exercise every field rather than captured from a live run:

```
{"schema_version":1,"event":"peer_handshake_observed","reason":"first_observed_handshake","interface":"wg0","peer_public_key":"xr4lhgUWOQHTWf5rYTr2Ia0710xsCNaKAl8PtNTp3TQ=","handshake_at":"2025-01-01T00:01:30.123456789Z","observed_at":"2025-01-01T00:01:35.987654321Z","endpoint_observed":"[2001:db8::1]:51820","allowed_ips":["192.0.2.0/24","2001:db8:10::/64"],"after_observation_gap":true}
```

## Audit model

Wirelogd polls the kernel on a `-refresh`-second cadence (default 5): one
query-and-process round runs at a time, and every round, successful or
failed, is followed by one full wait of the refresh interval before the next
(#24). Each round queries the Linux kernel WireGuard interfaces in the
daemon's network namespace and uses the returned peers' latest completed
handshake times at full precision. A truncated Netlink dump that terminates
without a reported error can be accepted as a successful snapshot, omitting
peers without an interruption record; completeness is not guaranteed.

- **Startup baseline.** The first successful snapshot establishes the
  baselines and emits no handshake events, including when it is empty; a
  handshake already visible in that snapshot is not reported. Diagnostics
  can still appear around it: a query failure before the first success
  writes `observation_interrupted` and the resuming snapshot writes
  `observation_resumed`, and a clearly future timestamp is reported as a
  `future_timestamp` anomaly even in the baseline snapshot. A restart
  rebuilds the baselines from its own first successful snapshot, so
  handshakes already visible in that snapshot leave no record. The
  no-replay guarantee is scoped to that first successful snapshot: a
  handshake completed while the daemon was down but first seen in a
  later snapshot is reported then, as a `first_observed_handshake`
  carrying its original kernel timestamp, because the tracker has
  already primed by then.
- **Suppression.** Every observed handshake advances the peer's baseline.
  For a peer whose baseline is already a valid handshake, a record is
  selected only when the gap since the peer's previously observed handshake
  is strictly greater than the suppression threshold (`-timeout`, default
  300 seconds); a gap of at most the threshold — equal included — is
  suppressed without a record, so short reconnections within the threshold
  may be suppressed rather than reported. A peer whose baseline is still
  empty takes its first valid handshake as a first observation instead of
  the gap rule. A timestamp previously selected for an event and still
  retained for that peer is deduplicated even if its gap exceeds the
  threshold, for example after a backwards timestamp rebases the comparison.
  The timestamp is retained before the stdout write is attempted, so a
  failed write can leave an event missing without a later retry.
- **Coalescing.** A snapshot carries each peer's *latest* handshake, so
  several handshakes that happen between two polls coalesce into one
  timestamp; the intermediate ones leave no separate record.
- **Monitoring gaps.** A failed query writes one `observation_interrupted`
  record and keeps every peer's state. The first successful snapshot
  afterwards writes `observation_resumed`, and the handshake records from
  that snapshot carry `after_observation_gap: true`, because handshakes
  during the outage may have been coalesced or missed. This flag only
  reflects detected query failures, not an unreported truncated dump.
- **What a record does not say.** The kernel does not report who initiated
  a handshake, so the direction of a recorded handshake is unknown. There
  is no disconnect moment either: the absence of further records after a
  handshake is not a disconnect, and the last written `handshake_at` need
  not be the latest qualifying handshake or the peer's latest handshake:
  an audit write can fail.
- **Snapshot fields.** `endpoint_observed` and `allowed_ips` come from the
  current round's `Devices()` response, not necessarily from the handshake
  moment; the field notes in [Audit events](docs/audit-events.md#peer_handshake_observed)
  cover the `observed_at` sampling too.
- **Disappearing peers.** A peer absent from three consecutive successful
  snapshots loses its state — failed queries do not count as absences.
  When the peer reappears, a valid handshake already present in that
  snapshot is reported as a first observation, and later handshakes follow
  the suppression rule again.
- **Shutdown (once #24 is integrated).** While the general log destination
  is still opening, SIGINT or SIGTERM can exit with status 0 before any
  daemon records are written. After it opens, SIGINT and SIGTERM stop
  scheduling: no further round is started, the query already in flight is waited for —
  the WireGuard query cannot be cancelled and the loop sets no timeout on it —
  and that round's records are attempted before the daemon releases its
  resources. A genuinely stuck kernel dump would delay shutdown until it
  returns. A blocked audit write, synchronous general log write, or stderr
  diagnostic can also delay shutdown until it returns; failed audit writes
  are reported on stderr on a best-effort basis.

## Usage

`-version` prints the version embedded at build time; `just build` stamps it
from `git describe --always --dirty`, so the exact line varies with the
checkout:

```
# ./wirelogd -version
wirelogd version 3dc8eeb
```

Help and version run without WireGuard query permissions and without opening
the log destination (#24).

The full flag reference:

- `-config` — path to JSON configuration file
- `-debug` — enable debug logging
- `-log-destination` — logging destination, could be "stdout", "syslog" or a file path
- `-log-format` — logging format, could be "json" or "text"
- `-refresh` — refresh interval in seconds, default 5
- `-timeout` — handshake suppression threshold in seconds, default 300
- `-version` — show version

These are the documented flags and their first-release defaults, not a
capture of `-h` output: the flag package prints its own help listing,
whose exact layout and default rendering follow the first-release flag
registration (#24).

With the packaged unit's sandboxing in mind for `-log-destination` (#26):
`ProtectSystem=full` makes `/usr`, `/boot` and `/etc` read-only,
`PrivateTmp=yes` redirects `/tmp` and `/var/tmp` to per-service
directories, and `ProtectHome=yes` hides `/home`, `/root` and
`/run/user`. A file log destination must therefore live somewhere the
service can write and still see — under `/var`, for example, with
permissions for the `wirelogd` account. The daemon aborts at startup
when it cannot open its log destination, so the default `stdout` (JSON
Lines into the journal) is the supported setup for the packaged
service.

## Installation

### Sources

Build the binary first, then run the install recipe as root (#26):

```
$ just build
$ sudo just install          # default prefix: /usr/local
$ sudo just install /opt/wl  # the prefix is positional
```

The prefix must be a non-empty absolute path built from letters, digits
and the characters `/ . _ + -`, and it must not be `/` itself, start
with `//`, or resolve to `/` (a `/usr/..` prefix is rejected for that
reason); the recipes reject anything else with an error before
touching the system (#26). Only the literal `/usr` opts into the
distribution's `/usr/bin`: unless the prefix is literally `/usr`,
destination directories derived from it that resolve to `/usr/bin` or
inside it are rejected, including through symlinks — `/opt/wl` passes.
The prefix is interpolated into shell code, a sed
replacement and the unit's `ExecStart` line, so whitespace
(`wire log`), metacharacters (`a&b`), an empty value or a relative path
would otherwise corrupt the installation or produce a unit systemd
rejects, and a `/` or `//bin` prefix resolves into the distribution's
merged `/usr` tree (`//bin` is `/usr/bin`), writing over or deleting
package-managed files. The unit's sandboxing (see
[Usage](#usage)) also hides `/home`, `/root` and `/run/user` and gives
the service a private `/tmp` and `/var/tmp`, so while a prefix under
those trees is accepted, the service cannot execute the binary from
there — keep source-install prefixes under `/usr`, `/opt` or similar
trees.

The supported `/usr` prefix overlaps the Debian package's final
executable, manual page and sample configuration paths (#29). Installing
there can overwrite package-managed files, and uninstalling with that
prefix removes them (#26); avoid it when the Debian package is installed.

All source prefixes also install `/etc/systemd/system/wirelogd.service`,
which takes precedence over the Debian package's unit of the same name
(#26). Source uninstall removes that unit and, when systemd is running,
attempts to stop and disable the shared service even if the package
remains installed (#26).

The recipe installs the built executable, the manual page, the sample
configuration and the systemd unit, creates the `wirelogd` system
account when missing (adopting a pre-existing `wirelogd` account or
group of the same name), bootstraps the live configuration, and, when
systemd runs as PID 1, enables and starts the service (#26):

| Artifact | Path (default prefix) |
| --- | --- |
| executable | `/usr/local/bin/wirelogd` |
| manual page | `/usr/local/share/man/man1/wirelogd.1` |
| sample configuration | `/usr/local/share/wirelogd/config.json` |
| systemd unit | `/etc/systemd/system/wirelogd.service` |

The unit always goes to `/etc/systemd/system`, which every systemd searches
independently of the prefix; its `ExecStart` is rendered for the chosen
prefix, and the other artifacts move with it. Note that
`systemctl enable --now` starts the unit only when it is not already
active (#26): re-running the recipe or switching prefixes does not restart a
running service, so the old executable keeps running until you run
`systemctl restart wirelogd` (the `MainPID` procedure in
[docs/agents/verification.md](docs/agents/verification.md) proves the
switch).

The live configuration is `/etc/wirelogd/wirelogd.json` (#26). It is created
only when absent — a dangling symlink in its place counts as present
and is never replaced — and never overwritten, so re-installing or
upgrading preserves local configuration. An installation made with the
old layout — whose unit read `/etc/wirelogd/config.json` as its live
configuration — is migrated on the next `just install`: that file is
adopted as the live configuration when no live file exists yet,
keeping its own permissions and ownership (`cp -p`), and the mode of an
existing `/etc/wirelogd` directory is left untouched. The migration has
preconditions (#26): the configuration directory and the legacy file
must be real, root-owned paths writable only by root; when no live file
exists yet, a pending Debian migration must be completed or reconciled
before source installation; and a retry after an interrupted source
migration whose published copy differs from the legacy file stops the
install for manual reconciliation instead of overwriting either. The sample
itself is refreshed on re-install, so new defaults stay visible.

`just uninstall` removes the installed files, including the unit
file — with or without a running systemd manager (#26); like the
install recipe, it must run as root. Stopping and
disabling the service is attempted only when systemd runs as PID 1.
Without a manager, a wants symlink left by an earlier enable may remain
under `/etc/systemd/system/multi-user.target.wants/`. Even if it points
to the removed source unit, it can enable the Debian package's unit of
the same name at boot. Inspect the link and decide whether the packaged
service should remain enabled: preserve it if that is intended; otherwise
remove the `wirelogd.service` wants link, or disable the service once a
manager is available. Pass the same prefix you installed with
(`just uninstall /opt/wl`). It preserves the service account and the
live configuration.

### Debian package

The Debian package ships the executable to `/usr/bin/wirelogd`, the unit
to `/usr/lib/systemd/system/wirelogd.service`, the manual page to
`/usr/share/man/man1/wirelogd.1` and the sample configuration to
`/usr/share/wirelogd/config.json` (#29). The post-install script creates the
`wirelogd` system account and its group, adopting a pre-existing account
or group of the same name instead of failing, and bootstraps
`/etc/wirelogd/wirelogd.json` from the sample on first install (#26).

On first install the unit is enabled through `deb-systemd-helper` (#26): it
applies the preset policy when a `systemctl` is available (without one
it enables unconditionally), records its state and runs even without a
systemd manager. The service is started through `deb-systemd-invoke`,
which the `policy-rc.d` policy can veto and which only acts when
systemd runs as PID 1 (inside stock Debian containers that policy
denies the start by design).

Upgrades from the old layout — whose live configuration lived in
`/etc/wirelogd/config.json` as a regular package file — migrate that
file to `/etc/wirelogd/wirelogd.json` (#26): the preinst stages the old file — with
its directory metadata — as a private archive under
`/var/lib/.wirelogd-config-migration-v1` while the old file still
exists (the unpack of the new version deletes the old path, with no
new package file written in its place), and the postinst lands the
staged copy only when no live configuration exists, keeping the
file's own permissions and ownership. The stage survives an aborted
upgrade and a retry re-captures the old file as it is then, so a
half-finished upgrade never shadows edits the administrator made in
the meantime; an administrator-provided live file always wins. The
packaged sample under `/usr/share` refreshes on every upgrade; the
live configuration is never touched again.

Two configure stops are deliberate and admin-visible (#26). When systemd
runs as PID 1 and a unit override or drop-in still references the removed
`/etc/wirelogd/config.json`, configure stops with a diagnostic instead of
restarting the service into a missing-configuration failure: repoint the
override to `/etc/wirelogd/wirelogd.json`, then run
`dpkg --configure wirelogd` to complete the upgrade. And when the live
path itself is a symlink pointing at the removed legacy file, configure
stops too: the staged archive and the symlink are preserved, and the
administrator reconciles the paths manually — for example by restoring
the symlink's target — before retrying.

An upgrade never re-applies the preset policy (#26): the enable state the
administrator left on disk — the unit's wants symlink — is kept exactly
as-is and only registered with `deb-systemd-helper update-state`. That
registration is the upgrade-time guarantee; later helper invocations
honour the registered disk state instead of the preset only under the
conditions #26 documents — with a `systemctl` available, a later enable
follows the registered state, while without one the helper may rebuild
the wants symlink (disabling between the unpack and the configure
sticks, and so does enabling). The service restart goes through `deb-systemd-invoke
try-restart`, which only acts when systemd runs as PID 1, can be
vetoed by `policy-rc.d`, and only restarts a service that is running:
a stopped service stays stopped, and a disabled but running service
restarts like any other running service. The maintainer scripts
tolerate failures of the reload, state-registration and restart steps
(`|| true`) so a failed helper never fails the configure — confirm the
running state through the journal after upgrading.

Neither installation path requires `/etc/wireguard`, `setfacl` or a
sudoers rule (#26): the daemon queries the kernel over Netlink as the dedicated
`wirelogd` account, and the unit grants it exactly `CAP_NET_ADMIN` through
ambient capabilities.

> **Never set `NLDEBUG` for a production service:** it can leak WireGuard
> key material to stderr. The shipped unit removes it with
> `UnsetEnvironment=NLDEBUG` (#26); a process outside that unit or a unit copy
> without the directive has no such protection. See [Security notes](#security-notes).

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

A configuration file that cannot be read or parsed is a startup error.
Once #24 is integrated, an invalid or out-of-range duration produces a
clear startup error before the daemon starts monitoring: on the
supported amd64 and arm64 platforms the refresh interval must be
1 to 9,223,372,036 seconds and the suppression threshold
0 to 9,223,372,036 seconds — a negative threshold is rejected (#24)
because every gap would exceed it and suppress nothing, and the upper
bound keeps the conversion to nanoseconds from overflowing. A zero
threshold lets every positive time difference qualify as an event,
with the baseline, anomaly and deduplication rules still applying.

## Output and destinations

Audit records always go to stdout as JSON Lines; general logs follow
`-log-destination` and `-log-format` and share stdout by default. See
[destinations and modes](docs/audit-events.md#destinations-and-modes) for
stream separation, filtering and deployment responsibilities.

Under systemd, `journalctl -u wirelogd.service -f -o cat` prints unit
messages, including non-audit messages. Journald's `LineMax=` (default
48 KiB) can split a long record across messages, losing audit records
if fragments are skipped; record selection, fragment handling and the
collection strategy are covered in the destinations and modes notes
([journald.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html)).

## Security notes

- Wirelogd's own audit records, general log and projected debug output do
  not contain interface private keys or peer preshared keys. The projected
  snapshot has no fields for them; peer public keys do appear — they are the
  records' peer identity — in audit records and the debug dump alike.
  Failed queries are reported with the fixed classification
  `query_failed`, never with error text, which could otherwise quote raw
  control responses.
- Debug logging (`-debug`) dumps the projected snapshot — interface name,
  public key, endpoint, allowed CIDRs and handshake time only — to the
  general log.
- **Never set `NLDEBUG` on a production daemon.** The WireGuard query goes
  through the `github.com/mdlayher/netlink` package underneath wgctrl-go,
  which reads `NLDEBUG` as debug arguments: a non-empty value enables the
  netlink debugger, defaulting to level 1, and the level can be overridden.
  Wirelogd fails closed on this hazard: started with any non-empty
  `NLDEBUG` — including `level=0` — it refuses to start and exits with
  status 1 before any WireGuard query runs. The upstream hazard applies to
  whatever does run with it: level 1 or higher can write raw Netlink
  payloads to standard error, while `NLDEBUG=level=0` suppresses the
  message dumps. WireGuard
  device dumps can carry the interface private key and per-peer preshared
  keys, so `NLDEBUG` output is secret-bearing: keep it access-restricted,
  destroy it, and never forward it to the journal or a log shipper. The
  shipped unit removes `NLDEBUG` from the service environment with
  `UnsetEnvironment=NLDEBUG` (#26); a process started outside that unit
  gets no such guarantee. The dependency baseline (#25) records the
  hazard.

## Supported platforms

Wirelogd audits Linux kernel WireGuard interfaces in the daemon's network
namespace — one namespace per daemon. Devices that wgctrl-go reports as
userspace or unknown implementations are skipped. The WireGuard query
itself also contacts visible userspace devices before the projection
filters them out, so an unresponsive userspace control socket can delay
polling — and, once #24's orderly shutdown is integrated, shutdown too —
even though only kernel devices are audited (see
[Audit events](docs/audit-events.md)). Release builds target
Linux `amd64` and `arm64` (#29).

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
