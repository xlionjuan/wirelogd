# Wirelogd

Wirelogd is a lightweight Linux kernel WireGuard peer connection logger. Because
WireGuard is stateless over UDP and does not log peer session transitions,
wirelogd polls Linux kernel WireGuard interfaces in the current network
namespace via `LastHandshakeTime`, tracks `active` and `inactive` state
transitions, and emits flat structured JSON lines to `stdout` for `journald` (or
`syslog`, file, or `text` output via configuration or CLI flags).

## Example output

Follow logs with `journalctl` (`-o cat` prints the raw JSON lines):

```sh
journalctl -u wirelogd.service -f -o cat
```

```json
{"time":"2026-12-14T10:00:00Z","level":"INFO","msg":"start wirelogd"}
{"time":"2026-12-14T10:00:00Z","level":"INFO","msg":"peer active","state":"active","interface":"wg0","public_key":"xr4lhgUWOQHTWf5rYTr2Ia0710xsCNaKAl8PtNTp3TQ=","endpoint":"203.0.113.162:51820","allowed_ips":["192.0.2.119/32","2001:db8::119/128"],"last_handshake":"2026-12-14T09:59:58Z"}
{"time":"2026-12-14T10:05:05Z","level":"INFO","msg":"peer inactive","state":"inactive","reason":"timeout","interface":"wg0","public_key":"xr4lhgUWOQHTWf5rYTr2Ia0710xsCNaKAl8PtNTp3TQ=","endpoint":"203.0.113.162:51820","allowed_ips":["192.0.2.119/32","2001:db8::119/128"],"last_handshake":"2026-12-14T09:59:58Z"}
```

`endpoint`, `allowed_ips`, and `last_handshake` are omitted when empty or zero
(for example, `last_handshake` is omitted when `reason` is `"handshake_reset"`).

## Connection-state semantics

- **Startup**: already-active peers (`LastHandshakeTime` within `timeout`) emit
  an initial `peer active` event.
- **Routine rekeys**: WireGuard handshakes (~120s while traffic flows) remain
  silent while the peer stays within `timeout` (default `300s`, polled every
  `refresh` default `5s`).
- **Inactive transitions**: emitted when a peer's handshake exceeds `timeout`
  (`reason: "timeout"`), resets to zero (`reason: "handshake_reset"`), or is
  absent from 3 consecutive successful snapshots (`reason: "peer_removed"`).
- **Clock skew & query errors**: timestamps more than `1s` ahead of the
  observation time are ignored to guard against backward clock jumps; transient
  WireGuard query errors preserve state and retry on the next tick.

## Usage

```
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
    	refresh interval in seconds (default 5)
  -timeout int
    	wireguard handshake timeout in seconds (default 300)
  -version
    	show version
```

`-h` (`-help`) and `-version` need no config file, `NLDEBUG` check, log
destination, or WireGuard permissions (`-version` prints `wirelogd version <version>`).

## Installation

### Release packages and archives

Release `.deb`, `.rpm`, and `.tar.gz` artifacts target `linux/amd64` and
`linux/arm64`.

- **`.deb` / `.rpm` packages**: install the binary to `/usr/bin/wirelogd`, the
  systemd unit to `/usr/lib/systemd/system/wirelogd.service`, the man page to
  `/usr/share/man/man1/wirelogd.1`, and `/etc/wirelogd/config.json` (marked
  `config|noreplace` so upgrades preserve user configuration), and create the
  unprivileged `wirelogd` system account.
- **`.tar.gz` archives**: bundle `wirelogd`, `README.md`, `LICENSE`,
  `man/wirelogd.1`, `contrib/config.json`, and `contrib/wirelogd.service`
  (configured for `/usr/bin/wirelogd` and `/etc/wirelogd/config.json`).

### From source

```sh
just build
sudo just install
```

`just install` defaults to `/usr/local` (installing `/usr/local/bin/wirelogd`,
rewriting `ExecStart` in `/etc/systemd/system/wirelogd.service`, creating the
`wirelogd` system account if missing, and preserving an existing
`/etc/wirelogd/config.json`). Pass a positional prefix to install elsewhere, or
uninstall later (removing installed files while preserving
`/etc/wirelogd/config.json` and the `wirelogd` account):

```sh
sudo just install /opt/wirelogd
sudo just uninstall /opt/wirelogd
```

## Configuration

Sample `/etc/wirelogd/config.json` (`contrib/config.json`) with default values:

```json
{
  "debug": false,
  "log_destination": "stdout",
  "log_format": "json",
  "refresh": 5,
  "timeout": 300
}
```

- `log_destination`: `"stdout"`, `"syslog"`, or a writable file path.
- `log_format`: `"json"` or `"text"`.
- `refresh`: polling interval in seconds (minimum `1`).
- `timeout`: handshake inactivity timeout in seconds (minimum `0`).

Precedence from lowest to highest: hard-coded defaults -> configuration file
(`-config`) -> explicit CLI flags.

## Security & Dependencies

- **Least-privilege systemd unit**: `wirelogd.service` runs as the dedicated
  unprivileged `wirelogd` account with only `CAP_NET_ADMIN`
  (`CapabilityBoundingSet=CAP_NET_ADMIN`, `AmbientCapabilities=CAP_NET_ADMIN`)
  and systemd sandboxing — it does not require root privileges or access to
  `/etc/wireguard`.
- **`NLDEBUG` hazard**: `mdlayher/netlink` dumps raw Netlink kernel replies
  (which include WireGuard interface private and peer preshared keys) directly
  to `stderr` if `NLDEBUG` is set. `wirelogd` refuses to start if `NLDEBUG` is
  non-empty, and `wirelogd.service` sets `UnsetEnvironment=NLDEBUG`.
- **Toolchain & dependencies**: CI builds and tests with Go `1.27.5` while
  `go.mod` specifies `go 1.23.0` as the minimum language compatibility floor.
  The single direct runtime dependency is `golang.zx2c4.com/wireguard/wgctrl`
  (`github.com/google/go-cmp` is test-only); `wirelogd` never reads private or
  preshared keys into its snapshots. Note that `wgctrl-go`'s Linux client
  probes both kernel Netlink and `/var/run/wireguard/*.sock` userspace sockets,
  so an unreadable or unresponsive userspace socket on the same host can cause
  queries to fail.
- **Vulnerability scanning**: `just vulncheck` (`govulncheck`) confirms `0`
  reachable vulnerabilities in `wirelogd` code (uncalled package- or
  module-level findings in indirect dependencies do not fail symbol-level
  verification and are tracked separately via routine dependency updates).

## Development & Release

```sh
just verify           # mod-tidy, deps, fmt-check, vet, lint, build, test, vulncheck
just release-dry-run  # local GoReleaser snapshot build
just clean            # remove built wirelogd binary
```

CI (`.github/workflows/ci.yml`) runs the verification recipes above, and
Release (`.github/workflows/release.yml`) runs `just verify`, `goreleaser check`,
and snapshot/release builds. See
[docs/agents/verification.md](docs/agents/verification.md) for the full recipe
list and CI job mapping.
