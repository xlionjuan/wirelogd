# Wirelogd

Wirelogd is a logging daemon for WireGuard. Since WireGuard itself does not log
the state of its peers (and since it is UDP based so there is no concept of
"connection state"), Wirelogd relies on the latest handshake to determine if a
peer is active or inactive. While there is trafic the handshake should be
renewed every 2 minutes. If there is no trafic handshake is not renewed. Based
on this behavior we assume that if there is no new handshake after a while
(default Wirelogd timeout value is 5 minutes), the client is probably inactive.

Output in journalctl will look like this:

```
# journalctl -t wirelogd -f
juin 12 15:19:12 hostname wirelogd[15233]: {"level":"info","time":"2022-06-12T11:29:25+02:00","message":"start wirelogd"}
juin 12 15:19:37 hostname wirelogd[15233]: {"level":"info","peer":{"interface":"wg0","public_key":"xr4lhgUWOQHTWf5rYTr2Ia0710xsCNaKAl8PtNTp3TQ=","endpoint":"203.0.113.162:57891","allowed_ips":"192.0.2.119"},"state":"active","time":"2022-06-12T11:28:01+02:00"}
```

## Usage

```
# wirelogd -h
Usage of ./build/wirelogd-darwin-arm64:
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
        wireguard handshake timeout in seconds
```

## Installation

### Sources

Build the binary first, then run the install recipe as root:

```
$ just build
$ sudo just install          # default prefix: /usr/local
$ sudo just install /usr     # the prefix is positional; any prefix works
```

The recipe installs the built executable, the manual page, the sample
configuration and the systemd unit, creates the `wirelogd` system account
when missing, bootstraps the live configuration, and enables and starts
the service:

| Artifact | Path (default prefix) |
| --- | --- |
| executable | `/usr/local/bin/wirelogd` |
| manual page | `/usr/local/share/man/man1/wirelogd.1` |
| sample configuration | `/usr/local/share/wirelogd/config.json` |
| systemd unit | `/etc/systemd/system/wirelogd.service` |

The unit always goes to `/etc/systemd/system`, which every systemd searches
independently of the prefix; its `ExecStart` is rendered for the chosen
prefix, and the other artifacts move with it.

The live configuration is `/etc/wirelogd/wirelogd.json`. It is created from
the sample only when absent and never overwritten, so re-installing or
upgrading preserves local configuration. The sample itself is refreshed on
re-install, so new defaults stay visible.

`just uninstall` stops and disables the service and removes the installed
files. It preserves the service account and the live configuration.

### Debian package

The Debian package ships the executable to `/usr/bin/wirelogd`, the unit to
`/lib/systemd/system/wirelogd.service`, the manual page to
`/usr/share/man/man1/wirelogd.1` and the sample configuration to
`/etc/wirelogd/config.json`. The post-install script creates the `wirelogd`
system account and bootstraps `/etc/wirelogd/wirelogd.json` from the sample
on first install, then enables and starts the service. On upgrades the
sample is refreshed, the live configuration is preserved, and a running
service is restarted; a stopped or disabled service is left as it is.

Neither installation path requires `/etc/wireguard`, `setfacl` or a
sudoers rule: the daemon queries the kernel over Netlink as the dedicated
`wirelogd` account, and the unit grants it exactly `CAP_NET_ADMIN` through
ambient capabilities.

> **Never set `NLDEBUG` for a production service.** A non-empty `NLDEBUG`
> turns on raw Netlink debug logging that dumps WireGuard key material to
> stderr. The unit keeps `NLDEBUG` out of the service environment
> (`UnsetEnvironment=NLDEBUG`), so the journal never receives raw Netlink
> traffic.

## Configuration

Wirelogd can take a JSON configuration file via the `-config` command-line flag.

Here is an exemple configuration file, with the default values:

```json
{
  "debug": false,
  "log_destination": "stdout",
  "log_format": "json",
  "refresh": 5,
  "timeout": 300
}
```

Configuration precedence is, by lowest (most easily overridden) to highest
(overrides all others):

- hard-coded defaults
- configuration file
- command-line arguments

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
