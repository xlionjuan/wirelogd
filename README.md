# Wirelogd

Wirelogd is a logging daemon for WireGuard. Since WireGuard itself does not log
the state of its peers (and since it is UDP based so there is no concept of
"connection state"), Wirelogd relies on the latest handshake to audit peer
activity. While there is traffic the handshake should be renewed every 2
minutes, so routine rekeys are suppressed: only the first observation of a
valid handshake and a handshake that follows a gap longer than the configured
suppression threshold (default 300 seconds) are reported as audit events.
The first snapshot after startup only establishes the baselines, so a handshake
already present then is not reported as a first observation.

Audit records are written to the daemon's standard output as JSON Lines, one
JSON object per line (see docs/audit-events.md for the full schema).
Output in journalctl will look like this:

```
# journalctl -t wirelogd -f
Jan 01 00:01:35 hostname wirelogd[15233]: {"schema_version":1,"event":"peer_handshake_observed","reason":"first_observed_handshake","interface":"wg0","peer_public_key":"xr4lhgUWOQHTWf5rYTr2Ia0710xsCNaKAl8PtNTp3TQ=","handshake_at":"2025-01-01T00:01:30.123456789Z","observed_at":"2025-01-01T00:01:35.987654321Z","endpoint_observed":"[2001:db8::1]:51820","allowed_ips":["192.0.2.0/24","2001:db8:10::/64"],"after_observation_gap":true}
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

```
$ git clone <repo-url> <dest-path>
$ cd <dest-path>
$ just build
$ sudo install -Dm755 wirelogd /usr/local/bin/wirelogd
$ sudo install -Dm644 man/wirelogd.1 /usr/local/share/man/man1/wirelogd.1
$ sudo install -Dm644 contrib/config.json /usr/local/share/wirelogd/config.json
$ sudo install -Dm644 contrib/wirelogd.service /usr/local/share/wirelogd/wirelogd.service
$ sudo sed -i -e 's|/usr|/usr/local|g' /usr/local/share/wirelogd/wirelogd.service
$ sudo mkdir -p /etc/wirelogd
$ sudo cp /usr/local/share/wirelogd/config.json /etc/wirelogd
$ sudo cp /usr/local/share/wirelogd/wirelogd.service /etc/systemd/system/
$ sudo useradd --home-dir /var/run/wirelogd --shell /usr/sbin/nologin --system --user-group wirelogd
$ sudo setfacl -m u:wirelogd:rX,g:wirelogd:rX /etc/wireguard
$ sudo systemctl daemon-reload
$ sudo systemctl enable --now wirelogd.service
```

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
