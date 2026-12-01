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

With the packaged unit's sandboxing in mind for `-log-destination`:
`ProtectSystem=full` makes `/usr` and `/etc` read-only,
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

Build the binary first, then run the install recipe as root:

```
$ just build
$ sudo just install          # default prefix: /usr/local
$ sudo just install /usr     # the prefix is positional
```

The prefix must be a non-empty absolute path built from letters, digits
and the characters `/ . _ + -`, and it must not be `/` itself or start
with `//`; the recipes reject anything else with an error before
touching the system. The prefix is interpolated into shell code, a sed
replacement and the unit's `ExecStart` line, so whitespace
(`wire log`), metacharacters (`a&b`), an empty value or a relative path
would otherwise corrupt the installation or produce a unit systemd
rejects, and a `/` or `//bin` prefix resolves into the distribution's
merged `/usr` tree (`//bin` is `/usr/bin`), writing over or deleting
package-managed files. The unit's `ProtectHome=yes` and
`PrivateTmp=yes` also hide `/home`, `/root` and `/run/user` and give
the service a private `/tmp` and `/var/tmp` (the host's are invisible
to it), so while a prefix under those trees is accepted, the service
cannot execute the binary from there — keep source-install prefixes
under `/usr`, `/opt` or similar trees.

The recipe installs the built executable, the manual page, the sample
configuration and the systemd unit, creates the `wirelogd` system
account when missing (adopting a pre-existing `wirelogd` account or
group of the same name), bootstraps the live configuration, and, when
systemd runs as PID 1, enables and starts the service:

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
active: re-running the recipe or switching prefixes does not restart a
running service, so the old executable keeps running until you run
`systemctl restart wirelogd` (the verification doc records the
`MainPID` procedure that proves the switch).

The live configuration is `/etc/wirelogd/wirelogd.json`. It is created
only when absent — a dangling symlink in its place counts as present
and is never replaced — and never overwritten, so re-installing or
upgrading preserves local configuration. An installation made with the
old layout — whose unit read `/etc/wirelogd/config.json` as its live
configuration — is migrated on the next `just install`: that file is
adopted as the live configuration when no live file exists yet,
keeping its own permissions and ownership (`cp -p`), and the mode of an
existing `/etc/wirelogd` directory is left untouched. The sample
itself is refreshed on re-install, so new defaults stay visible.

`just uninstall` removes the installed files, including the unit
file — with or without a running systemd manager. Stopping and
disabling the service happens only when systemd runs as PID 1:
without a manager there is nothing to stop or disable, and a wants
symlink left by an earlier enable may remain on disk under
`/etc/systemd/system/multi-user.target.wants/`; it points at the
removed unit, so it changes nothing, but delete it manually to leave
no trace. Pass the same prefix you installed with
(`just uninstall /opt/wl`). It preserves the service account and the
live configuration.

### Debian package

The Debian package ships the executable to `/usr/bin/wirelogd`, the unit
to `/lib/systemd/system/wirelogd.service`, the manual page to
`/usr/share/man/man1/wirelogd.1` and the sample configuration to
`/usr/share/wirelogd/config.json`. The post-install script creates the
`wirelogd` system account and its group, adopting a pre-existing account
or group of the same name instead of failing, and bootstraps
`/etc/wirelogd/wirelogd.json` from the sample on first install.

On first install the unit is enabled through `deb-systemd-helper`: it
applies the preset policy when a `systemctl` is available (without one
it enables unconditionally), records its state and runs even without a
systemd manager. The service is started through `deb-systemd-invoke`,
which the `policy-rc.d` policy can veto and which only acts when
systemd runs as PID 1 (inside stock Debian containers that policy
denies the start by design).

Upgrades from the old layout — whose live configuration lived in
`/etc/wirelogd/config.json` as a regular package file — migrate that
file to `/etc/wirelogd/wirelogd.json`: the preinst stages a copy under
`/var/lib/wirelogd` while the old file still exists (the unpack of the
new version deletes the old path, with no new package file written in
its place), and the postinst lands the staged copy only when no live
configuration exists, keeping the file's own permissions and
ownership. If the unpack fails, the postrm `abort-upgrade` discards
the stage and a retry re-captures the old file as it is then, so a
half-finished upgrade never shadows edits the administrator made in
the meantime; an administrator-provided live file always wins. The
packaged sample under `/usr/share` refreshes on every upgrade; the
live configuration is never touched again.

An upgrade never re-applies the preset policy: the enable state the
administrator left on disk — the unit's wants symlink — is kept exactly
as-is and only registered with `deb-systemd-helper update-state`, so
later helper invocations honour the disk state instead of the preset
(disabling between the unpack and the configure sticks, and so does
enabling). The service restart goes through `deb-systemd-invoke
try-restart`, which only acts when systemd runs as PID 1, can be
vetoed by `policy-rc.d`, and only restarts a service that is running:
a stopped service stays stopped, and a disabled but running service
restarts like any other running service. The maintainer scripts
tolerate failures of the reload, state-registration and restart steps
(`|| true`) so a failed helper never fails the configure — confirm the
running state through the journal after upgrading.

Neither installation path requires `/etc/wireguard`, `setfacl` or a
sudoers rule: the daemon queries the kernel over Netlink as the dedicated
`wirelogd` account, and the unit grants it exactly `CAP_NET_ADMIN` through
ambient capabilities.

> **Never set `NLDEBUG` for a production service.** A non-empty `NLDEBUG`
> turns on raw Netlink debug logging that dumps WireGuard key material to
> stderr. While the unit's `UnsetEnvironment=NLDEBUG` is in effect, the
> journal never receives raw Netlink traffic from this service; a process
> started outside the unit, or a unit copy without that directive, does
> not get the guarantee.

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
