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
and the characters `/ . _ + -`, and it must not resolve to `/` or start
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
keeping its own permissions and ownership. The install recipe prepares
the copy privately and links it into place once complete. It keeps the
legacy file and the existing configuration directory's metadata. The
configuration directory and any legacy file being copied must be real,
root-owned paths writable only by root. When no live file exists, a
pending Debian migration must be completed or reconciled before source
installation; the recipe does not replace the executable or unit if
configuration preparation or the later recheck fails. It prepares the
executable privately before that recheck and installs it afterwards.
An interrupted source migration keeps a
private publication witness. If the legacy file and that published copy
differ in content, mode, numeric owner/group or POSIX access ACL on retry,
installation stops for the administrator to reconcile both; neither is
overwritten. After the unit is updated, the witness is atomically retired;
interrupted cleanup can leave a root-only `.wirelogd-source-retired.*`
directory for secure inspection. Source migration comparison requires GNU
tar with POSIX ACL support. The sample itself is refreshed on
re-install, so new defaults stay visible.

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

### Release packages

The release configuration targets Linux amd64 and arm64 tarballs, Debian
packages and RPM packages, with a `checksums.txt` SHA-256 manifest. Names
follow `wirelogd_<version>_linux_<arch>` with `.tar.gz`, `.deb` or `.rpm`.
Package binaries go under `/usr/bin`, unlike the default source install
under `/usr/local/bin`. RPM installs the live configuration at
`/etc/wirelogd/wirelogd.json` as `config|noreplace`; its first install does
not enable or start the service. Debian first-install behavior differs as
explained below. These are configuration and script intentions, not a claim
that GoReleaser artifacts or installation and upgrade behavior have been
verified in a real release. The package metadata in `.goreleaser.yml` sets
name `wirelogd`, homepage `https://github.com/xlionjuan/wirelogd`,
maintainer `XLion <xlion@xlion.tw>`, license `GPLv3`, and description
`Wirelogd is a logging daemon for WireGuard.`

The release workflow builds non-publishing snapshots for pull requests and
pushes to `main`. A stable `vMAJOR.MINOR.PATCH` tag runs a separate tagged
release job: after ancestry, checks and artifact inspection pass, it publishes
the same six artifacts and checksum manifest without rebuilding. Before an
official release, the owner must arrange protected tags and trusted workflow
provenance and review the #26, #27 and #28 integration results. See
`docs/agents/verification.md` for the release procedure and prerequisites.

### RPM package

The RPM installs the unit under `/usr/lib/systemd/system` and uses
`systemd-sysusers` for the service account, honoring a same-name
`/etc/sysusers.d/wirelogd.conf` override. The post-install check fails if
that account or group is absent. The live config is marked `config|noreplace`:
RPM preserves locally modified config content and may leave an `.rpmnew` file
when the packaged config changes. Owner, group and mode are not guaranteed to
remain locally modified. Inspect and reconcile `.rpmnew` when present.

The RPM does not automatically migrate `/etc/wirelogd/config.json`. If that
legacy path exists but `/etc/wirelogd/wirelogd.json` does not, installation
stops before unpacking; reconcile the configuration securely before retrying.
On first install the RPM neither enables nor starts the service. An upgrade
only attempts to restart an already-running service and does not change its
enablement. On final removal it attempts to stop and disable the service;
when systemd is not PID 1 those manager operations are skipped, so an offline
installation or removal may leave enablement links for an administrator to
inspect. The scripts tolerate manager command failures.

### Debian package

The Debian package ships the executable to `/usr/bin/wirelogd`, the unit
to `/usr/lib/systemd/system/wirelogd.service`, the manual page to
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
file to `/etc/wirelogd/wirelogd.json`. Before unpack, preinst saves the
file and its parent directory's metadata in a root-only archive under
`/var/lib/.wirelogd-config-migration-v1`. Unpack may remove the old path
and its directory. A failed unpack retains the archive. A retry refreshes
it from the current legacy file, even if a live path already exists.
Before replacing a different archive, preinst preserves the earlier
version as a root-only `previous-<digest>.tar` in the migration directory.
The live path is not replaced.

Configure restores the old directory's ownership, permissions and ACLs
if the directory is missing. An existing directory keeps its metadata.
Configure publishes the complete file with its original metadata via
a hard link and removes the archive once publication is durable. A retry
can recognize a link it previously published. If a different live path
exists, including a dangling symlink, configure keeps it and normally
succeeds, retaining the archive for the administrator to reconcile
securely. If a symlink resolves to the removed legacy file, configure
instead stops until its target is restored or the paths are reconciled;
the symlink and archive remain untouched. An
unrecognized same-name publication object still stops configure without
changing either object. If the existing directory's access settings differ
from the archive,
configure stops before publication. Migration also stops on unsafe or
unrecognized state, such as a previous
`/var/lib/wirelogd/pending-config.json`; move that object aside securely
after checking its contents and retry. Migration requires real,
root-owned directories and a regular legacy file writable only by root.

Purge preserves migration archives, live configuration and unrelated
administrator files; recover and remove the archives manually when no
longer needed. A damaged archive does not block helper-state cleanup.
Failed or interrupted attempts can leave root-only scratch copies under
`/var/lib` or `/etc`.
After verifying the live configuration or recovering the archive,
administrators can inspect and remove those copies securely. Without an
archive or a live file, configure stops if it finds a prepared
publication copy, so that copy can be checked before bootstrapping.
The packaged sample under `/usr/share` refreshes on every upgrade.

An upgrade never re-applies the preset policy: the enable state the
administrator left on disk — the unit's wants symlink — is kept exactly
as-is and only registered with `deb-systemd-helper update-state`.
With `systemctl` available, later helper enable operations honour the
registered disk state instead of the preset; without it, helper enable
may recreate the wants symlink. Disabling or enabling between unpack
and configure itself sticks. The service restart goes through `deb-systemd-invoke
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
