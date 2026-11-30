# Dependencies and toolchain

This file records the Go toolchain and dependency baseline of the first
release (#25): the security-supported build toolchain and its relation to the
minimum Go version in `go.mod`, the pinned wgctrl-go revision, the
`govulncheck` classification with the current scan record, and the `NLDEBUG`
key-exposure hazard that deployment verification must check.

## Go toolchain

CI (`.github/workflows/ci.yml`) builds and tests with Go 1.27.4, the latest
patch release of Go 1.27. Go supports each major release until there are two
newer major releases (<https://go.dev/doc/devel/release>), so the 1.27.x and
1.26.x series receive security fixes and the pinned 1.27.4 toolchain is
security-supported. Keep the CI toolchain on the latest patch of the newest
major release; updating it is a CI change, tracked separately from this
baseline.

The `go 1.23.0` directive in `go.mod` is the minimum Go version required to
build the module. It is a language-compatibility floor for the module, not
the toolchain wirelogd is built or tested with: builds, tests and the
vulnerability scan run on the newer CI toolchain, which the Go toolchain
rules support. Raising the directive is a deliberate language-version
decision for the owner; dependency-baseline work does not touch it.

Module files stay reproducible: `just verify` checks tidiness
(`go mod tidy -diff`), then downloads the modules and verifies their
checksums (`go mod download`, `go mod verify`) before building and testing,
so an approved dependency update that passes `just verify` also passes the
reproducibility gates.

## Dependency baseline

`golang.zx2c4.com/wireguard/wgctrl` `v0.0.0-20241231184526-a9ab2273dd10` is
the only direct runtime dependency. The pseudo-version pins commit
`a9ab2273dd10`, which was both the pinned revision and the upstream master
HEAD when the baseline was investigated, and still matches the upstream
master HEAD of <https://github.com/WireGuard/wgctrl-go> (checked
2026-12-01). `github.com/google/go-cmp` is test-only.

No dependency update ships with this baseline: the pinned wgctrl-go is
upstream latest, so the Linux query path is unchanged. The behaviors the
first release relies on are documented in `snapshot.go` and pinned by the
unit suites:

- Linux kernel queries: `TestProjectDevices` ("only Linux kernel devices
  are projected, in device order") and `TestReadSnapshot` ("a recognized
  query failure is returned as a distinguishable error").
- Endpoint handling: "IPv6 endpoint round-trips through its string form"
  and "missing endpoint is empty and distinguishable".
- CIDR handling: "AllowedIPs keep complete CIDR prefixes for IPv4 and
  IPv6" and "peer without allowed networks keeps the nil list".
- Nanosecond timestamps: "handshake timestamps differing only below one
  second stay distinct", "zero and valid handshake timestamps are
  distinguishable", and, in the state suite, "gap one nanosecond above the
  threshold qualifies at full precision".
- Key hygiene: `TestProjectedKeys` ("interface private keys and peer
  preshared keys never enter the snapshot").

The multipart Netlink dump behavior is likewise unchanged: wgctrl-go still
assembles whatever the kernel dump delivered, without a completeness check,
so an interrupted dump that ends without a Netlink error remains
indistinguishable from a complete one (see `queryPeerSnapshot` in
`snapshot.go`); kernel-level verification of that path is tracked in #27.

Dependency updates are automated by Renovate (`.github/renovate.json`) and
land as pull requests gated on CI, which runs a subset of the
`just verify` gates: `lint`, `fmt-check`, `build`, `test` and `vulncheck`.

## govulncheck classification

`just vulncheck` runs `govulncheck` v1.10.0 over `./...` on the Linux build,
the same command the CI `vulncheck` job runs. The scan distinguishes three
levels, recorded here for the baseline (scanned 2026-12-01 with Go 1.27.4):

- **Symbol level (reachable):** wirelogd code calls the vulnerable symbol.
  A reachable finding blocks a release; it is addressed by a dependency or
  toolchain update before the change merges, and the classification and
  disposition are recorded here. At this baseline there are no reachable
  findings: "Your code is affected by 0 vulnerabilities." Nothing to
  address.
- **Package level:** an imported package contains the vulnerable code but no
  wirelogd call site reaches it. Also 0 findings at this baseline.
- **Module level:** a required module contains the vulnerability, but the
  affected package is not even imported. 39 findings at this baseline,
  informational only: `golang.org/x/crypto` v0.35.0 (19), `golang.org/x/net`
  v0.35.0 (19) and `golang.org/x/sys` v0.30.0 (1). These are transitive
  modules pulled in through wgctrl-go. They are a maintenance signal,
  cleared by routine Renovate-driven updates, not by emergency changes.

A future scan should repeat this three-way classification and, for any
reachable finding, state how it was addressed: the updated module or
toolchain, or an explicit accepted-risk note.

## NLDEBUG leaks keys through raw Netlink replies

wgctrl-go's Linux path queries the kernel through
`github.com/mdlayher/netlink`. That package turns on a debug mode when the
`NLDEBUG` environment variable is set to any non-empty value (its
`debug.go`): every Netlink message sent and received is printed to stderr at
debug level 1.

WireGuard device dumps are exactly the traffic that gets printed. The
kernel's `WG_CMD_GET_DEVICE` replies include the interface private key
(`WGDEVICE_A_PRIVATE_KEY`, when the interface has an identity) and every
peer's preshared key (`WGPEER_A_PRESHARED_KEY`); see
`drivers/net/wireguard/netlink.c` in the Linux kernel source. `NLDEBUG` set
on a wirelogd process therefore writes live key material to its stderr.

Consequences:

- Never set `NLDEBUG` for a production wirelogd, or for any process whose
  logs are not destroyed afterwards. Logs produced with `NLDEBUG` are
  secret-bearing: keep them access-restricted and discard them; do not
  forward them to the journal or a log aggregation.
- wirelogd itself never reads or logs those keys: the snapshot projection
  has no field for interface private keys or peer preshared keys
  (`TestProjectedKeys`). The reader stays on wgctrl-go's Netlink path; the
  first release ships no custom Netlink decoder.
- Deployment verification (#26, #27) must confirm the service environment
  does not set `NLDEBUG`.
