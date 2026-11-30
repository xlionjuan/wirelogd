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
security-supported. This baseline pins 1.27.4 rather than committing to
chase the latest patch of the newest major release: the deferral rests on
the security support above and on the `govulncheck` scan below, which
found no reachable findings, and future toolchain updates are evaluated
for security, compatibility, or maintenance reasons. Updating the CI
toolchain is a CI change, tracked separately from this baseline.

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
  query failure is returned as a distinguishable error"). Both run
  against a `fakeQuerier` that supplies `wgtypes.Device` values, so they
  pin the projection layer and the query-error passthrough, not the
  kernel path itself.
- Endpoint handling: "IPv6 endpoint round-trips through its string form"
  and "missing endpoint is empty and distinguishable". The round-trip
  guarantee holds for endpoints without a zone; the link-local scope-ID
  loss on the real Netlink path is documented in `snapshot.go`.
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
so a dump the kernel marks interrupted (`NLM_F_DUMP_INTR`) that ends
without a Netlink error remains indistinguishable from a complete one (see
`queryPeerSnapshot` in `snapshot.go`). The inconsistency is not limited to
missing peers: a peer's AllowedIPs can arrive in later dump segments, so
those can go missing too. Live-kernel verification of multipart and
interrupted dumps is a candidate case for the kernel-level checks tracked
in #27.

Dependency updates are automated by Renovate (`.github/renovate.json`) and
land as pull requests that the maintainer verifies against CI, which runs
a subset of the `just verify` gates: `lint`, `fmt-check`, `build`, `test`
and `vulncheck`.

## govulncheck classification

`just vulncheck` runs `govulncheck` v1.10.0 over `./...` on the Linux build,
the same command the CI `vulncheck` job runs. The scan distinguishes three
levels, recorded here for the baseline (scanned 2026-12-01 with Go 1.27.4):

- **Symbol level (reachable):** the vulnerable symbol is reachable from
  the program's entry points through direct or transitive calls. A
  reachable finding fails `just vulncheck` and the CI `vulncheck` job; it
  is addressed by updating the dependency or the toolchain and rerunning
  the scan to confirm the result, and the classification and disposition
  are recorded here. At this baseline there are no reachable findings:
  "Your code is affected by 0 vulnerabilities." Nothing to address.
- **Package level:** the affected package is imported, but the scan finds
  no reachable path from the entry points to the vulnerable symbol. Also
  0 findings at this baseline.
- **Module level:** a required module version contains the vulnerability,
  but the affected package is not in the import graph of the current
  build. 39 findings at this baseline, informational only:
  `golang.org/x/crypto` v0.35.0 (19), `golang.org/x/net` v0.35.0 (19) and
  `golang.org/x/sys` v0.30.0 (1). These are transitive modules pulled in
  through wgctrl-go. They are a maintenance signal: this baseline leaves
  them in place because the scan found no reachable findings, and future
  updates are evaluated for security, compatibility, or maintenance
  reasons and arrive as routine Renovate pull requests, not emergency
  changes.

A future scan should repeat this three-way classification and, for any
reachable finding, record the classification and disposition in this
file: the dependency or toolchain update that removed it, confirmed by
rerunning the scan. The record lives here; this file does not set a
merge or release policy.

## NLDEBUG leaks keys through raw Netlink replies

wgctrl-go's Linux path queries the kernel through
`github.com/mdlayher/netlink`. That package parses debug settings from a
non-empty `NLDEBUG` environment variable (its `debug.go`): the default
level is 1, `level=0` suppresses the messages, and a non-numeric `level`
value panics. At the default level, the packet log dumps every Netlink
message sent and received, payload included, to stderr.

WireGuard device dumps are exactly that traffic. The kernel's
`WG_CMD_GET_DEVICE` replies include the interface private key
(`WGDEVICE_A_PRIVATE_KEY`) only when the interface has an identity, and
the preshared key (`WGPEER_A_PRESHARED_KEY`) with each peer's data; see
`drivers/net/wireguard/netlink.c` in the Linux kernel source. A wirelogd
process running with `NLDEBUG` packet logging therefore writes live key
material to its stderr when the dump carries configured keys.

Consequences:

- Never set `NLDEBUG` for a production wirelogd, or for any process whose
  logs are not destroyed afterwards. Logs produced with `NLDEBUG` are
  secret-bearing: keep them access-restricted and discard them; do not
  forward them to the journal or a log aggregation.
- The snapshot projection and wirelogd's own log output contain no such
  keys: the projected type has no field for interface private keys or
  peer preshared keys (`TestProjectedKeys`). wgctrl-go's parser does
  decode those attributes in-process on the Netlink path wirelogd keeps;
  the first release ships no custom Netlink decoder, so the exposure is
  the underlying netlink debug output described above.
- Deployment verification (#26) must confirm the service environment
  does not set `NLDEBUG`.
