# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The
`--json` document carries its own `schema_version`, which is versioned separately from
the release: fields are added, never removed or repurposed, without incrementing it.

## [Unreleased]

Nothing yet.

## [0.1.0] - 2026-08-22

First release.

### Added

- **The diagnostic chain.** Twelve ordered checks from the local process to the public
  internet and back in: local listener, local firewall, host interfaces, LAN
  reachability, default gateway, NAT and CGNAT, public IP, external port reachability,
  DNS, TLS certificate, HTTP response, IPv6 and dual stack. The runner stops at the
  first failure and marks every later check as blocked by it, so one broken thing
  produces one diagnosis instead of eleven cascading errors.
- **A verdict, not a dump.** Every check reports a status, one plain-English summary,
  supporting detail and a numbered, copy-pasteable fix; the report closes with a single
  `MOST LIKELY CAUSE` block naming the first real breakage.
- **Carrier-grade NAT detection.** RFC 6598 (`100.64.0.0/10`) is recognised from the
  router's WAN address (`--wan-ip`), this host's own egress address, or the address a
  public endpoint echoes back, and double NAT is distinguished from a single
  translation. The verdict states plainly that no port forward can work and names the
  three remedies that can. CGNAT is downgraded to a warning when IPv6 works end to end.
- **Local listener analysis.** Distinguishes a loopback-only bind from a wildcard bind
  from one specific address, names the owning process, and reads `/proc/net/tcp` and
  `/proc/net/tcp6` on Linux, `lsof` or `netstat` elsewhere.
- **Firewall inspection** for ufw, firewalld, nftables, iptables, pf, the macOS
  application firewall and Windows `advfirewall`, each turned into the exact command
  that opens the port. An inspection that cannot be completed warns; it never guesses.
- **A DNS client that speaks the wire protocol**, because the standard resolver reports
  neither TTLs nor CNAME chains: query and reply codec with compression pointers, UDP
  with a TCP retry on truncation, transaction-id checking, and CNAME following bounded
  against loops and long chains. Stale records and split-horizon answers are named as
  such.
- **A TLS prober that separates the certificate failures** — expired, not yet valid,
  wrong name, self-signed, an issuer nothing trusts, and a chain that stops at the leaf
  — by completing the handshake with verification off and verifying the presented chain
  itself. Reports the negotiated version and days to expiry, warning at 21 or fewer.
- **HTTP diagnosis** with the full redirect chain, HSTS reporting, and detection of the
  "redirects to HTTPS but TLS is broken" loop.
- **Opt-in outside-in probing** (`--external`) against a prober endpoint the user names.
  There is no default prober: reachdoc will not choose a third party to tell about an
  open port.
- **`--json`** with `schema_version: 1`, per-check `facts` objects, the verdict and the
  exit code; `--timeout`, `--continue`, `--verbose`, `--color` with `NO_COLOR` support;
  exit codes 0 (clean), 1 (a check failed), 2 (warnings only) and 3 (usage).
- **No dependencies.** `go.mod` has no `require` block, there is no `go.sum` and no
  vendor directory. CI fails the build if that ever stops being true.

[Unreleased]: https://github.com/johan-becker/reachdoc/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/johan-becker/reachdoc/releases/tag/v0.1.0
