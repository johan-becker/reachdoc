# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The
`--json` document carries its own `schema_version`, which is versioned separately from
the release: fields are added, never removed or repurposed, without incrementing it.

## [Unreleased]

### Changed

- **reachdoc is licensed under the Apache License, Version 2.0.** It is open
  source, under an OSI-approved licence. Use in production is free at any
  organisation size, commercially or not, including inside a closed-source
  product and as a hosted, managed, embedded or resold service. Redistribution
  carries the usual Apache-2.0 conditions: keep the notices, ship the licence,
  pass on `NOTICE`, and say which files you changed. Section 3 grants an
  express patent licence from every contributor and terminates it for anyone
  who brings a patent suit over the software. The text in `LICENSE` is the
  unmodified Apache-2.0 as published by the Apache Software Foundation.

### Added

- **`TRADEMARKS.md`.** The code licence grants no rights in the reachdoc name or
  logo. Nominative use ("works with reachdoc", "a fork of reachdoc") is fine;
  shipping a fork, distribution, hosted service or product *under* the name, or
  claiming an official domain, package or handle, is not.
- **`NOTICE`.** The attribution file that Apache-2.0 section 4(d) asks
  redistributors to pass on.
- **`DCO`, and contributor terms in `CONTRIBUTING.md`.** Contributions are taken
  under the Developer Certificate of Origin 1.1 with `Signed-off-by` required.
  Contributions are licensed under Apache-2.0 on the same terms as the rest of
  the project, patent grant included. Contributors keep their copyright.

### Fixed

- **nftables is read one address family at a time.** `nft list ruleset` prints a table
  per family, and every host using iptables-nft — the default on Debian and Ubuntu —
  shows `table ip filter` and `table ip6 filter` side by side. The walk folded them into
  one family-blind verdict, so an IPv4 accept answered the IPv6 firewall step, and an
  explicit `ip6` drop beside an `ip` accept was invisible in both.
- **Each port-mapping protocol gets its own share of the budget.** The three protocols
  shared one deadline and each UDP exchange could take the whole per-operation timeout,
  so a router that ignores UDP 5351 spent ten seconds saying nothing and UPnP — the only
  one of the three that can enumerate mappings — was never asked. UPnP now goes first,
  NAT-PMP and PCP retransmit on the RFC 6886 §3.1 schedule, and the check's budget grows
  with the number of IPv4 gateways.
- **PCP ANNOUNCE carries this host's own address** rather than the gateway's, which is
  what RFC 6887 §7.1 defines the field as and what a server that validates it expects.
  The probe was earning `ADDRESS_MISMATCH` from routers where PCP works.
- **A port-mapping answer is believed only from the router.** SSDP M-SEARCH is
  unauthenticated multicast: reachdoc took the first reply that parsed and fetched
  whatever `LOCATION` it named, then POSTed SOAP to a control URL resolved against that
  document. The SSDP source is now compared with the `LOCATION` host, a control URL on
  another host is refused, and datagrams that did not come from the gateway are dropped.
- **The Windows path MTU follows the route to the destination** (`netsh interface ipv4
  show route`) instead of returning the smallest MTU anywhere on the host. A WireGuard or
  Tailscale adapter that was merely up used to win, and being below the interface MTU it
  was then reported as a cached path MTU discovery that had never happened.
- **The generated `--fix-script` quotes what it interpolates.** A quote in the target's
  host used to end an assignment and leave the remainder as a live command in a `set -eu`
  script — which `sh -n` parses happily — and a newline in the recorded invocation ended
  the `# Produced by` comment. The PowerShell script no longer assigns `$HOST`, a
  read-only automatic variable whose assignment aborted the whole script on its third
  line.
- **A network warning outranks the preset's opinion** in the verdict. The preset is step
  0 and not a network check, and its warning used to become the MOST LIKELY CAUSE of a
  run with three real network warnings below it.
- **A tailnet address is never offered as a forwarding target.** On a host running
  Tailscale the 100.64.0.0/10 address sorted ahead of the RFC 1918 one, so the
  port-mapping, hairpin and external steps named an address no router can deliver to —
  and `--fix-script` wrote it into a file.
- **No split-horizon DNS advice for an address literal**, which contradicted the same
  report four steps later, and **no Cloudflare status codes for providers that do not
  emit them** — `origin_errors` is now a per-provider field that `--proxy-ranges` can set.
- **Skipped steps are counted apart from the ones an earlier failure stopped**, matching
  the legend the README prints two paragraphs above the count.
- **`--list-presets` and `--explain` validate their flags** instead of returning before
  the `--color`, output-mode, `--watch` and `--external` checks and silently accepting
  contradictory ones.

## [0.2.0] - 2026-08-22

The chain grows from twelve ordered checks to eighteen, and the tool grows a face:
service presets that speak the user's language, a remediation script it prints and
refuses to run, a watch mode for a problem that comes and goes, a long-form explanation
of every check, and four output modes over one documented set of exit codes.

### Added

- **Automatic port mapping discovery (step 9).** reachdoc asks the router over UPnP IGD,
  NAT-PMP (RFC 6886) and PCP (RFC 6887) whether it already forwards the port — and, where
  UPnP answers, *to which machine*. A mapping that points at the host that took over the
  DHCP lease is reported as such, as is a router that speaks the protocol and holds no
  mapping for the port, and one that has the feature switched off. Every operation is
  read-only: `GetExternalIPAddress` and `GetSpecificPortMappingEntry`, NAT-PMP's
  external-address request and PCP's `ANNOUNCE` with a zero lifetime. A test inspects
  every datagram and every SOAPAction that leaves the process, because a mapping request
  differs from an address request by two bytes.
- **`--quiet`.** The verdict alone, on one line, for scripts and cron. The four
  output-mode flags — `--quiet`, `--json`, `--fix-script` and `--watch` — each replace
  the report with something else on the same stream, so giving two of them is now a
  usage error naming both.
- **`--no-color`**, alongside `--color=never` and `NO_COLOR`. Colour and the marked
  glyph set (`✓ ! ✗ – ·`) follow one decision, since they answer one question: a pipe, a
  file, a CI transcript and `NO_COLOR` all get the plain ASCII glyphs and no escapes.
- **The JSON schema is documented in the README as a table**, down to the `facts` keys of
  every check, and the exit codes are documented as the interface they are — with a test
  asserting that every output mode returns the same code for the same run.
- **`--fix-script`.** Prints the remediation for the run as a commented script for the
  detected OS — POSIX `sh`, or PowerShell on Windows — with the real `ufw`,
  `firewall-cmd`, `nft`, `pfctl` and `netsh` invocations for the firewall this host
  actually runs. reachdoc never executes any of it: printing instead of applying is the
  whole safety model, and the header says so before anything else. Advice that is prose
  rather than a command is emitted as a comment, decided by a whitelist of first words
  so that the mistake can only ever point the safe way.
- **`--watch INTERVAL`.** Re-runs the chain on an interval and prints only transitions,
  one line per check whose status moved, for the problems a single run cannot diagnose:
  a flapping link, a DHCP lease that moves overnight, a nightly session drop. A check
  that becomes blocked is not a transition, so one failure produces one line rather than
  seventeen. Minimum interval 5 seconds.
- **`--explain CHECK`.** The long form of any check: what it establishes, why its failure
  is hard to see from the inside, and what a pass does not prove. A test fails the build
  if a check is added without one.
- **Service presets.** `--preset nextcloud|jellyfin|immich|home-assistant|plex|
  vaultwarden|gitea|minecraft` supplies the service's default port and scheme and adds a
  first step carrying the failures peculiar to that service — the ones that answer the
  packet and refuse the request. Nextcloud's `trusted_domains`, Home Assistant's
  `use_x_forwarded_for`/`trusted_proxies`, Vaultwarden's insistence on a secure context,
  Immich's collision with nginx's 1 MB upload limit, Gitea's `ROOT_URL`, Plex's relay
  hiding a broken port forward. The advice appears under the verdict when nothing else
  is broken, which is exactly when the service's own configuration is what is left. A
  preset is a default and never overrides a port or a scheme that was typed.
  `--list-presets` prints them; `--preset-file FILE` adds your own and replaces
  built-ins by name.
- **Path MTU and MSS (step 7).** The failure that looks like nothing: TCP connects,
  small responses arrive, and anything larger hangs forever, because a too-big packet is
  dropped and the ICMP that would say so is filtered. reachdoc reports the MTU of the
  link packets leave by, the TCP MSS it implies in both families, and any smaller MTU
  path MTU discovery has already cached for the route — which is evidence rather than
  inference. 1492 is named as PPPoE, 1420 as WireGuard, 1480 as a 6in4 tunnel. The fix
  is an MSS clamp on the router, with the exact `iptables` and `nft` rules, and the
  warning that blocking ICMP harder is the intuitive reaction and the wrong one.
- **Reverse proxy and CDN detection (step 14).** A name that resolves into Cloudflare's
  ranges is not a stale record, and reachdoc used to call it one. Addresses are now
  placed in an offline, user-extensible table of published proxy ranges — Cloudflare,
  Fastly, CloudFront, Google's load balancer, Akamai — and when they all land inside one,
  the report says what that means: a port probe measures the edge, the certificate is the
  proxy's, an HTTP status may be the proxy's error page, and the origin is what has to be
  diagnosed. Cloudflare's 521/522/523/525 are named for what they are. `--proxy-ranges
  FILE` adds your own entries in front of the built-in table.
- **The IPv6 firewall is reported separately (step 4).** `iptables` and `ip6tables` are
  two rulesets with two policies, and the IPv6 one is the half nobody writes. An open
  IPv4 policy no longer stands in for a closed IPv6 firewall: each family is reported on
  its own evidence, and a blocked IPv6 port is a failure even when IPv4 is wide open.
- **Hairpin NAT detection (step 12).** The "works from my phone on mobile data, fails from
  my laptop at home" case: a router that will not turn a packet around from its own
  inside to its own public address. When the external prober has already reached the
  port, the diagnosis is exact — the forward is correct, do not touch it — and the fix is
  a split-horizon answer for the LAN. Without that outside opinion the two possible
  causes are indistinguishable from inside the network, and the check says so. It never
  fails the chain: a missing hairpin stops no visitor.
- **`--help` lists the whole chain.** Every check appears with the id `--json` reports
  for it and the title the report prints, which is also the argument `--explain` takes.
  The listing is generated from the chain rather than written down, so it cannot fall
  behind it, and three tests hold the help and the README against the program: every
  flag reachdoc accepts is mentioned in the README, every check appears in both, and the
  help lists them in chain order.
- **The README shows the new checks rather than only listing them**, with verbatim
  transcripts of the port-mapping conversation, a path MTU report, a name resolving into
  Cloudflare's ranges, the IPv6 firewall on its own evidence and a router that will not
  hairpin — alongside the JSON schema, the exit codes and the four output modes as
  tables.

### Fixed

- **The proxy verdict now changes what the TLS and HTTP steps say.** Behind a reverse
  proxy the certificate is the proxy's and a 5xx is the proxy reporting on an origin
  reachdoc never reached, and both steps say so where the reader is looking.
- **A half-proxied name no longer attributes its direct addresses to the proxy.**
- **A port mapping is not judged against addresses reachdoc does not have.** With this
  host's own addresses unknown, "that is not this machine" would have been an invention.
- **An interface whose MTU the platform does not report no longer prints "0 bytes".**
- **`--watch` stops on a permanent wiring error** instead of repeating it every interval.
- **Firewall rulesets are read the way the kernel evaluates them.** `iptables` and
  `nftables` follow jumps into user chains, so a port opened by ufw, firewalld, Docker
  or fail2ban — all of which leave the input policy at `DROP` and put their accept
  rules elsewhere — is no longer reported as blocked. `nftables` reads the port
  expression positionally instead of matching every number on the line, so packet and
  byte counters are no longer mistaken for ports. `pf` compares the port field
  numerically instead of by substring, so a rule about 8096 no longer decides the
  verdict for port 80. `ufw limit` counts as allowing a port. firewalld reads every
  active zone, not only the default one. Where a ruleset can only be read in part, the
  answer is a warning rather than a confident "blocked".
- **Contradictory firewall tools produce a warning, not a verdict.** A tool reporting a
  port blocked while its own state is unknown no longer falls through to "the firewall
  allows this port".
- **Self-signed server certificates are recognised.** The check no longer requires the
  certificate to be a CA, which most self-signed leaves are not, and no longer
  misdiagnoses them as a missing intermediate.
- **No remediation asks a public authority for a certificate for an IP address.**
- **The certificate expiry warning starts under 21 days**, not at 21.
- **A link-local IPv6 default gateway is probed through its own interface**, so
  `default via fe80::1 dev eth0` no longer looks like a router that never answers.
- **Steps that read local state skip a target that is not this machine.** LAN
  reachability and the dual-stack step no longer report on this host while naming
  another one.
- **Ctrl-C stops the run.** Remaining checks are recorded as not run instead of being
  executed against a cancelled context, where a cancelled dial looked exactly like a
  firewall dropping packets. An interrupted run exits 2, never 0.
- **`--public-ip` turns public-address discovery off**, as the README and SECURITY.md
  have always said it does, instead of discovering the other address family anyway.
- **Every probe ignores `HTTP_PROXY` and `HTTPS_PROXY`**, so the HTTP check measures
  the service rather than a proxy, and the target is not disclosed to one.
- **Credentials in an external prober's URL are redacted** in the report and in
  `--json`.
- **Terminal control characters from remote input are stripped** from the text report,
  so a certificate subject or DNS name cannot repaint the operator's screen.
- **An IPv4-mapped IPv6 target literal is treated as IPv4.**
- **"No route to host" is no longer reported as a firewall dropping packets.**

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

[Unreleased]: https://github.com/johan-becker/reachdoc/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/johan-becker/reachdoc/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/johan-becker/reachdoc/releases/tag/v0.1.0
