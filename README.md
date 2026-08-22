![reachdoc banner](docs/assets/banner.svg)

[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev/dl/)
[![CI](https://github.com/johan-becker/reachdoc/actions/workflows/ci.yml/badge.svg)](https://github.com/johan-becker/reachdoc/actions/workflows/ci.yml)
[![Dependencies](https://img.shields.io/badge/dependencies-none-2ea043?style=flat)](go.mod)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue?style=flat)](LICENSE)

reachdoc is a command-line diagnostic for one question: **why can't anyone reach my
self-hosted service?** It walks the seventeen steps a packet takes from the process on
this machine out to the public internet and back in through DNS, TLS and HTTP, stops
at the first step that is actually broken, and prints one verdict with the command
that fixes it.

I wrote it after spending an evening on a port forward that could never have worked,
because the line had quietly been moved behind carrier-grade NAT. It is a single Go
binary that depends on nothing but the standard library.

## 1. The problem

A friend says your Jellyfin does not load. You check, and it works — from your laptop,
on your own network. Now you have a list of suspects and no order to work through them
in: the bind address, the host firewall, the router's port forward, the DNS record, the
certificate, the ISP. Each tool you reach for answers one narrow question. `ss -tlnp`
sees the socket but not the router. `curl` from the LAN sees the router but not the
carrier. `dig` sees the record but not whether it is stale. A public port checker sees
a closed port and cannot say which of the six layers closed it.

The order matters, because these failures cascade. A service bound to `127.0.0.1` fails
every later check too, and a screen full of red hides the one line that mattered.
reachdoc walks the path in packet order, stops at the first real breakage, marks
everything after it as *not run*, and names the cause once:

```
MOST LIKELY CAUSE
  Local listener
  Port 8096 is bound to loopback only, so nothing outside this machine can reach it.
```

The most common causes it was built to name, in the order they occur: a loopback-only
bind, a host firewall that never got a rule, a missing port forward, carrier-grade NAT,
a stale DNS record, an expired certificate, and an AAAA record pointing into an IPv6
network that has no route.

## 2. Install

From a clone, which is the whole build:

```sh
git clone https://github.com/johan-becker/reachdoc
cd reachdoc
go build ./cmd/reachdoc
```

Or straight into `GOBIN`:

```sh
go install github.com/johan-becker/reachdoc/cmd/reachdoc@latest
```

Go 1.23 or newer, and nothing else. `go.mod` has no `require` block, there is no
`go.sum` and no vendor directory; the whole program is the standard library and the
code in this repository. Every push cross-compiles the tree for Linux, macOS, Windows,
FreeBSD, OpenBSD and NetBSD across `amd64`, `arm64` and `arm`, and runs the tests on
Linux, macOS and Windows.

**Run it on the machine that serves the service.** reachdoc reads local sockets, the
local firewall and the local routing table. Pointed at an IP address that is not one of
this machine's own, every step that reads local state — the listening socket, the
firewall, the LAN address, the IPv6 situation — skips itself and says so, and the steps
that can still tell the truth from here (DNS, TLS, HTTP) run as usual. That is
deliberate: those local answers would be about the wrong machine.

## 3. A real run

A service is up, the port is right, and nobody outside can reach it. This is the
transcript of `reachdoc` against a `python3 -m http.server 8096 --bind 127.0.0.1`,
verbatim:

```console
$ reachdoc http://127.0.0.1:8096

reachdoc 0.1.0  https://github.com/johan-becker/reachdoc
Diagnosing http://127.0.0.1:8096/

 -  Service preset              No service preset was named.
 x  Local listener              Port 8096 is bound to loopback only, so nothing outside this
                                machine can reach it.
        Found: 127.0.0.1:8096 (Python, pid 59282)
        A socket bound to 127.0.0.1 or ::1 accepts connections from this machine and from
        nothing else: not from another machine on your LAN, and not from the internet.
        This is the most common self-hosting mistake by a wide margin. No port forward, firewall
        rule or DNS record can work around it, because the packets never leave the loopback
        interface.
        fix
          1. Change the service's listen address from 127.0.0.1 to 0.0.0.0 (all IPv4 interfaces)
             or :: (all interfaces), then restart it. The setting is usually called bind,
             bind_address, listen, listen_address, host or HTTP_HOST.
          2. Docker publishes to loopback when the host address is given explicitly: -p
             127.0.0.1:8096:8096 only listens locally. Use -p 8096:8096 instead.
          3. If binding to loopback is deliberate (the usual reason is that a reverse proxy sits
             in front), point reachdoc at the reverse proxy's port instead: that is the port the
             outside world actually connects to.
 .  Local firewall              Not run: an earlier step already failed (Local listener).
 .  Host interfaces             Not run: an earlier step already failed (Local listener).
 .  IPv6 firewall               Not run: an earlier step already failed (Local listener).
 .  LAN reachability            Not run: an earlier step already failed (Local listener).
 .  Default gateway             Not run: an earlier step already failed (Local listener).
 .  Path MTU and MSS            Not run: an earlier step already failed (Local listener).
 .  NAT and CGNAT               Not run: an earlier step already failed (Local listener).
 .  Automatic port mapping      Not run: an earlier step already failed (Local listener).
 .  Public IP                   Not run: an earlier step already failed (Local listener).
 .  External port reachability  Not run: an earlier step already failed (Local listener).
 .  Hairpin NAT                 Not run: an earlier step already failed (Local listener).
 .  DNS                         Not run: an earlier step already failed (Local listener).
 .  Reverse proxy or CDN        Not run: an earlier step already failed (Local listener).
 .  TLS certificate             Not run: an earlier step already failed (Local listener).
 .  HTTP response               Not run: an earlier step already failed (Local listener).
 .  IPv6 and dual stack         Not run: an earlier step already failed (Local listener).

------------------------------------------------------------------------------------------------
MOST LIKELY CAUSE
  Local listener
  Port 8096 is bound to loopback only, so nothing outside this machine can reach it.

  What to do
    1. Change the service's listen address from 127.0.0.1 to 0.0.0.0 (all IPv4 interfaces) or ::
       (all interfaces), then restart it. The setting is usually called bind, bind_address,
       listen, listen_address, host or HTTP_HOST.
    2. Docker publishes to loopback when the host address is given explicitly: -p
       127.0.0.1:8096:8096 only listens locally. Use -p 8096:8096 instead.
    3. If binding to loopback is deliberate (the usual reason is that a reverse proxy sits in
       front), point reachdoc at the reverse proxy's port instead: that is the port the outside
       world actually connects to.

18 checks, 1 failed, 17 not run  (exit 1)
```

Nothing after step 1 ran, because nothing after step 1 could have told the truth. Pass
`--continue` to run the whole chain anyway; the verdict still names the first failure.

Glyphs are `+` pass, `!` warn, `x` fail, `-` skipped (the step does not apply) and `.`
not run (an earlier step failed). Passing steps print their summary only; `--verbose`
prints their supporting detail as well.

## 4. Carrier-grade NAT, the check this exists for

If your ISP has put your line behind carrier-grade NAT, the router's WAN address is in
`100.64.0.0/10` (RFC 6598), your public IPv4 address is shared with hundreds of other
customers, and **no port forward on your side can ever work**. Every hour spent on
UPnP, a different router or a firewall rule is wasted. Most guides never mention it,
and the router's status page shows the address without a word of explanation.

reachdoc detects it from three angles: the WAN address you hand it, this host's own
egress address, and the address a public endpoint echoes back. Step 6 of a run where
the WAN address was supplied with `--wan-ip` — the exact command is under the
transcript, because it matters here:

```console
 x  NAT and CGNAT               This line is behind carrier-grade NAT, so no port forward can
                                ever make it reachable over IPv4.
        This host's IPv4 source address towards the internet: 192.168.1.25
        The IPv4 address the internet sees: 203.0.113.10 (reported by --public-ip)
        The router's WAN address, as given by --wan-ip: 100.72.4.9
        The router's WAN address 100.72.4.9 is inside 100.64.0.0/10, the range reserved for
        carrier-grade NAT (RFC 6598).
        An address in 100.64.0.0/10 belongs to the ISP's own internal network, not to you. Your
        line shares one public IPv4 address with many other customers, and the ISP's equipment
        decides where inbound packets go.
        Nothing on your side changes this: not a port forward, not UPnP or NAT-PMP, not a
        different router, not disabling the firewall. Inbound IPv4 connections are dropped
        before they ever reach your line.
        The tell-tale sign is a router whose WAN address looks private but is not one of the
        familiar 192.168/10./172.16 ranges.
        fix
          1. Ask the ISP to move you off CGNAT and give you a public IPv4 address. Many will do
             it for free on request; some charge a small monthly fee. The words that work are
             "please give me a public IPv4 address, not CGNAT".
          2. Or reach the service over IPv6, which has no carrier NAT at all: publish an AAAA
             record and allow the port inbound in the router's IPv6 firewall. IPv6 has no port
             forwarding, only a firewall rule.
          3. Or use a relay, where the connection is made outbound from your side and met in the
             middle: a wireguard tunnel to a cheap VPS you control, Tailscale/headscale with
             Funnel, or Cloudflare Tunnel.
          4. Do not spend another evening on port forwarding, UPnP, or a new router. None of
             them can change what the carrier does.
```

That excerpt comes from
`reachdoc --wan-ip 100.72.4.9 --public-ip 203.0.113.10 --compare-resolver=off http://192.168.1.25:8096`
on a line that is *not* behind CGNAT: `--wan-ip` supplies the number a CGNAT router
would show, and `--public-ip` pins the echoed address so this README does not contain
my own. On a line that really is behind CGNAT, neither flag is needed — the same
verdict comes out of the discovered addresses, and `--wan-ip` only distinguishes
carrier-grade NAT from an ordinary double NAT.

The classifier behind it is table-tested across the whole address space in both
families, including `::ffff:100.64.0.0` style IPv4-in-IPv6 forms and both edges of
RFC 6598. When IPv6 works end to end, CGNAT is reported as a warning rather than a
failure, because IPv6 is the way out of it.

## 5. The seventeen checks, and the preset in front of them

Step 0 is `--preset`, which is not a network check at all: it names the service being
diagnosed, supplies its default port and scheme, and carries the failures peculiar to
*that* service. Section 5.1 covers it. The seventeen after it walk the packet.

| # | Step | What it establishes |
|---|------|---------------------|
| 1 | Local listener | Whether anything is listening on the port, and on *which* address. Separates `127.0.0.1`/`::1` from `0.0.0.0`/`::` from one specific address, and names the process. Reads `/proc/net/tcp` on Linux, `lsof` or `netstat` elsewhere. |
| 2 | Local firewall | Reads ufw, firewalld, nftables, iptables, pf, the macOS application firewall or Windows `advfirewall`, and turns what it finds into the exact command that opens the port. Warns rather than fails when it cannot be sure. |
| 3 | Host interfaces | Enumerates every address and classifies it: loopback, link-local, RFC 1918 / RFC 4193 private, CGNAT, documentation, 6to4, Teredo, NAT64, public. |
| 4 | IPv6 firewall | The *other* ruleset. `iptables` and `ip6tables` are two lists with two policies, and one family's success never stands in for the other's. |
| 5 | LAN reachability | Connects to the service on the host's own LAN address. A refusal (no socket) and a timeout (something dropping packets) are different diagnoses and get different fixes. |
| 6 | Default gateway | Finds the default route and checks the router answers. |
| 7 | Path MTU and MSS | How big a packet may be on the way out, the MSS that implies, and any smaller MTU the kernel has already cached. Names 1492 as PPPoE, and explains the black hole where TCP connects but large responses hang. |
| 8 | NAT and CGNAT | Compares this host's egress address, the router's WAN address and the address the internet sees, and reports direct, single NAT, double NAT or carrier-grade NAT. |
| 9 | Automatic port mapping | Asks the router over UPnP, NAT-PMP and PCP whether it already forwards this port, and *to which machine*. Read-only: reachdoc never creates a mapping. |
| 10 | Public IP | What the internet sees for this line, over IPv4 and IPv6. |
| 11 | External port reachability | *Opt-in.* Asks a prober you name to connect to the port from outside. |
| 12 | Hairpin NAT | Connects to this line's own public address from inside the LAN — the "works on mobile data, fails at home" case. Never a failure: it stops nobody on the internet. |
| 13 | DNS | Resolves A and AAAA, compares them with the discovered public addresses, follows the CNAME chain, reports TTLs, and spots stale records and split-horizon answers. |
| 14 | Reverse proxy or CDN | Places the resolved addresses in an offline table of published proxy ranges. Behind Cloudflare or a CDN, a port probe measures the edge and not you, and everything below reads differently. |
| 15 | TLS certificate | Completes the handshake, verifies the chain and the name, reports days to expiry (a warning under 21 days) and the negotiated version. |
| 16 | HTTP response | Makes the request a visitor makes, follows and reports the whole redirect chain, reads HSTS, and catches the "redirects to HTTPS but TLS is broken" loop. |
| 17 | IPv6 and dual stack | AAAA published with no IPv6 route, IPv6-only reachability, and whether IPv6 offers a way past a carrier NAT. |

Steps 15 and 16 are skipped for a plain TCP target, steps 13 and 14 for an address
literal, and step 11 unless `--external` is given. A skipped step says so and never
counts as a pass.

### 5.1 Service presets

Every step above answers *can a packet get there*. `--preset` answers the question that
comes next every single time: the packet arrived, the service answered it, and the
service refused the request. Those failures look exactly like unreachability and are
none of it.

```sh
reachdoc --preset nextcloud cloud.example.com     # 443, https, and the trusted_domains trap
reachdoc --preset jellyfin media.example.com      # 8096, http, and the published server URL
reachdoc --list-presets                           # all of them
```

| `--preset` | Ports | What it knows |
| --- | --- | --- |
| `nextcloud` | 443, 80 | `trusted_domains` — an unlisted Host header gets "Access through untrusted domain" instead of the login page. `overwriteprotocol`, `trusted_proxies`. |
| `jellyfin` | 8096, 8920 | The published server URL handed to remote clients, WebSocket upgrades through the proxy, known proxies. |
| `immich` | 2283 | nginx's 1 MB `client_max_body_size` — everything works and every video upload fails. The mobile app's server endpoint. |
| `home-assistant` | 8123 | `use_x_forwarded_for` **and** `trusted_proxies`; without both, every request through a proxy is a 400. `external_url`. |
| `plex` | 32400 | Plex's own relay makes a broken port forward look like a working one, at a few megabits. Remote Access, custom access URLs. |
| `vaultwarden` | 443, 80, 8080 | Browsers refuse the crypto APIs outside a secure context, so over plain HTTP the login silently fails. `DOMAIN`, WebSockets. |
| `gitea` | 3000, 22 | `ROOT_URL` — a perfect web interface handing out unusable clone URLs. SSH is a second port and a second forward. |
| `minecraft` | 25565 | An empty `server-ip=`, the `_minecraft._tcp` SRV record, and that Bedrock is UDP and out of scope. |

A preset is a default, never an override: a port or a scheme you typed always wins, so
`--preset jellyfin media.example.com:9096` diagnoses 9096 and says that 9096 is not one
of Jellyfin's ports. The step warns when the port is unexpected or when a TLS service is
being diagnosed over plain HTTP; otherwise it passes, and its advice appears under the
verdict when nothing else in the chain is broken — which is precisely when the service's
own configuration is the last suspect standing.

`--preset-file FILE` adds your own, and replaces a built-in of the same name:

```json
{
  "presets": [
    {
      "name": "paperless",
      "aliases": ["paperless-ngx"],
      "ports": [8000],
      "scheme": "http",
      "summary": "Paperless-ngx document archive",
      "gotchas": ["PAPERLESS_URL has to name the external address, or every upload is rejected as a CSRF failure while the site itself works."],
      "fix": ["Set PAPERLESS_URL=https://docs.example.com in docker-compose.yml, then restart."]
    }
  ]
}
```

A preset with no `gotchas` is rejected: knowing a port number is not worth a flag.

## 6. How it works

### The chain

Each check is a value with one method, and the runner is a loop over an ordered slice:

```go
type Check interface {
    ID() string
    Title() string
    Run(ctx context.Context, env *Env) Result
}
```

A `Result` carries a status, a one-line summary, detail lines, a numbered fix, an
error and a `Facts` map that becomes the JSON. The runner stops at the first
`StatusFail` and marks every remaining check `blocked_by` that check's id, unless
`--continue` is set. Checks hand findings to later checks through a small shared
`State` — the resolved addresses, the discovered public addresses, the NAT situation —
so step 12 can ask what step 9 saw without repeating the query.

### Everything external is an interface

`Env` holds the target, the clock, a handful of options, the shared `State` — and
otherwise nothing but interfaces: `Resolver` (twice: the primary and the
second-opinion one), `Dialer`, `HTTPDoer`, `InterfaceLister`, `ListenerLister`,
`FirewallInspector`, `GatewayFinder`, `EgressAddrer`, `PublicIPDiscoverer`,
`TLSProber`, `ExternalProber`, `PortMapper` and `PathMTUReader`. Two more sit a layer
below: `Commander`, through which every system implementation that shells out to `lsof`,
`nft`, `ip route` or `route` does it, and `PacketExchanger`, which is the only thing in
the UPnP, NAT-PMP and PCP code that touches a socket — the codecs above it are pure
functions run against recorded bytes. `cmd/reachdoc` builds one `Env` through a factory that wires the real
implementations from `internal/netprobe`; every test builds one that wires
`internal/netprobe/fake`. **No test opens a socket, resolves a name, reads the routing
table or runs a firewall command** — not by convention but because there is no path
from a check to the operating system that does not go through that struct.

Where a real protocol is needed, the tests build it rather than mock it away: the DNS
codec is exercised against hand-built wire bytes including compression pointers, the
TLS prober completes a real handshake over `net.Pipe`, the NAT-PMP, PCP, SSDP and SOAP
codecs run against recorded router bytes — a real `FRITZ!Box` SSDP reply, a nested IGD
device description, the `714 NoSuchEntryInArray` fault — and the certificate tests issue
certificates at run time against the suite's fixed clock, so no fixture can expire.

### A DNS client, because the resolver hides the diagnosis

`net.Resolver` answers with addresses. A stale-record diagnosis needs the TTL, and a
misdirected name needs the CNAME chain, and the standard resolver reports neither. So
`internal/netprobe` speaks DNS itself: `dns.go` is a query and reply codec with
compression-pointer support, and `resolver.go` is the client — UDP with a TCP retry
when the reply comes back truncated, transaction-id checking, and CNAME following
bounded against pointer loops and chains longer than eight links. Given `--resolver`, step 9 prints what it
actually read off the wire:

```console
        www.microsoft.com is an alias for www.microsoft.com-c-3.edgekey.net (TTL 1 hour(s))
        www.microsoft.com-c-3.edgekey.net is an alias for e13678.dscb.akamaiedge.net (TTL 15
        minute(s))
        A: 2.18.69.217 (TTL 20 second(s))
        AAAA: 2a02:26f0:11a:49f::356e and 2a02:26f0:11a:4b7::356e (TTL 20 second(s))
```

Without `--resolver` the system resolver is used, and the report says plainly that no
TTL is available and how to get one.

### A TLS prober that separates the certificate failures

"Certificate error" is not a diagnosis. The prober completes the handshake with
verification turned off, keeps the presented chain, and then verifies it itself, which
is what lets the check tell expired from not-yet-valid from wrong-name from
self-signed from an untrusted issuer from a chain that stops at the leaf — six
outcomes with six different fixes. Against a local service holding a certificate made
by `openssl req -x509`:

```console
 x  TLS certificate             The certificate is self-signed, so no browser will trust it.
        Presented by media.example.com, issued by media.example.com
        Valid from 2026-08-22T12:58:47Z to 2027-08-22T12:58:47Z
        Names on the certificate: media.example.com and 192.168.1.25
        Negotiated TLS 1.3 with TLS_AES_256_GCM_SHA384
        A self-signed certificate encrypts the connection but proves nothing, and every client
        shows a full-page warning before letting anyone past it.
        This is what a service ships with by default, and what a reverse proxy serves when it
        has no certificate configured for this name.
        error: x509: certificate signed by unknown authority
```

### Layout

| Path | Contents |
| --- | --- |
| `cmd/reachdoc` | Flags, wiring, exit codes. The only place that constructs real implementations. |
| `internal/checks` | The seventeen checks, the ordered chain, the short-circuiting runner, the target parser, the NAT classifier's decision table. |
| `internal/netprobe` | The interfaces, their system implementations (`/proc/net/tcp`, `lsof`, `netstat`, `route`, ufw, firewalld, nft, iptables, pfctl, netsh), the DNS wire client, the TLS prober, the UPnP/NAT-PMP/PCP codecs and the address classifier. |
| `internal/netprobe/fake` | The fakes every test wires. |
| `internal/report` | The human report, the verdict, and the versioned JSON document. |

## 7. Reference

### Target

```sh
reachdoc media.example.com:8096                # host and port
reachdoc https://media.example.com             # a URL: adds the TLS and HTTP steps
reachdoc --port 22 192.168.1.50                # an address and an explicit port
reachdoc --preset jellyfin media.example.com   # the service's own port, and its gotchas
```

A bare name with no port means `https://name:443`. Ports 80 and 8080 imply HTTP, 443
and 8443 imply HTTPS; any other port is checked as plain TCP with the TLS and HTTP
steps skipped. Pass a URL to be explicit.

### Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--port PORT` | from the target | TCP port to diagnose, overriding any port in the target |
| `--timeout BUDGET` | `5s` | budget for each individual network operation |
| `--json` | off | write the report as JSON with a stable schema |
| `--fix-script` | off | print the remediation as a commented shell script instead of the report |
| `--watch INTERVAL` | off | re-run on an interval and print only the transitions (minimum 5s) |
| `--explain CHECK` | | print the long form of one check and exit |
| `--quiet` | off | print only the final verdict, on one line |
| `--verbose` | off | show the supporting detail of checks that passed too |
| `--continue` | off | run every check instead of stopping at the first failure |
| `--external` | off | ask an external prober to connect from outside; needs `--external-prober` |
| `--external-prober URL` | none | the prober to ask |
| `--resolver SERVER` | system | resolve through this DNS server (`host[:port]`) and report TTLs |
| `--compare-resolver SERVER` | `1.1.1.1:53` | second opinion, to spot split horizon; `off` disables it |
| `--wan-ip ADDRESS` | none | the WAN address from the router's status page |
| `--public-ip ADDRESS` | discovered | your public address(es), comma separated, instead of discovering them |
| `--preset NAME` | none | the service being diagnosed: its default port and scheme, and the failures peculiar to it |
| `--preset-file FILE` | none | JSON file of your own service presets, replacing built-ins by name |
| `--list-presets` | | print the known presets and exit |
| `--proxy-ranges FILE` | none | JSON file of extra reverse-proxy or CDN ranges, consulted before the built-in table |
| `--color MODE` | `auto` | `auto`, `always` or `never`; `NO_COLOR` overrides it |
| `--no-color` | off | the same as `--color=never` |
| `--version` | | print the version and exit |

### Reverse proxy ranges

Step 14 places the resolved addresses in a table of published proxy and CDN ranges.
The built-in table covers Cloudflare, Fastly, Amazon CloudFront, Google's load balancer
and Akamai, and it is a snapshot: a range added after the release you are running will
not be recognised. `--proxy-ranges FILE` puts your own entries in front of it, which is
also how a reverse proxy of your own gets recognised:

```json
{
  "providers": [
    {
      "name": "the VPS in Frankfurt",
      "note": "My own front end; the origin firewall only lets it in.",
      "prefixes": ["203.0.113.0/24", "2001:db8:1::/48"]
    }
  ]
}
```

An unreadable or malformed file is a usage error (exit 3) before any check runs, rather
than a silently empty table.

### Output modes

Exactly one of these at a time; giving two is a usage error rather than a silent
precedence rule.

| Mode | What goes to stdout |
| --- | --- |
| *(default)* | the ordered report and one verdict |
| `--quiet` | the verdict alone, on one line: `fail  NAT and CGNAT: This line is behind carrier-grade NAT…` |
| `--json` | the whole run, with the schema below |
| `--fix-script` | the remediation as a commented script, never executed |
| `--watch INTERVAL` | only the transitions, as they happen |

Colour and the marked glyphs (`✓ ! ✗ – ·`) are on when stdout is a terminal. They are
off — and the report falls back to the ASCII `+ ! x - .` — when stdout is a pipe or a
file, when `NO_COLOR` is set to anything, or when `--no-color` or `--color=never` is
given. `--color=always` turns both back on for a pipe; `NO_COLOR` still wins over it.

### Exit codes

Honoured exactly, and identical in every output mode. They are an interface; a test
asserts that each mode returns the same code for the same run.

| Code | Meaning |
| --- | --- |
| `0` | nothing reachdoc can check is wrong |
| `1` | at least one check failed |
| `2` | warnings only, or the run was interrupted before it finished |
| `3` | reachdoc was invoked wrongly and nothing ran |

An interrupted run never exits `0`: it proves nothing about the steps it did not reach.

### JSON

`--json` writes one document whose shape is fixed by `schema_version`. Fields are
added, never removed or repurposed, without incrementing it — so a consumer that reads a
field today keeps reading it.

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | string | always `"reachdoc"` |
| `version` | string | the release that produced the document |
| `schema_version` | number | `1`; incremented only if a field is removed or changes meaning |
| `started_at` | string | RFC 3339, UTC |
| `duration_ms` | number | how long the whole run took |
| `target` | object | what was diagnosed |
| `results` | array | one entry per check, in chain order |
| `verdict` | object | the single answer |
| `summary` | object | the counts |
| `exit_code` | number | the same code the process returned |

`target`:

| Field | Type | Meaning |
| --- | --- | --- |
| `raw` | string | exactly what was typed |
| `scheme` | string | `http`, `https` or `tcp` |
| `host` | string | a hostname or an IP literal, unbracketed |
| `port` | number | the TCP port |
| `path` | string | the request path used by the HTTP step |

`results[]`:

| Field | Type | Present |
| --- | --- | --- |
| `id` | string | always — the stable machine name, and the argument to `--explain` |
| `title` | string | always |
| `status` | string | always — `pass`, `warn`, `fail`, `skip` or `blocked` |
| `summary` | string | always — prose, and may be reworded between releases |
| `duration_ms` | number | always |
| `facts` | object | when the check ran; the part worth scripting against |
| `detail` | array of string | when there is supporting detail |
| `fix` | array of string | when there is remediation |
| `error` | string | when an underlying error was reported |
| `blocked_by` | string | when `status` is `blocked`: the id that stopped the chain, or `interrupted` |

`verdict`: `status`, `cause`, and `check_id`, `title` and `fix` when a check is named.
`summary`: `total`, `pass`, `warn`, `fail`, `skip`, `blocked`.

Because `facts`, `detail`, `fix`, `error` and `blocked_by` are omitted when empty, a
skipped or blocked result has no `facts` at all and `.results[] | .facts.x` is `null`
for it. Script against `.status` first.

#### `facts`, per check

Keys are per check and are part of the schema on the same terms as everything else:
added, never removed or repurposed.

| `id` | Keys |
| --- | --- |
| `service` | `preset`, `ports`, `scheme`, `tls_expected` |
| `local_listener` | `port`, `bind_scope` (`none`/`loopback`/`wildcard`/`specific`/`unknown`), `listeners`, `listening_socket_count`, `source`, `loopback_probe` |
| `local_firewall` | `tools`, `port_allowed` (tool → `yes`/`no`/`unknown`) |
| `host_interfaces` | `addresses`, `global_ipv6`, `link_local_addresses`, `interface_count` |
| `ipv6_firewall` | `tools`, `port_allowed`, `ipv4_verdict`, `ipv6_verdict` |
| `lan_reachability` | `port`, `attempts` (address → `connected`/`refused`/`timeout`/`unreachable`) |
| `default_gateway` | `gateways` |
| `path_mtu` | `interface`, `interface_mtu`, `route_mtu`, `mtu`, `mss`, `mss_ipv6` |
| `nat` | `ipv4` and `ipv6`, each with `situation` (`direct`/`single-nat`/`double-nat`/`cgnat`/`unknown`), `egress`, `wan`, `public` and their `_class` |
| `port_mapping` | `services`, then one object per service (`upnp`, `nat-pmp`, `pcp`) with `available`, `refused`, `external_ip`, `mapping`, `table_readable`, `error` |
| `public_ip` | `ipv4`, `ipv4_source`, `ipv6`, `ipv6_source` |
| `external_port` | `host`, `port`, `endpoint`, `open` |
| `hairpin_nat` | `public_ipv4`, `port`, `outcome` |
| `dns` | `host`, `resolver`, `a`, `aaaa`, `ttl`, `cname_chain`, `matches_public_ipv4`, `matches_public_ipv6`, `proxied_by`, `compare_resolver`, `compare_a` |
| `proxied_dns` | `proxied_ipv4`, `proxied_ipv6`, `provider` |
| `tls` | `server_name`, `version`, `cipher_suite`, `alpn`, `subject`, `issuer`, `not_before`, `not_after`, `san`, `chain_length`, `days_until_expiry`, `handshake_error` |
| `http` | `status`, `final_url`, `redirect_count`, `chain`, `loop` |
| `dual_stack` | `aaaa_records`, `host_ipv6`, `ipv6_default_route`, `public_ipv6` |

`summary` and `detail` are prose and may be reworded between releases. `id`, `status`
and the `facts` keys are not.

```console
$ reachdoc --json ... | jq -r '.results[] | "\(.status)\t\(.id)"'
skip	service
pass	local_listener
warn	local_firewall
pass	host_interfaces
skip	ipv6_firewall
pass	lan_reachability
pass	default_gateway
pass	path_mtu
fail	nat
blocked	port_mapping
blocked	public_ip
blocked	external_port
blocked	hairpin_nat
blocked	dns
blocked	proxied_dns
blocked	tls
blocked	http
blocked	dual_stack
```

```console
$ reachdoc --json ... | jq '{tool, version, schema_version, target, summary, exit_code}'
{
  "tool": "reachdoc",
  "version": "0.1.0",
  "schema_version": 1,
  "target": {
    "raw": "http://192.168.1.25:8096",
    "scheme": "http",
    "host": "192.168.1.25",
    "port": 8096,
    "path": "/"
  },
  "summary": {
    "total": 18,
    "pass": 5,
    "warn": 1,
    "fail": 1,
    "skip": 2,
    "blocked": 9
  },
  "exit_code": 1
}
```

```console
$ reachdoc --json ... | jq '.results[8].facts'
{
  "ipv4": {
    "egress": "192.168.1.25",
    "egress_class": "private",
    "public": "203.0.113.10",
    "public_class": "documentation",
    "situation": "cgnat",
    "wan": "100.72.4.9",
    "wan_class": "cgnat"
  },
  "ipv6": {
    "situation": "unknown"
  }
}
```

`status` is one of `pass`, `warn`, `fail`, `skip`, `blocked`. A blocked result also
carries `blocked_by` with the id of the check that stopped the chain.

### Three ways to use the diagnosis

#### `--fix-script`

The report already contains the exact `ufw`, `firewall-cmd`, `nft`, `pfctl` and `netsh`
invocations for the firewall this host actually runs. `--fix-script` collects them into a
commented script for the detected OS — POSIX `sh` everywhere, PowerShell on Windows —
with the summary of each failing step above its commands.

**reachdoc does not execute a line of it, and will not.** Printing instead of applying is
the whole safety model. Every command in that file changes something, and a diagnostic
that applied its own conclusions would eventually apply a wrong one to somebody's
production host at two in the morning. Read it, then run it yourself.

```console
$ reachdoc --fix-script --wan-ip 100.72.4.9 --public-ip 203.0.113.10 --compare-resolver=off http://192.168.1.25:8096
#!/bin/sh
# reachdoc 0.1.0 -- remediation for http://192.168.1.25:8096/
# Generated from the run started at 2026-08-22T15:55:13Z.
#
# reachdoc did not run any of this, and will not. It is a diagnostic: it reads state and
# never changes it. Printing the remediation instead of applying it is deliberate, and
# it is the only reason this is safe to generate at all.
#
# Read every line before you run it. These commands change firewall rules, router
# configuration and service settings; several need root; and a command that fixes one
# host can lock you out of another.
#
# Lines beginning with the comment character are reachdoc's own advice, kept in place so
# this script explains itself. Everything else is a command, exactly as reachdoc would
# have printed it in the report.

set -eu

PORT='8096'
HOST='192.168.1.25'

# ==========================================================================
# 1. Local firewall  [WARN]
# The local firewall state for port 8096 could not be established with certainty.
# ==========================================================================

# Re-run with sudo for a definite answer, or check the rule list by hand using the
# commands below.

# Add to /etc/pf.conf: pass in proto tcp from any to any port 8096

sudo pfctl -f /etc/pf.conf
```

Deciding which line is a command and which is a sentence matters more than it looks.
"Docker publishes to loopback when the host address is given explicitly" begins with the
name of a program, so the test is a whitelist of first words — case-sensitive for shell
binaries, and anything ending in a full stop is prose. Being wrong that way round leaves
a command commented out; being wrong the other way round runs a sentence. A generated
script is checked with `sh -n` in the test suite, because the point of a script rather
than a list is that it can be run once it has been read.

#### `--watch INTERVAL`

A single run cannot diagnose an intermittent problem. A link that flaps, a DHCP lease
that moves at four in the morning, a firewall rule some other tool rewrites, an ISP that
drops the session nightly — running reachdoc by hand catches those only by luck.

`--watch` re-runs the whole chain on an interval and prints **only what changed**. The
baseline goes out once; after that, one line per check whose status actually moved. A
quiet screen is itself the finding.

```console
$ reachdoc --watch 5s --color=never --public-ip 203.0.113.10 --compare-resolver=off http://127.0.0.1:8096
reachdoc 0.1.0  watching http://127.0.0.1:8096/ every 5s. Only changes are printed.
17:54:42  baseline         fail             18 checks, 1 failed, 17 not run
17:55:01  local_listener   fail -> pass     Port 8096 is listening on all interfaces.
17:55:01  verdict          fail -> warn     The local firewall state for port 8096 could not be established with certainty.
^C
17:55:01  stopped after 3 runs and 2 transitions.
```

That is a real transcript: the service was started between the first run and the third.
A check that becomes *blocked* is deliberately not a transition — the check before it
failed, that failure is already on the line above, and sixteen `pass -> blocked` lines
would bury it. The minimum interval is 5 seconds, because comparing a run against one
that has not finished reports the interval rather than the network.

#### `--explain CHECK`

The report has room for one sentence and a numbered fix. `--explain` is the rest: what
the step establishes, why the failure it looks for is hard to see from the inside, and
what a pass does not prove.

```console
$ reachdoc --explain path_mtu
Path MTU and MSS  (path_mtu)
------------------------------------------------------------------------------------------------

This is the failure that does not look like a network failure at all. TCP connects, the
handshake completes, small responses arrive, and anything larger than one segment stops
dead. A photo will not load. A file download stalls at zero. A page with a long list spins
forever. Every diagnostic reports the service as up, because by every measure they take it
is.

The mechanism: some link on the path carries smaller packets than the sender assumes. PPPoE,
the usual DSL encapsulation, carries 1492 rather than 1500. A WireGuard tunnel carries 1420.
...
```

Every check in the chain has one, and a test fails the build if a check is added without
it. The ids are the ones in `--json`: `reachdoc --explain nat`, `--explain hairpin_nat`,
`--explain proxied_dns`.

## 8. What leaves your machine

reachdoc is a network tool pointed at your own infrastructure, so it is explicit about
every packet it sends anywhere but your own network.

| | What is sent, and where | Turn it off with |
|---|---|---|
| Public address discovery *(on by default)* | An HTTPS GET to `api.ipify.org` (`api6.ipify.org` for IPv6), `icanhazip.com` or `ifconfig.co`, which answer with the address they see. Nothing about your service is sent. | `--public-ip ADDRESS` |
| Second-opinion DNS *(on by default)* | One DNS query for your target's name to `1.1.1.1:53`, to compare with the system resolver's answer. | `--compare-resolver=off` |
| External port probe *(off by default)* | Your public address and the port number, to the prober **you** name. | omit `--external` |

`--public-ip ADDRESS` turns discovery off rather than pinning one family: give it one
address and reachdoc asks nobody, for either family.

Everything else happens between this host and its own network — including step 7, which
holds a short conversation with the router itself: an SSDP `M-SEARCH` to the LAN
multicast group, a NAT-PMP external-address request and a PCP `ANNOUNCE` to the default
gateway, and, if the router answers, two UPnP SOAP calls to read its external address
and its mapping for this one port.

reachdoc never changes anything: no firewall rules, no UPnP or NAT-PMP mappings, no
configuration files. Every system command it runs is a read-only status query, and every
router operation it issues is a read-only one — `GetExternalIPAddress` and
`GetSpecificPortMappingEntry`, never `AddPortMapping`. A NAT-PMP mapping request differs
from an address request by two bytes, so there is a test that inspects every datagram
that leaves the process and fails the build if one of them would change anything. It also ignores `HTTP_PROXY` and
`HTTPS_PROXY`: a proxy would measure the path to the proxy rather than the path to your
service, and would disclose the target to a party that is not in the table above.

There is no default external prober, on purpose: reachdoc will not pick a third party
to tell about your open port. `--external-prober` takes any HTTP endpoint that follows
this contract, which is a few lines on a VPS you already own:

> An external prober endpoint receives GET requests with `host` and `port` (as query
> parameters, or substituted for `{host}` and `{port}` in the URL) and answers either
> JSON `{"open": true, "detail": "..."}` or one plain-text word: `open` or `closed`.

```sh
reachdoc --external --external-prober 'https://probe.example.net/check' https://media.example.com
reachdoc --external --external-prober 'https://probe.example.net/{host}/{port}' https://media.example.com
```

Both forms work; `--external` without `--external-prober` is a usage error rather than
a silently chosen default.

## 9. Accuracy and limits

- **It must run on the host that serves the service.** Step 1 looks for a listening
  socket on this machine. Pointed at an address that is not this machine's, steps 1, 2,
  4 and 12 skip — they would otherwise report on the wrong host — and the rest of the
  chain runs. A hostname target is assumed to be this host, because that is what
  reachdoc is for; nothing can check that assumption from here.
- **TCP only.** A UDP service (WireGuard, DNS, game servers) is out of scope; nothing
  in the chain probes UDP. The exception is the router conversation in step 9, which is
  UDP by protocol and read-only by construction.
- **reachdoc does not measure a path MTU, it reads one.** Measuring means sending
  don't-fragment probes of decreasing size, which needs a raw socket or a
  platform-specific socket option; this program has neither build tags nor privileges.
  Step 7 reports the MTU of the link packets leave by and any smaller MTU the kernel has
  already cached for the route, which is real evidence — a cached value only appears once
  something has already sent a packet that was too big — and hands over the
  don't-fragment ping for the rest. A PPPoE router two hops away is invisible from here.
- **The proxy range table is a snapshot, not a lookup.** Step 14 recognises the ranges
  it shipped with. A provider that announces a new range is unrecognised until the table
  is updated, and `--proxy-ranges` exists so nobody has to wait for a release. It insists
  that *every* resolved address falls inside one provider before it calls a name proxied,
  because a single coincidental match would rewrite the meaning of half the report.
- **reachdoc cannot read the router's IPv6 firewall.** Step 4 reports this host's own
  IPv6 ruleset, which is the near half. IPv6 has no port forwarding, so the router's
  firewall is the entire remaining path, and it belongs to the router.
- **Firewall inspection degrades to a warning.** `pfctl`, `iptables` and `nft` need
  root to list rules. An unprivileged run reports what it could not read rather than
  guessing — `pf: pf state could not be determined`, plus the command to check by hand:

  ```console
   !  Local firewall              The local firewall state for port 8096 could not be established
                                  with certainty.
          pf: pf state could not be determined.
          macos-application-firewall: The macOS application firewall is off.
          fix
            1. Re-run with sudo for a definite answer, or check the rule list by hand using the
               commands below.
            2. Add to /etc/pf.conf: pass in proto tcp from any to any port 8096
            3. sudo pfctl -f /etc/pf.conf
  ```

  reachdoc warns; it never guesses that a firewall is open, and it never asserts that
  one is closed from a ruleset it could only partly read.
- **`--wan-ip` is the only way to tell double NAT from carrier-grade NAT.** reachdoc
  cannot log in to your router. Without it, CGNAT is still detected whenever this host
  or the echoed public address is inside `100.64.0.0/10`.
- **The outside-in view is only as good as the prober you name.** Without
  `--external`, nothing checks the port from the internet; the chain reasons from what
  it can see from the inside.
- **Split-horizon detection compares two resolvers, not the world.** A record that is
  wrong only at a third resolver, or only in one region, is invisible from here.
- **The IPv6 steps need a working IPv6 stack on this host.** On an IPv4-only line
  reachdoc reports that AAAA records lead somewhere it cannot follow, which is exactly
  what a visitor with IPv6 experiences, but it cannot test the path itself.
- **A pass is not a promise.** reachdoc checks the path it can see. It cannot see your
  ISP's inbound filtering, a hosting provider's security group, or a reverse proxy in
  another datacenter.

## 10. Development

```sh
gofmt -l . && go vet ./... && go build ./... && go test -race ./...
```

That is the whole toolchain: no linter to install, no code generation, no build tags.
CI runs exactly that command on Linux, macOS and Windows against Go 1.23 and current
stable, and adds four jobs whose only purpose is to keep this page honest:

| Job | What it would catch |
| --- | --- |
| `standard library only` | a `require` in `go.mod`, a `go.sum`, a vendor directory, or any non-standard-library package in the import graph |
| `tests with no network` | a test that opens a socket: the suite runs inside an empty network namespace with `GOPROXY=off` |
| `cross-compile` | a platform-specific build break on one of the ten OS/architecture pairs listed above |
| `banner and README` | a malformed or non-self-contained `docs/assets/banner.svg`, a README that no longer opens with it, or a relative link pointing at a file that does not exist |

Statement coverage, from `go test -cover ./...`:

| Package | Statement coverage |
| --- | ---: |
| `cmd/reachdoc` | 90.2 % |
| `internal/checks` | 93.8 % |
| `internal/netprobe` | 81.3 % |
| `internal/report` | 96.9 % |

11,712 lines of Go and 9,832 lines of tests: 453 test functions and 341 subtests,
table-driven throughout. The suite covers, by name, the loopback bind, CGNAT in both
families, double NAT, a stale DNS record, a split-horizon answer, an expired
certificate, a wrong-SAN certificate, a redirect loop, AAAA without a route, and the
short-circuit behaviour when an early check fails — and, since the expansion, a UPnP
mapping pointing at the wrong machine, a PPPoE 1492 link, a name resolving into
Cloudflare's ranges, an open IPv4 policy beside a closed IPv6 one, a router that will
not hairpin, and every service preset's own gotchas.

Three of those tests exist to stop a whole class of mistake rather than a single bug:
one inspects every datagram and SOAPAction the port mapper sends and fails if any of
them would change the router; one parses the generated `--fix-script` with `sh -n`; and
one asserts that every check in the chain has an `--explain` entry, so the chain cannot
grow a step nobody can be taught.

Contributions are welcome — [CONTRIBUTING.md](CONTRIBUTING.md) has the commit
conventions and what a pull request is expected to carry. Vulnerabilities go to
[SECURITY.md](SECURITY.md), not to the issue tracker. Participation is governed by the
[Code of Conduct](CODE_OF_CONDUCT.md), and all notable changes are recorded in
[CHANGELOG.md](CHANGELOG.md).

## 11. License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
Copyright (c) 2026 Johan Becker.
