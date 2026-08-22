# reachdoc

[![CI](https://github.com/johan-becker/reachdoc/actions/workflows/ci.yml/badge.svg)](https://github.com/johan-becker/reachdoc/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/johan-becker/reachdoc.svg)](https://pkg.go.dev/github.com/johan-becker/reachdoc)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**"Why can't anyone reach my self-hosted service?"**

reachdoc walks the entire path from your process to the public internet, in order,
and names the **first** thing that is actually broken — plus what to do about it.

Self-hosters lose evenings to this. The service is bound to `127.0.0.1` instead of
`0.0.0.0`. A firewall rule. A router with no port forward. DNS pointing at an address
the line gave up three weeks ago. An expired certificate. Or — increasingly — the ISP
quietly moved the line behind carrier-grade NAT, and no port forward will ever work
again, however many evenings go into trying.

reachdoc finds it in one command.

```
$ reachdoc http://media.example.com:8096

reachdoc 0.1.0  https://github.com/johan-becker/reachdoc
Diagnosing http://media.example.com:8096/

 x  Local listener              Port 8096 is bound to loopback only, so nothing outside this
                                machine can reach it.
        Found: 127.0.0.1:8096 (jellyfin, pid 4242)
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
    ... nine more steps, all blocked by the same cause ...

------------------------------------------------------------------------------------------------
MOST LIKELY CAUSE
  Local listener
  Port 8096 is bound to loopback only, so nothing outside this machine can reach it.

  What to do
    1. Change the service's listen address from 127.0.0.1 to 0.0.0.0 ...

12 checks, 1 failed, 11 not run  (exit 1)
```

The first failure stops the chain. Once the service is bound to loopback, every later
step would fail too, and a screen full of cascading failures hides the one that matters.

## No dependencies

reachdoc is **Go standard library only**. No third-party modules, no vendored tree,
nothing to audit but the code in this repository — including its own DNS client, which
exists because the standard resolver cannot report a TTL or show a CNAME chain, and
both of those are diagnoses.

```
$ cat go.mod
module github.com/johan-becker/reachdoc

go 1.23
```

## Install

```sh
go install github.com/johan-becker/reachdoc/cmd/reachdoc@latest
```

Or from a clone:

```sh
git clone https://github.com/johan-becker/reachdoc
cd reachdoc
go build ./cmd/reachdoc
```

Requires Go 1.23 or newer. Runs on Linux, macOS, Windows and the BSDs.

Run it **on the machine that serves the service**. reachdoc inspects local sockets,
the local firewall and the local routing table; pointed at somebody else's host it
skips those steps and checks only what can be seen from outside.

## Usage

```sh
reachdoc media.example.com:8096          # a host and a port
reachdoc https://media.example.com       # a URL: adds the TLS and HTTP steps
reachdoc --port 22 192.168.1.50          # an address and an explicit port
reachdoc --json https://example.com      # machine-readable, stable schema
```

A bare name with no port is treated as `https://name:443`. Ports 80 and 8080 imply
HTTP, 443 and 8443 imply HTTPS; anything else is checked as plain TCP, with the TLS
and HTTP steps skipped. Pass a URL to be explicit.

## The chain

Twelve steps, in the order a packet travels:

| # | Step | What it establishes |
|---|------|---------------------|
| 1 | **Local listener** | Is anything listening on the port, and on *which* interface? Distinguishes `127.0.0.1`/`::1` from `0.0.0.0`/`::` from one specific address. |
| 2 | **Local firewall** | Reads ufw, firewalld, nftables, iptables, pf, the macOS application firewall or Windows Firewall, and turns each into the exact command that opens the port. |
| 3 | **Host interfaces** | Enumerates addresses and classifies them: RFC 1918, link-local, loopback, CGNAT, public. |
| 4 | **LAN reachability** | Connects to the service on the host's own LAN address. A refusal and a timeout mean different things and get different answers. |
| 5 | **Default gateway** | Finds the default route and checks the router answers. |
| 6 | **NAT and CGNAT** | Compares this host's egress address with the address the internet sees. Flags `100.64.0.0/10` (RFC 6598) explicitly and detects double NAT where the WAN side is itself RFC 1918. |
| 7 | **Public IP** | What the internet sees, over IPv4 and IPv6. |
| 8 | **External port** | *(opt-in)* Asks a prober you name to connect from outside. |
| 9 | **DNS** | Resolves A and AAAA, compares them against the discovered public addresses, reports the TTL, follows the CNAME chain, and spots stale records and split-horizon setups. |
| 10 | **TLS certificate** | Validates the chain, checks the name, reports days to expiry, and separates expired from wrong-name from self-signed from *missing intermediate*. |
| 11 | **HTTP response** | Makes the request a visitor makes, follows and reports the whole redirect chain, and detects the "redirects to HTTPS but TLS is broken" loop. |
| 12 | **IPv6 and dual stack** | AAAA published but no IPv6 route, IPv6-only reachability, and IPv6 as the way out of carrier-grade NAT. |

### Carrier-grade NAT

This is the check the tool was written for. If your router's WAN address starts with
`100.64.` through `100.127.`, your line shares one public IPv4 address with many other
customers and inbound connections are dropped by the ISP before they reach you. No port
forward, UPnP mapping, NAT-PMP request, firewall change or new router can alter that.

reachdoc says so plainly and names the three things that do work: ask the ISP for a
public IPv4 address, publish an AAAA record and open the port in the router's IPv6
firewall, or use a relay (a WireGuard tunnel to a VPS you control, Tailscale Funnel,
Cloudflare Tunnel).

The one number reachdoc cannot read for itself is the router's WAN address. Read it off
the router's status page and pass it:

```sh
reachdoc --wan-ip 100.72.4.9 https://media.example.com
```

Without it, reachdoc still detects CGNAT when this host itself holds a `100.64/10`
address or when the echoed public address is in that range — it simply cannot tell an
ordinary NAT from a double NAT.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Nothing reachdoc can check is wrong |
| `1` | A check failed |
| `2` | Warnings only |
| `3` | reachdoc was invoked wrongly and nothing ran |

## JSON

`--json` writes one document with a stable schema, versioned by `schema_version`.
Fields are added, never removed or repurposed, without incrementing it.

```json
{
  "tool": "reachdoc",
  "version": "0.1.0",
  "schema_version": 1,
  "started_at": "2026-03-14T12:00:00Z",
  "duration_ms": 412,
  "target": { "raw": "http://media.example.com:8096", "scheme": "http", "host": "media.example.com", "port": 8096, "path": "/" },
  "results": [
    {
      "id": "local_listener",
      "title": "Local listener",
      "status": "pass",
      "summary": "Port 8096 is listening on all interfaces.",
      "detail": ["Found: 0.0.0.0:8096 (jellyfin, pid 4242)"],
      "facts": { "bind_scope": "wildcard", "port": 8096, "source": "/proc/net/tcp" },
      "duration_ms": 1
    }
  ],
  "verdict": { "status": "pass", "cause": "Everything reachdoc can check from here is working. ..." },
  "summary": { "total": 12, "pass": 9, "warn": 0, "fail": 0, "skip": 3, "blocked": 0 },
  "exit_code": 0
}
```

`status` is one of `pass`, `warn`, `fail`, `skip`, `blocked`. `facts` is documented per
check and is the part to script against; `summary` and `detail` are prose and may be
reworded.

## What leaves your machine

reachdoc is a network tool, so it is explicit about this.

| | Sends what, where | Off with |
|---|---|---|
| **Public address discovery** *(on by default)* | An HTTPS GET to `api.ipify.org`, `icanhazip.com` or `ifconfig.co`, which answer with the address they see. Nothing about your service is sent. | `--public-ip=ADDR` |
| **Second-opinion DNS** *(on by default)* | One DNS query for your target's name to `1.1.1.1:53`, to spot split-horizon setups. | `--compare-resolver=off` |
| **External port probe** *(off by default)* | Your public address and the port number, to the prober **you** name. | omit `--external` |

Everything else happens between this host and its own network.

### Writing an external prober

There is no default prober, on purpose: reachdoc will not choose a third party to tell
about your open port. Point `--external-prober` at any HTTP endpoint that follows this
contract:

> An external prober endpoint receives GET requests with `host` and `port` (as query
> parameters, or substituted for `{host}` and `{port}` in the URL) and answers either
> JSON `{"open": true, "detail": "..."}` or one plain-text word: `open` or `closed`.

That is small enough to be a few lines on a VPS you already own:

```sh
reachdoc --external --external-prober 'https://probe.example.net/check' https://media.example.com
reachdoc --external --external-prober 'https://probe.example.net/{host}/{port}' https://media.example.com
```

Both forms work; test yours with `curl` before pointing reachdoc at it.

## Flags

```
  -port port                TCP port to diagnose, overriding any port in TARGET
  -timeout budget           budget for each individual network operation (default 5s)
  -json                     write the report as JSON with a stable schema
  -verbose                  show the supporting detail of checks that passed too
  -continue                 run every check instead of stopping at the first failure
  -external                 ask an external prober to connect from outside
  -external-prober URL      the prober to ask
  -resolver server          resolve through this DNS server instead of the system resolver
  -compare-resolver server  DNS server for a second opinion (default "1.1.1.1:53"; "off" disables)
  -wan-ip address           the WAN address from your router's status page
  -public-ip address        your public address(es), comma separated, instead of discovering them
  -color auto               colourise the report: auto, always or never
  -version                  print the version and exit
```

`NO_COLOR` is honoured and overrides `--color`.

## Design

Everything reachdoc touches outside its own process goes through a narrow interface —
`Resolver`, `Dialer`, `HTTPDoer`, `InterfaceLister`, `ListenerLister`, `FirewallInspector`,
`GatewayFinder`, `EgressAddrer`, `PublicIPDiscoverer`, `TLSProber`, `ExternalProber`,
`Commander`. Every check is a value with one method:

```go
type Check interface {
    ID() string
    Title() string
    Run(ctx context.Context, env *Env) Result
}
```

`Env` holds only those interfaces. Production wires the implementations in
`internal/netprobe`; every test wires the fakes in `internal/netprobe/fake`. The result
is that **no test touches the network, DNS, the routing table or a firewall** — not by
convention but by construction. `go test ./...` passes with the cable unplugged.

Where a real protocol is needed, the tests build it rather than mock it away: the DNS
codec is exercised against hand-built wire bytes including compression pointers, the TLS
prober completes a real handshake over an in-memory pipe, and the certificate tests issue
real certificates against the suite's fixed clock so no fixture can expire.

```
cmd/reachdoc      the command: flags, wiring, exit codes
internal/checks   the twelve checks, the chain and the runner
internal/netprobe interfaces, real implementations, address and NAT classifiers
internal/report   the human report, the verdict and the JSON document
```

## Verification

```sh
gofmt -l . && go vet ./... && go build ./... && go test -race ./...
```

CI runs exactly that on Linux, macOS and Windows, against both the declared minimum Go
and the current stable release. Two further jobs keep this README honest: one fails if
`go.mod` ever grows a requirement or a non-standard-library package appears anywhere in
the import graph, and one runs the whole suite inside an empty network namespace with
`GOPROXY=off`, which is the only real proof that no test touches the network.

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
Copyright (c) 2026 Johan Becker.
