package checks

import (
	"sort"
	"strings"
)

// Explanation is the long form of one check: what it establishes, why the
// failure it looks for is hard to see, and what a passing verdict does and
// does not prove.
//
// The report has room for one sentence and a fix. This is where the rest goes,
// because reachdoc is meant to leave somebody understanding their network
// rather than merely unblocked -- and because a diagnosis nobody understands
// gets applied once and forgotten.
type Explanation struct {
	ID    string
	Title string
	Text  string
}

// Explain returns the explanation for a check id.
func Explain(id string) (Explanation, bool) {
	e, ok := explanations[strings.ToLower(strings.TrimSpace(id))]
	return e, ok
}

// ExplainIDs lists every check that can be explained, in chain order, so the
// error message for an unknown id can name the real ones.
func ExplainIDs() []string {
	out := make([]string, 0, len(explanations))
	seen := map[string]bool{}
	for _, c := range Chain() {
		if _, ok := explanations[c.ID()]; ok {
			out = append(out, c.ID())
			seen[c.ID()] = true
		}
	}
	var extra []string
	for id := range explanations {
		if !seen[id] {
			extra = append(extra, id)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}

var explanations = map[string]Explanation{
	"service": {
		ID: "service", Title: "Service preset",
		Text: `Every other step in reachdoc answers one question: can a packet get from the
internet to this socket. A preset answers the question that comes next every single time,
which is what the service does with the packet once it arrives.

That distinction matters because the two failures are indistinguishable from the outside. A
Nextcloud whose hostname is missing from trusted_domains accepts the connection, completes the
TLS handshake, reads the request and answers "Access through untrusted domain". Every network
check passes, correctly, and the site is unusable. A Home Assistant behind a reverse proxy
without trusted_proxies answers 400 to everything. Vaultwarden over plain HTTP loads its login
page and then fails silently, because the browser will not hand out the crypto APIs outside a
secure context.

So a preset is not a convenience for typing a port number. It is the list of ways this
particular service refuses a request it received perfectly well, and it appears under the
verdict exactly when the network turns out to be fine -- the moment those become the only
suspects left.`,
	},
	"local_listener": {
		ID: "local_listener", Title: "Local listener",
		Text: `A listening socket has an address as well as a port, and the address decides who can
reach it. Bound to 127.0.0.1 the kernel will only deliver packets that arrived on the loopback
interface, which means packets this machine sent to itself. Bound to 0.0.0.0 or :: it accepts
connections on every interface.

This is first in the chain because it is the most common self-hosting mistake by a wide margin,
and because no later step can work around it. A port forward delivers packets to the host; the
host drops them. A firewall rule allows packets the socket will not accept. A DNS record sends
people to an address where nothing will answer. Every one of those looks broken, and every one
of them is fine.

It is also the one failure that testing from the machine itself cannot reveal: curl
localhost:8096 succeeds, because localhost is exactly the case a loopback bind allows.

reachdoc reads the socket table -- /proc/net/tcp on Linux, lsof or netstat elsewhere -- rather
than connecting, because that is what tells the bind address apart from the port. A refusal
from outside proves only that something answered.`,
	},
	"local_firewall": {
		ID: "local_firewall", Title: "Local firewall",
		Text: `A packet filter has two ways to say no, and they look completely different from the
other end. REJECT sends back an ICMP or a TCP reset, so the client fails immediately with
"connection refused". DROP says nothing at all, so the client waits for its own timeout. The
default on almost every distribution is DROP, which is why a firewall problem presents as a
hang rather than an error.

Reading the rules is harder than it sounds. iptables and nftables both let a rule jump into a
user chain, and every tool that manages a firewall for you -- ufw, firewalld, Docker, fail2ban
-- leaves the INPUT policy at DROP and puts its ACCEPT rules somewhere else entirely. A reader
that only looks at INPUT concludes that a perfectly open port is blocked. reachdoc follows the
jumps, the way the kernel does.

Listing rules also needs root on most systems. When reachdoc cannot read a ruleset it says so
and warns; it never guesses that a firewall is open, and it never asserts that one is closed
from a ruleset it could only read in part. A wrong firewall verdict short-circuits the whole
chain and hides the real cause.`,
	},
	"host_interfaces": {
		ID: "host_interfaces", Title: "Host interfaces",
		Text: `Every later step needs to know which of this host's addresses is which. An address
in 192.168.0.0/16, 10.0.0.0/8 or 172.16.0.0/12 is a LAN address and is never routed on the
internet. One in 100.64.0.0/10 looks private and is not: it belongs to the ISP, and it is the
single strongest sign of carrier-grade NAT. One in 169.254.0.0/16 or fe80::/10 means no DHCP
server answered and the machine is not really on a network at all.

IPv6 adds its own classes. fc00::/7 is the unique-local range, the IPv6 equivalent of a LAN
address, and publishing one in DNS reaches nobody. 2002::/16 is 6to4 and 2001::/32 is Teredo,
both tunnels that are mostly gone and mostly broken where they remain. 64:ff9b::/96 is NAT64,
which means something is translating.

Getting this classification right is what lets the NAT step tell a home router apart from a
carrier, and what stops the dual-stack step from reporting that a host has IPv6 when what it
has is a link-local address that reaches the switch and nothing further.`,
	},
	"ipv6_firewall": {
		ID: "ipv6_firewall", Title: "IPv6 firewall",
		Text: `A Linux host keeps two independent packet filters. iptables and ip6tables are
separate rulesets with separate policies, and nftables can hold separate ip and ip6 tables too.
The IPv4 one gets written, because that is the one a port forward needs. The IPv6 one keeps
whatever the distribution shipped, which is usually a DROP policy and no rule for the service.

The result is a host that is reachable over IPv4 and silently unreachable over IPv6, published
in an AAAA record that every IPv6-capable client tries first. Visitors on mobile networks and
on modern home lines wait for a timeout and then fall back; some clients give up before they
do. Everyone testing from an IPv4-only network sees nothing wrong.

That is why this is a step of its own and why an open IPv4 policy is never allowed to answer
for IPv6. Tools that genuinely hold one ruleset for both families -- ufw, firewalld, pf, the
Windows firewall -- do answer for both, and reachdoc knows which is which.

There is a second half reachdoc cannot see. IPv6 has no port forwarding at all: the router's
own IPv6 firewall is the entire remaining path, and it denies inbound by default on almost
every consumer router.`,
	},
	"lan_reachability": {
		ID: "lan_reachability", Title: "LAN reachability",
		Text: `This is the first step that sends a packet through the network stack rather than
reading configuration, which makes it the first step that can be wrong about the reason.

The outcome matters more than the success. A refusal means the packet arrived and the kernel
answered with a reset: there is no filter in the way, there is simply no socket bound to that
address. A timeout means the packet disappeared, which is what a DROP rule looks like. "No
route to host" means the packet never left the machine at all, which is a routing or interface
problem and has nothing to do with any firewall. Those three get three different fixes, and
collapsing them into "cannot connect" is how people end up rewriting firewall rules to solve a
routing problem.

A success here is good news rather than proof. The connection came from the host itself, and a
firewall that filters by source interface can still reject every other machine on the network.`,
	},
	"default_gateway": {
		ID: "default_gateway", Title: "Default gateway",
		Text: `The default route is where every packet that is not for the local network goes. If
there is none, this host cannot reach the internet at all and nothing inbound can work either;
if the router does not answer, the problem is between here and it.

reachdoc looks for an answer on the ports a router actually listens on rather than pinging,
because ICMP is filtered often enough that its absence proves nothing. A router that refuses a
connection has answered, which is all this step needs.

An IPv6 default gateway is usually a link-local address -- fe80::1, say -- and a link-local
address is only meaningful together with the interface it was learned on. Connecting to one
without naming the interface fails on every host in the world, so reachdoc probes it through
its own interface. Reporting "the router never answered" because of that would be the tool's
mistake, not the network's.`,
	},
	"path_mtu": {
		ID: "path_mtu", Title: "Path MTU and MSS",
		Text: `This is the failure that does not look like a network failure at all. TCP connects,
the handshake completes, small responses arrive, and anything larger than one segment stops
dead. A photo will not load. A file download stalls at zero. A page with a long list spins
forever. Every diagnostic reports the service as up, because by every measure they take it is.

The mechanism: some link on the path carries smaller packets than the sender assumes. PPPoE, the
usual DSL encapsulation, carries 1492 rather than 1500. A WireGuard tunnel carries 1420. The
router that has to drop the oversized packet is supposed to answer with an ICMP "fragmentation
needed" -- ICMPv6 "packet too big" in IPv6 -- and the sender then lowers its segment size and
carries on. That is path MTU discovery, and it is the one piece of ICMP that TCP genuinely
depends on. A firewall configured to block all ICMP swallows it. The sender never finds out,
retransmits the same too-big packet, and the connection dies of a timeout. That is a black
hole.

The fix is an MSS clamp on the router that owns the small link, so that no connection ever
negotiates a segment the path cannot carry. The other fix, the one that solves it everywhere
rather than one link at a time, is to stop blocking ICMP type 3 code 4 and ICMPv6 type 2.

reachdoc reads rather than measures: measuring means sending don't-fragment probes, which needs
a raw socket. A cached path MTU below the interface MTU is real evidence, because the kernel
only writes one down after something has already sent a packet that was too big.`,
	},
	"nat": {
		ID: "nat", Title: "NAT and CGNAT",
		Text: `Counting the translations between this host and the internet decides whether a port
forward can work at all.

One translation is the ordinary home arrangement: the router holds the public address, the host
holds a private one, and a port forward on the router is what lets connections in. Two
translations -- a router behind an ISP box that is itself doing NAT -- means a forward on one of
them delivers packets to the other, which drops them; both have to be configured, or the ISP box
put into bridge mode.

Carrier-grade NAT is different in kind. When the address on the router's WAN side is inside
100.64.0.0/10 (RFC 6598), it belongs to the ISP's internal network. Your line shares one public
IPv4 address with hundreds of other customers and the carrier's equipment decides where inbound
packets go, which is nowhere. No port forward, no UPnP, no different router and no firewall
change alters that, and every hour spent on them is wasted. The three things that do work are
asking the ISP for a public address, reaching the service over IPv6 -- which has no carrier NAT
-- or making the connection outbound from your side and meeting it in the middle with a tunnel.

The tell is a router whose WAN address looks private without being one of the familiar ranges.
reachdoc can see it from this host's own address or from the address a public endpoint echoes
back; distinguishing carrier-grade NAT from an ordinary double NAT is what --wan-ip is for.`,
	},
	"port_mapping": {
		ID: "port_mapping", Title: "Automatic port mapping",
		Text: `A port checker can tell you a port is closed. It cannot tell you that your router
forwards it to the laptop that took over the DHCP lease last Tuesday. UPnP can, because the
router will list its own mapping table if asked.

reachdoc asks three protocols, all read-only. NAT-PMP (RFC 6886) and PCP (RFC 6887) are
two-datagram exchanges with the default gateway that report whether the router offers automatic
mapping and what it believes its external address to be; neither can enumerate mappings, by
design. UPnP IGD can, and GetSpecificPortMappingEntry answers the exact question: is there a
mapping for this port, and where does it point.

Four answers are worth having. A mapping pointing at another machine explains everything while
looking like nothing. A router that answers UPnP and holds no mapping is the fixable case: it is
willing to forward and has never been asked. A router with the feature switched off is a setting
rather than a fault, and a defensible one, since automatic mapping lets any program on the LAN
open a port to the internet unasked. And a router that believes its external address is inside
100.64.0.0/10 is forwarding a port the internet cannot reach.

reachdoc never creates, renews or deletes a mapping. A NAT-PMP mapping request differs from an
address request by two bytes, and a diagnostic that quietly opens a port on somebody's router is
not a diagnostic.`,
	},
	"public_ip": {
		ID: "public_ip", Title: "Public IP",
		Text: `The address the internet sees for this line is what every DNS record has to match
and what an outside prober has to connect to. reachdoc learns it by asking an endpoint that
echoes back the address it sees; nothing about the service is sent, and --public-ip supplies the
answer instead if you would rather nobody was asked.

Two things make this worth a step of its own. The first is that the answer is per address
family: a line can have a working public IPv6 address and no usable IPv4 one, or the reverse,
and each is a different situation for a different half of the internet. The second is that
failing to discover any address at all is itself a diagnosis -- it means outbound traffic is not
working, and nothing inbound can work while the host cannot reach the internet.

A discovered address that differs from this host's own address is the ordinary sign of NAT. One
that is inside 100.64.0.0/10 is the sign of a carrier NAT that the router's status page will
never mention.`,
	},
	"external_port": {
		ID: "external_port", Title: "External port reachability",
		Text: `Everything else in the chain reasons from the inside out. This is the only step
that measures the thing itself: a connection made from the public internet to your port.

It is off by default and there is no default prober, on purpose. Turning it on means telling a
third party your address and which port of yours to knock on, and reachdoc will not choose who
that is on your behalf. --external-prober takes any endpoint following a contract that is a few
lines on a VPS you already own.

When it succeeds, the whole path works and any remaining problem is in the service or in DNS.
When it fails after everything before it passed, the packets are being stopped at or before the
router -- most often a missing forward, a forward pointing at an address the host no longer
holds, or an ISP that blocks the port outright, which is common for 25, 80 and 443.

Its result also changes the meaning of a later step: a port that is open from outside and
unreachable from inside the LAN is a missing NAT loopback and nothing else.`,
	},
	"hairpin_nat": {
		ID: "hairpin_nat", Title: "Hairpin NAT",
		Text: `"It works on my phone on mobile data but not on my laptop at home." That sentence is
this check.

A packet sent from inside the LAN to your own public address has to go to the router, be
translated, turned around, translated again and delivered back into the same network it came
from. That is hairpinning, or NAT loopback, and a great many consumer routers simply drop the
packet instead. The service is then unreachable from precisely one network: the one its owner is
sitting on.

It survives for months because every test the owner runs is run from the wrong place. The
service is fine. The port forward is fine. Nothing needs changing, and the natural reaction --
rebuilding the port forward -- cannot help.

The fix is to give clients on your own network a different answer: point the hostname at the
LAN address in the router's DNS, in Pi-hole, in dnsmasq, or in /etc/hosts. Some routers can turn
hairpinning on, usually under "NAT loopback" or "reflection"; most cannot.

reachdoc never fails the chain over this, because a missing hairpin stops nobody on the
internet. Without an outside opinion it also refuses to guess: from inside the network a missing
forward and a missing hairpin are identical, and they have opposite fixes.`,
	},
	"dns": {
		ID: "dns", Title: "DNS",
		Text: `The standard library's resolver answers with addresses. A diagnosis needs more than
that, so reachdoc speaks DNS itself: a query and reply codec with compression-pointer support,
UDP with a TCP retry when a reply comes back truncated, transaction-id checking, and CNAME
following bounded against pointer loops.

What that buys is the TTL and the alias chain. A record that points at an address you no longer
have is stale, and the TTL is what says how long the internet will keep believing it -- lowering
the TTL before a change is the difference between a five-minute cutover and a day of it. A CNAME
chain shows where a name really ends up, which matters when the answer is somebody else's
infrastructure.

Two answers that are not stale records get separated out. A record holding a private address is
split-horizon DNS doing its job, and works from inside your network while reaching nobody
outside. A record inside a known reverse proxy's ranges is a proxied name, which is supposed to
point away from your line -- calling that stale would send you to change a record that is
exactly right.

The second-opinion resolver exists because a name can be right in one place and wrong in another.
Comparing two resolvers catches the common case of a router or a Pi-hole answering differently
from the public zone. It compares two resolvers, not the world.`,
	},
	"proxied_dns": {
		ID: "proxied_dns", Title: "Reverse proxy or CDN",
		Text: `When a name resolves into Cloudflare's ranges, the internet never connects to your
line at all. It connects to Cloudflare, and Cloudflare opens its own connection to your origin.
That changes the meaning of half this report, which is why it is a step rather than a footnote.

A port probe against the published address is meaningless: the edge answers on 443 for every
customer of that proxy, running origin or not. The certificate a client sees is the proxy's. The
HTTP status may be the proxy's own error page rather than your service's -- Cloudflare's 521,
522, 523 and 525 are origin failures wearing a proxy's clothes, and 522 in particular is almost
always the origin's firewall dropping the proxy's addresses. And a DNS record pointing away from
your public address is correct here rather than stale.

What has to be reachable is the origin, and DNS does not name it. The way to diagnose it is to
run reachdoc on the machine that serves it, against its own address and port.

reachdoc places addresses with an offline table of published ranges. That is a snapshot, not a
lookup: a range announced after the release you are running is unrecognised, and --proxy-ranges
adds your own -- including your own reverse proxy, which no published table will ever know
about. It insists that every resolved address falls inside one provider before it calls a name
proxied, because a single coincidental match would rewrite the meaning of everything below it.`,
	},
	"tls": {
		ID: "tls", Title: "TLS certificate",
		Text: `"Certificate error" is not a diagnosis. There are half a dozen ways a chain fails and
they have nothing in common but the browser's warning page.

reachdoc completes the handshake with verification turned off, keeps the chain exactly as the
server presented it, and then verifies it separately. That order is what makes the difference:
an ordinary client stops at the first failure and reports one message, while reachdoc has the
certificates in hand and can say which of the six situations this is. Expired. Not yet valid,
which means the clock is wrong somewhere. Valid for a different name, which is what a reverse
proxy serving its default certificate looks like. Self-signed, which encrypts and proves
nothing. Issued by something no browser trusts. Or a chain that stops at the leaf, where the
server is correct and has simply not been given its intermediate -- that one works in browsers
that cached the intermediate elsewhere and fails everywhere else, which is the hardest version
to reproduce.

Expiry gets a warning under 21 days because renewal automation fails silently and the failure is
only visible in the certificate. And a certificate for an IP address cannot come from a public
authority at all, so reachdoc does not suggest one.`,
	},
	"http": {
		ID: "http", Title: "HTTP response",
		Text: `The last step makes the request a visitor makes, and follows every redirect itself
rather than letting the HTTP client do it, so that the whole chain can be reported.

The redirect chain is where the interesting failures live. A service that redirects http to
https while its TLS is broken produces a loop the browser reports as "too many redirects", and
the actual cause is one step earlier. A redirect to a hostname that resolves elsewhere silently
moves the visitor off your machine. A redirect to a LAN address works at home and nowhere else.

HSTS is worth reporting because it changes what the browser will let a visitor do: once a host
has sent Strict-Transport-Security, clients refuse plain HTTP to it and refuse to click through
a certificate warning for it, for as long as the max-age says. A wrong certificate on an HSTS
host is not a warning the visitor can dismiss.

A 200 here means the whole path works. A 502 or a 504 from a reverse proxy means the proxy is
reachable and the thing behind it is not, which is a different machine's problem and worth
knowing before you go looking at firewalls.`,
	},
	"dual_stack": {
		ID: "dual_stack", Title: "IPv6 and dual stack",
		Text: `Clients prefer IPv6. That single fact is what makes a leftover AAAA record worse
than no AAAA record at all: every visitor with IPv6 tries it first, waits for a connection
timeout, and only then falls back to IPv4. Some clients give up before they fall back. From an
IPv4-only network -- most mobile data, many offices -- the site looks perfectly fine, which is
why this survives for months in production.

The situations reachdoc separates: an AAAA record on a host with no globally routable IPv6
address at all; a host with an address but no IPv6 default route, which reaches the local
network and nothing beyond it; a host that cannot confirm it reaches the IPv6 internet, where
IPv6 that half works is worse than none; and a name published over IPv6 only, which is
unreachable for everybody on an IPv4-only network.

There is one case where IPv6 is the answer rather than the problem. On a line behind
carrier-grade NAT, IPv6 is the only path that does not depend on the ISP handing out a public
IPv4 address, and it needs no port forward -- only a rule in the router's IPv6 firewall.
reachdoc says so, with the address to publish.`,
	},
}
