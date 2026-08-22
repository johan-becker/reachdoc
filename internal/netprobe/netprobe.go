// Package netprobe defines narrow interfaces for every interaction reachdoc has
// with the outside world, plus the real implementations of those interfaces.
//
// The interfaces exist so that the diagnostic checks in internal/checks can be
// exercised without a network, a DNS server, a firewall or a router. Production
// code wires the implementations from this package; every test wires the fakes
// from internal/netprobe/fake.
package netprobe

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// IPRecord is a single A or AAAA answer.
type IPRecord struct {
	Addr netip.Addr
	// TTL is the record's remaining time-to-live in seconds, or -1 when the
	// resolver in use cannot report it (the standard library resolver cannot).
	TTL int
}

// TTLUnknown is the TTL value used when a resolver cannot report one.
const TTLUnknown = -1

// CNAMERecord is one link of a CNAME chain: Name is an alias, Target is what it
// points at.
type CNAMERecord struct {
	Name   string
	Target string
	TTL    int
}

// Resolver resolves DNS names. Implementations must not mutate the arguments.
type Resolver interface {
	// LookupIP resolves host. network is "ip4" or "ip6". An empty result with a
	// nil error means "the name exists but has no record of that type".
	LookupIP(ctx context.Context, network, host string) ([]IPRecord, error)
	// LookupCNAME returns the CNAME chain starting at host, outermost first. An
	// empty result means host is not an alias.
	LookupCNAME(ctx context.Context, host string) ([]CNAMERecord, error)
	// Name identifies the resolver in reports, e.g. "system" or "1.1.1.1:53".
	Name() string
}

// Dialer opens TCP connections.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// HTTPDoer performs a single HTTP round trip. Implementations must not follow
// redirects: reachdoc follows them itself so it can report the whole chain.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Interface is one network interface of the host.
type Interface struct {
	Name         string
	Index        int
	Up           bool
	Loopback     bool
	PointToPoint bool
	HardwareAddr string
	// MTU is the largest packet the link carries, or 0 when the platform did
	// not report one.
	MTU   int
	Addrs []netip.Prefix
}

// InterfaceLister enumerates the host's network interfaces.
type InterfaceLister interface {
	Interfaces() ([]Interface, error)
}

// PublicAddr is an address as seen from the public internet, plus the endpoint
// that reported it.
type PublicAddr struct {
	Addr   netip.Addr
	Source string
}

// PublicIPDiscoverer reports the address the public internet sees for this host.
type PublicIPDiscoverer interface {
	DiscoverV4(ctx context.Context) (PublicAddr, error)
	DiscoverV6(ctx context.Context) (PublicAddr, error)
}

// EgressAddrer reports the local source address the kernel would use to reach
// the public internet. It is the LAN-side half of the NAT comparison.
type EgressAddrer interface {
	// EgressAddr returns the local address for network "udp4" or "udp6".
	EgressAddr(ctx context.Context, network string) (netip.Addr, error)
}

// Listener is a socket in the LISTEN state on this host.
type Listener struct {
	Proto   string // "tcp" or "tcp6"
	Addr    netip.AddrPort
	PID     int    // 0 when unknown
	Process string // "" when unknown
}

// ListenerLister enumerates listening TCP sockets on this host. Returning
// ErrNotSupported tells the caller to fall back to dial probing.
type ListenerLister interface {
	Listeners(ctx context.Context) ([]Listener, error)
	// Source describes how the listeners were obtained, e.g. "/proc/net/tcp".
	Source() string
}

// Tristate is a yes/no answer that is allowed to be "don't know", which is the
// honest answer for most firewall questions on most hosts.
type Tristate int

const (
	Unknown Tristate = iota
	Yes
	No
)

func (t Tristate) String() string {
	switch t {
	case Yes:
		return "yes"
	case No:
		return "no"
	default:
		return "unknown"
	}
}

// AddrFamily says which address family a firewall verdict is about. The empty
// value means both, which is what most tools report: ufw, firewalld, pf and
// the Windows firewall each hold one ruleset covering IPv4 and IPv6.
//
// Where a host keeps two separate rulesets -- iptables and ip6tables -- the
// two answers can differ, and letting one of them stand for both is how an
// open IPv4 forward hides a closed IPv6 firewall.
type AddrFamily string

const (
	// FamilyBoth means the verdict covers IPv4 and IPv6 alike.
	FamilyBoth AddrFamily = ""
	// FamilyIPv4 means the verdict is about IPv4 only.
	FamilyIPv4 AddrFamily = "ipv4"
	// FamilyIPv6 means the verdict is about IPv6 only.
	FamilyIPv6 AddrFamily = "ipv6"
)

// Covers reports whether a verdict says anything about a family.
func (f AddrFamily) Covers(want AddrFamily) bool { return f == FamilyBoth || f == want }

// FirewallStatus is what could be learned about one local firewall mechanism.
type FirewallStatus struct {
	Tool               string // "ufw", "firewalld", "nftables", "iptables", "ip6tables", "pf", "macos-appfirewall", "windows-firewall"
	Present            bool   // the tool exists on this host
	Family             AddrFamily
	Active             Tristate
	DefaultInboundDeny Tristate
	PortAllowed        Tristate
	Summary            string
	Notes              []string
}

// FirewallInspector reads the state of local firewalls.
type FirewallInspector interface {
	Inspect(ctx context.Context, port int, proto string) ([]FirewallStatus, error)
}

// Gateway is a default route.
type Gateway struct {
	Addr      netip.Addr
	Interface string
}

// GatewayFinder discovers the host's default gateways.
type GatewayFinder interface {
	DefaultGateways(ctx context.Context) ([]Gateway, error)
}

// TLSResult is the outcome of a TLS handshake. Chain is the certificate chain
// exactly as the server presented it, leaf first, and is populated even when
// verification would fail: reachdoc verifies separately so that it can explain
// *why* verification failed.
type TLSResult struct {
	Version      uint16
	VersionName  string
	CipherSuite  string
	ALPN         string
	Chain        []*x509.Certificate
	HandshakeErr string
}

// TLSProber performs a TLS handshake without verifying the peer.
type TLSProber interface {
	Probe(ctx context.Context, network, address, serverName string) (*TLSResult, error)
}

// ExternalProbe is the result of asking a third party to connect to a port.
type ExternalProbe struct {
	Open     bool
	Endpoint string
	Detail   string
}

// ExternalProber asks an external service whether a port is reachable from the
// public internet. reachdoc only ever calls this when --external is given.
type ExternalProber interface {
	ProbePort(ctx context.Context, host string, port int) (ExternalProbe, error)
}

// Commander runs local commands. Firewall and route discovery need to shell out
// on most platforms; this interface keeps the parsing testable.
type Commander interface {
	LookPath(name string) (string, error)
	// Run returns combined output. A non-zero exit status is returned as an
	// error along with whatever output was produced.
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// PortMapService names an automatic port-mapping protocol. The values are
// stable strings; they appear verbatim in --json output.
type PortMapService string

const (
	// PortMapUPnP is UPnP IGD, which almost every consumer router speaks and
	// which is the only one of the three that can list existing mappings.
	PortMapUPnP PortMapService = "upnp"
	// PortMapNATPMP is NAT-PMP (RFC 6886), Apple's protocol.
	PortMapNATPMP PortMapService = "nat-pmp"
	// PortMapPCP is PCP (RFC 6887), NAT-PMP's successor.
	PortMapPCP PortMapService = "pcp"
)

// PortMapping is one forwarding entry a router holds.
type PortMapping struct {
	Protocol     string // "TCP" or "UDP", as the router spells it
	ExternalPort int
	InternalPort int
	InternalAddr netip.Addr
	Description  string
	Lifetime     time.Duration // 0 when the mapping is permanent or unreported
	Enabled      bool
}

// PortMapSupport is what one automatic-mapping protocol answered.
//
// Available says the router speaks the protocol. Refused says it speaks it and
// has it turned off, which is a different conversation with a different fix.
type PortMapSupport struct {
	Service    PortMapService
	Available  bool
	Refused    bool
	Router     string // the address or description URL that answered
	ExternalIP netip.Addr
	// Mapping is the entry for the port that was asked about, when the
	// protocol can report one.
	Mapping *PortMapping
	// Mappings is the router's whole forwarding table, where it can be read.
	Mappings []PortMapping
	// TableReadable is false when the protocol answered but cannot enumerate
	// mappings at all, which is true of NAT-PMP and PCP by design.
	TableReadable bool
	Notes         []string
	Err           string
}

// PortMapper asks the local router whether it offers automatic port mapping,
// and whether a mapping for one port already exists.
//
// Every operation behind this interface is read-only. reachdoc never creates,
// renews or deletes a mapping: it is a diagnostic, and a tool that quietly
// opens a port on someone's router is not one.
type PortMapper interface {
	Discover(ctx context.Context, gateways []Gateway, port int, proto string) ([]PortMapSupport, error)
}

// Datagram is one UDP reply, with the address it came from.
type Datagram struct {
	From netip.AddrPort
	Data []byte
}

// PacketExchanger sends one datagram and collects the replies that arrive
// before the deadline.
//
// It exists so that NAT-PMP, PCP and SSDP can be exercised against recorded
// bytes: the codecs are pure functions, and this is the only part that needs a
// socket.
type PacketExchanger interface {
	Exchange(ctx context.Context, network, addr string, payload []byte, maxReplies int) ([]Datagram, error)
}

// SourceAddrer reports the address this host would use as the source when it
// sends to one destination.
//
// It exists for PCP, whose ANNOUNCE request carries "the source IPv4 or IPv6
// address used by the PCP client when sending this PCP request" (RFC 6887
// section 7.1). A server that checks the field -- miniupnpd and the PCP
// daemons on consumer firmware do, in the header parse before the opcode is
// even dispatched -- answers ADDRESS_MISMATCH when it disagrees, so the probe
// has to know which of this host's addresses the route to the gateway picks.
type SourceAddrer interface {
	SourceAddr(ctx context.Context, dst netip.AddrPort) (netip.Addr, error)
}
