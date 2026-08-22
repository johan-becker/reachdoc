// Package fake provides in-memory implementations of every netprobe interface.
//
// It exists so that reachdoc's tests never touch the network, DNS or the local
// system: the whole diagnostic chain can be driven from table data. Each fake
// records what it was asked for, so tests can assert that a check consulted the
// things it claims to consult.
package fake

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// Conn is a net.Conn that does nothing. Checks only ever close the connections
// they open, so nothing more is needed and no goroutine is left behind.
type Conn struct {
	RemoteAddress string
	closed        bool
}

func (c *Conn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *Conn) Write(b []byte) (int, error) {
	return len(b), nil
}
func (c *Conn) Close() error { c.closed = true; return nil }
func (c *Conn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 168, 1, 50), Port: 54321}
}
func (c *Conn) RemoteAddr() net.Addr {
	if ap, err := netip.ParseAddrPort(c.RemoteAddress); err == nil {
		return net.TCPAddrFromAddrPort(ap)
	}
	return &net.TCPAddr{}
}
func (c *Conn) SetDeadline(time.Time) error      { return nil }
func (c *Conn) SetReadDeadline(time.Time) error  { return nil }
func (c *Conn) SetWriteDeadline(time.Time) error { return nil }

// Closed reports whether Close was called, so tests can prove a check does not
// leak connections.
func (c *Conn) Closed() bool { return c.closed }

// ErrForOutcome returns an error that ClassifyDialError maps back to the given
// outcome, wrapped in a *net.OpError exactly as the net package would.
func ErrForOutcome(o netprobe.DialOutcome, address string) error {
	var inner error
	switch o {
	case netprobe.OutcomeRefused:
		inner = syscall.ECONNREFUSED
	case netprobe.OutcomeTimeout:
		inner = os.ErrDeadlineExceeded
	case netprobe.OutcomeUnreachable:
		inner = syscall.EHOSTUNREACH
	case netprobe.OutcomeCancelled:
		inner = context.Canceled
	default:
		inner = errors.New("dial failed")
	}
	return &net.OpError{Op: "dial", Net: "tcp", Addr: addrOrNil(address), Err: inner}
}

func addrOrNil(address string) net.Addr {
	if ap, err := netip.ParseAddrPort(address); err == nil {
		return net.TCPAddrFromAddrPort(ap)
	}
	return nil
}

// Dialer answers dial attempts from a table keyed by address ("10.0.0.5:8096").
// Addresses that are not in the table get Default, which is a timeout unless
// set otherwise: an unlisted address behaves like a silently dropped packet.
type Dialer struct {
	Outcomes map[string]netprobe.DialOutcome
	Default  netprobe.DialOutcome
	Delay    time.Duration

	mu     sync.Mutex
	Dialed []string
}

func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.Dialed = append(d.Dialed, network+" "+address)
	d.mu.Unlock()

	if d.Delay > 0 {
		select {
		case <-time.After(d.Delay):
		case <-ctx.Done():
			return nil, &net.OpError{Op: "dial", Net: network, Err: os.ErrDeadlineExceeded}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.ErrDeadlineExceeded}
	}

	outcome, ok := d.Outcomes[address]
	if !ok {
		outcome = d.Default
		if outcome == "" {
			outcome = netprobe.OutcomeTimeout
		}
	}
	if outcome == netprobe.OutcomeConnected {
		return &Conn{RemoteAddress: address}, nil
	}
	return nil, ErrForOutcome(outcome, address)
}

// Attempts returns the dial attempts made so far, as "network address".
func (d *Dialer) Attempts() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.Dialed...)
}

// Resolver answers DNS lookups from tables. Hosts listed in NXDomain return the
// not-found error the standard library would.
type Resolver struct {
	Label    string
	A        map[string][]netprobe.IPRecord
	AAAA     map[string][]netprobe.IPRecord
	CNAME    map[string][]netprobe.CNAMERecord
	NXDomain map[string]bool
	Err      error

	Lookups []string
}

func (r *Resolver) Name() string {
	if r.Label == "" {
		return "fake"
	}
	return r.Label
}

func (r *Resolver) LookupIP(_ context.Context, network, host string) ([]netprobe.IPRecord, error) {
	r.Lookups = append(r.Lookups, network+" "+host)
	if r.Err != nil {
		return nil, r.Err
	}
	if r.NXDomain[host] {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	switch network {
	case "ip4":
		return r.A[host], nil
	case "ip6":
		return r.AAAA[host], nil
	default:
		return append(append([]netprobe.IPRecord{}, r.A[host]...), r.AAAA[host]...), nil
	}
}

func (r *Resolver) LookupCNAME(_ context.Context, host string) ([]netprobe.CNAMERecord, error) {
	r.Lookups = append(r.Lookups, "cname "+host)
	if r.Err != nil {
		return nil, r.Err
	}
	if r.NXDomain[host] {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return r.CNAME[host], nil
}

// Records is a shorthand for building A/AAAA answers in tables.
func Records(ttl int, addrs ...string) []netprobe.IPRecord {
	out := make([]netprobe.IPRecord, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, netprobe.IPRecord{Addr: netip.MustParseAddr(a), TTL: ttl})
	}
	return out
}

// HTTPDoer answers requests from a table keyed by URL. Handler, when set, takes
// precedence and can express anything the table cannot.
type HTTPDoer struct {
	Responses map[string]*http.Response
	Errors    map[string]error
	Handler   func(req *http.Request) (*http.Response, error)

	Requests []*http.Request
}

func (h *HTTPDoer) Do(req *http.Request) (*http.Response, error) {
	h.Requests = append(h.Requests, req)
	if h.Handler != nil {
		return h.Handler(req)
	}
	url := req.URL.String()
	if err, ok := h.Errors[url]; ok {
		return nil, err
	}
	if resp, ok := h.Responses[url]; ok {
		resp.Request = req
		return resp, nil
	}
	return nil, fmt.Errorf("fake: no response registered for %s", url)
}

// RequestURLs returns the URLs requested so far.
func (h *HTTPDoer) RequestURLs() []string {
	out := make([]string, 0, len(h.Requests))
	for _, r := range h.Requests {
		out = append(out, r.URL.String())
	}
	return out
}

// Response builds an *http.Response with the given status, body and headers.
func Response(status int, body string, header map[string]string) *http.Response {
	h := http.Header{}
	for k, v := range header {
		h.Set(k, v)
	}
	return &http.Response{
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		StatusCode: status,
		Proto:      "HTTP/1.1",
		Header:     h,
		Body:       io.NopCloser(bytes.NewBufferString(body)),
	}
}

// Redirect builds a redirect response pointing at location.
func Redirect(status int, location string) *http.Response {
	return Response(status, "", map[string]string{"Location": location})
}

// Interfaces implements netprobe.InterfaceLister from a fixed list.
type Interfaces struct {
	List []netprobe.Interface
	Err  error
}

func (i *Interfaces) Interfaces() ([]netprobe.Interface, error) { return i.List, i.Err }

// Iface is a shorthand for building an interface in a table.
func Iface(name string, up, loopback bool, prefixes ...string) netprobe.Interface {
	pfx := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		pfx = append(pfx, netip.MustParsePrefix(p))
	}
	return netprobe.Interface{Name: name, Index: len(name), Up: up, Loopback: loopback, Addrs: pfx}
}

// IfaceMTU is Iface with an MTU, for the tests that care about packet size.
func IfaceMTU(name string, mtu int, up, loopback bool, prefixes ...string) netprobe.Interface {
	ifc := Iface(name, up, loopback, prefixes...)
	ifc.MTU = mtu
	return ifc
}

// PathMTU implements netprobe.PathMTUReader from a fixed reading.
type PathMTU struct {
	Reading netprobe.MTUReading
	Err     error

	Asked []string
}

func (p *PathMTU) Read(_ context.Context, addr netip.Addr) (netprobe.MTUReading, error) {
	p.Asked = append(p.Asked, addr.String())
	return p.Reading, p.Err
}

// Listeners implements netprobe.ListenerLister from a fixed list.
type Listeners struct {
	List []netprobe.Listener
	Err  error
	Src  string
}

func (l *Listeners) Listeners(context.Context) ([]netprobe.Listener, error) {
	return l.List, l.Err
}

func (l *Listeners) Source() string {
	if l.Src == "" {
		return "fake"
	}
	return l.Src
}

// Listening is a shorthand for building a listener in a table.
func Listening(addrPort string, pid int, process string) netprobe.Listener {
	ap := netip.MustParseAddrPort(addrPort)
	proto := "tcp"
	if ap.Addr().Is6() && !ap.Addr().Is4In6() {
		proto = "tcp6"
	}
	return netprobe.Listener{Proto: proto, Addr: ap, PID: pid, Process: process}
}

// Firewall implements netprobe.FirewallInspector from a fixed list.
type Firewall struct {
	List []netprobe.FirewallStatus
	Err  error
}

func (f *Firewall) Inspect(context.Context, int, string) ([]netprobe.FirewallStatus, error) {
	return f.List, f.Err
}

// Gateways implements netprobe.GatewayFinder from a fixed list.
type Gateways struct {
	List []netprobe.Gateway
	Err  error
}

func (g *Gateways) DefaultGateways(context.Context) ([]netprobe.Gateway, error) {
	return g.List, g.Err
}

// Gateway is a shorthand for building a gateway in a table.
func Gateway(addr, iface string) netprobe.Gateway {
	return netprobe.Gateway{Addr: netip.MustParseAddr(addr), Interface: iface}
}

// Egress implements netprobe.EgressAddrer.
type Egress struct {
	V4, V6     netip.Addr
	Err4, Err6 error
}

func (e *Egress) EgressAddr(_ context.Context, network string) (netip.Addr, error) {
	if network == "udp6" {
		return e.V6, e.Err6
	}
	return e.V4, e.Err4
}

// PublicIP implements netprobe.PublicIPDiscoverer and counts calls, so tests can
// prove the result is discovered once and reused.
type PublicIP struct {
	V4, V6     netprobe.PublicAddr
	Err4, Err6 error
	Calls4     int
	Calls6     int
}

func (p *PublicIP) DiscoverV4(context.Context) (netprobe.PublicAddr, error) {
	p.Calls4++
	return p.V4, p.Err4
}

func (p *PublicIP) DiscoverV6(context.Context) (netprobe.PublicAddr, error) {
	p.Calls6++
	return p.V6, p.Err6
}

// Public is a shorthand for building a PublicAddr.
func Public(addr, source string) netprobe.PublicAddr {
	return netprobe.PublicAddr{Addr: netip.MustParseAddr(addr), Source: source}
}

// TLS implements netprobe.TLSProber.
type TLS struct {
	Result *netprobe.TLSResult
	Err    error
	Calls  []string
}

func (t *TLS) Probe(_ context.Context, network, address, serverName string) (*netprobe.TLSResult, error) {
	t.Calls = append(t.Calls, strings.Join([]string{network, address, serverName}, " "))
	return t.Result, t.Err
}

// ExternalProber implements netprobe.ExternalProber.
type ExternalProber struct {
	Result netprobe.ExternalProbe
	Err    error
	Calls  int
}

func (e *ExternalProber) ProbePort(context.Context, string, int) (netprobe.ExternalProbe, error) {
	e.Calls++
	return e.Result, e.Err
}

// Commander implements netprobe.Commander from tables keyed by the full command
// line, e.g. "ufw status verbose".
type Commander struct {
	Paths   map[string]string
	Outputs map[string][]byte
	Errs    map[string]error

	Runs []string
}

func (c *Commander) LookPath(name string) (string, error) {
	if p, ok := c.Paths[name]; ok {
		if p == "" {
			return "", fmt.Errorf("exec: %q: executable file not found in $PATH", name)
		}
		return p, nil
	}
	return "", fmt.Errorf("exec: %q: executable file not found in $PATH", name)
}

func (c *Commander) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := strings.TrimSpace(name + " " + strings.Join(args, " "))
	c.Runs = append(c.Runs, key)
	return c.Outputs[key], c.Errs[key]
}

// Clock returns a deterministic clock that advances by step on every call.
func Clock(start time.Time, step time.Duration) func() time.Time {
	cur := start
	first := true
	return func() time.Time {
		if first {
			first = false
			return cur
		}
		cur = cur.Add(step)
		return cur
	}
}

// PortMapper implements netprobe.PortMapper from a fixed list, and records
// what it was asked about.
type PortMapper struct {
	List []netprobe.PortMapSupport
	Err  error

	Ports []int
}

func (p *PortMapper) Discover(_ context.Context, _ []netprobe.Gateway, port int, _ string) ([]netprobe.PortMapSupport, error) {
	p.Ports = append(p.Ports, port)
	return p.List, p.Err
}

// Mapping is a shorthand for building a port mapping in a table.
func Mapping(externalPort int, internalAddrPort string, description string) netprobe.PortMapping {
	ap := netip.MustParseAddrPort(internalAddrPort)
	return netprobe.PortMapping{
		Protocol:     "TCP",
		ExternalPort: externalPort,
		InternalPort: int(ap.Port()),
		InternalAddr: ap.Addr(),
		Description:  description,
		Enabled:      true,
	}
}
