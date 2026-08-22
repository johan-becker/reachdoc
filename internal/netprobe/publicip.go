package netprobe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Version is reachdoc's version. It is reported by --version and sent as the
// User-Agent to the few HTTP endpoints reachdoc talks to, so that an operator
// reading their logs can tell what called them.
const Version = "0.2.0"

// UserAgent identifies reachdoc to those endpoints.
const UserAgent = "reachdoc/" + Version + " (+https://github.com/johan-becker/reachdoc)"

// DefaultPublicIPEndpointsV4 and DefaultPublicIPEndpointsV6 are the endpoints
// asked, in order, until one answers with a parseable address. They all return
// the caller's address as one line of plain text and nothing else.
//
// Which address family is used is decided by the transport, not by the URL:
// the discoverer pins its dialler to tcp4 or tcp6, so a dual-stack endpoint
// reports whichever address the requested family actually left the house with.
var (
	DefaultPublicIPEndpointsV4 = []string{
		"https://api.ipify.org",
		"https://icanhazip.com",
		"https://ifconfig.co/ip",
	}
	DefaultPublicIPEndpointsV6 = []string{
		"https://api6.ipify.org",
		"https://icanhazip.com",
		"https://ifconfig.co/ip",
	}
)

// maxEchoBody caps how much of an endpoint's response is read. The answer is
// one address, so anything longer is a captive portal or an error page.
const maxEchoBody = 512

// HTTPPublicIP discovers the address the public internet sees for this host by
// asking endpoints that echo the caller's address back.
//
// It holds one client per address family because that is the only reliable way
// to ask the question: the IPv4 answer has to come over IPv4.
type HTTPPublicIP struct {
	ClientV4    HTTPDoer
	ClientV6    HTTPDoer
	V4Endpoints []string
	V6Endpoints []string
}

// NewHTTPPublicIP returns a discoverer wired to the default endpoints, with one
// family-pinned client each.
func NewHTTPPublicIP(timeout time.Duration) *HTTPPublicIP {
	return &HTTPPublicIP{
		ClientV4:    familyClient("tcp4", timeout),
		ClientV6:    familyClient("tcp6", timeout),
		V4Endpoints: DefaultPublicIPEndpointsV4,
		V6Endpoints: DefaultPublicIPEndpointsV6,
	}
}

// familyClient builds an HTTP client that only ever uses one address family.
//
// It sets no proxy on purpose: a proxy would report the proxy's address rather
// than this host's, which is precisely the wrong answer. Redirects are not
// followed, per the HTTPDoer contract; an endpoint that redirects is simply
// skipped in favour of the next one.
func familyClient(network string, timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: timeout}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return d.DialContext(ctx, network, addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (h *HTTPPublicIP) DiscoverV4(ctx context.Context) (PublicAddr, error) {
	return h.discover(ctx, h.ClientV4, pick(h.V4Endpoints, DefaultPublicIPEndpointsV4), true)
}

func (h *HTTPPublicIP) DiscoverV6(ctx context.Context) (PublicAddr, error) {
	return h.discover(ctx, h.ClientV6, pick(h.V6Endpoints, DefaultPublicIPEndpointsV6), false)
}

func (h *HTTPPublicIP) discover(ctx context.Context, client HTTPDoer, endpoints []string, wantV4 bool) (PublicAddr, error) {
	if client == nil {
		return PublicAddr{}, ErrNotSupported
	}
	family := "IPv6"
	if wantV4 {
		family = "IPv4"
	}
	if len(endpoints) == 0 {
		return PublicAddr{}, fmt.Errorf("no %s discovery endpoint is configured", family)
	}
	var problems []string
	for _, ep := range endpoints {
		addr, err := fetchEchoedAddr(ctx, client, ep)
		if err != nil {
			problems = append(problems, ep+": "+err.Error())
			continue
		}
		if addr.Is4() != wantV4 {
			problems = append(problems, fmt.Sprintf("%s: answered %s, which is not %s", ep, addr, family))
			continue
		}
		return PublicAddr{Addr: addr, Source: ep}, nil
	}
	return PublicAddr{}, fmt.Errorf("no endpoint reported an %s address (%s)", family, strings.Join(problems, "; "))
}

func fetchEchoedAddr(ctx context.Context, client HTTPDoer, endpoint string) (netip.Addr, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("User-Agent", UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return netip.Addr{}, fmt.Errorf("answered HTTP %d", resp.StatusCode)
	}
	body, err := readLimited(resp.Body, maxEchoBody)
	if err != nil {
		return netip.Addr{}, err
	}
	text := strings.TrimSpace(string(body))
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("answered %q, which is not an IP address", truncate(text, 40))
	}
	return addr.Unmap().WithZone(""), nil
}

func pick(configured, fallback []string) []string {
	if len(configured) > 0 {
		return configured
	}
	return fallback
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	return io.ReadAll(io.LimitReader(r, limit))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// StaticPublicIP is the discoverer used when the user supplies the public
// address themselves with --public-ip, which is the escape hatch for a host
// that cannot reach the echo endpoints at all.
type StaticPublicIP struct {
	V4 netip.Addr
	V6 netip.Addr
}

func (s StaticPublicIP) DiscoverV4(context.Context) (PublicAddr, error) {
	if !s.V4.IsValid() {
		return PublicAddr{}, errors.New("no IPv4 address was given to --public-ip, which also turns discovery off")
	}
	return PublicAddr{Addr: s.V4, Source: "--public-ip"}, nil
}

func (s StaticPublicIP) DiscoverV6(context.Context) (PublicAddr, error) {
	if !s.V6.IsValid() {
		return PublicAddr{}, errors.New("no IPv6 address was given to --public-ip, which also turns discovery off")
	}
	return PublicAddr{Addr: s.V6, Source: "--public-ip"}, nil
}

// FallbackPublicIP tries each discoverer in turn, which lets a user-supplied
// address take precedence while still discovering the other family.
type FallbackPublicIP []PublicIPDiscoverer

func (f FallbackPublicIP) DiscoverV4(ctx context.Context) (PublicAddr, error) {
	var lastErr error
	for _, d := range f {
		addr, err := d.DiscoverV4(ctx)
		if err == nil {
			return addr, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = ErrNotSupported
	}
	return PublicAddr{}, lastErr
}

func (f FallbackPublicIP) DiscoverV6(ctx context.Context) (PublicAddr, error) {
	var lastErr error
	for _, d := range f {
		addr, err := d.DiscoverV6(ctx)
		if err == nil {
			return addr, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = ErrNotSupported
	}
	return PublicAddr{}, lastErr
}
