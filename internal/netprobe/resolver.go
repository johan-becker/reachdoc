package netprobe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

// SystemResolver is the host's own resolver: /etc/resolv.conf, /etc/hosts,
// mDNS, whatever the operating system is configured to use.
//
// It is the right default because it answers the question the service's own
// clients on this machine would get. It cannot report a TTL and it flattens a
// CNAME chain to its final name, so reachdoc uses WireResolver when those
// details matter.
type SystemResolver struct {
	R *net.Resolver
}

func (s SystemResolver) resolver() *net.Resolver {
	if s.R != nil {
		return s.R
	}
	return net.DefaultResolver
}

func (SystemResolver) Name() string { return "system" }

func (s SystemResolver) LookupIP(ctx context.Context, network, host string) ([]IPRecord, error) {
	if network != "ip4" && network != "ip6" {
		network = "ip"
	}
	ips, err := s.resolver().LookupIP(ctx, network, host)
	if err != nil {
		return nil, err
	}
	out := make([]IPRecord, 0, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		out = append(out, IPRecord{Addr: addr.Unmap(), TTL: TTLUnknown})
	}
	return out, nil
}

func (s SystemResolver) LookupCNAME(ctx context.Context, host string) ([]CNAMERecord, error) {
	canonical, err := s.resolver().LookupCNAME(ctx, host)
	if err != nil {
		return nil, err
	}
	if CanonicalName(canonical) == CanonicalName(host) {
		return nil, nil
	}
	// The standard library only reveals the end of the chain, so this is one
	// link that stands for however many there really were.
	return []CNAMERecord{{
		Name:   CanonicalName(host),
		Target: CanonicalName(canonical),
		TTL:    TTLUnknown,
	}}, nil
}

// maxDNSResponse is the largest UDP reply reachdoc will read. Anything larger
// arrives with the truncation bit set and is re-asked over TCP.
const maxDNSResponse = 4096

// maxCNAMEDepth bounds how far a CNAME chain is followed.
const maxCNAMEDepth = 8

// defaultDNSTimeout bounds one query when the context carries no deadline.
const defaultDNSTimeout = 5 * time.Second

// WireResolver asks one named DNS server directly, speaking DNS itself.
//
// reachdoc needs two things the standard library will not give it: the TTL of
// a record, because a stale answer with a one-day TTL is a different problem
// from one with a one-minute TTL, and the actual CNAME chain rather than just
// its final name. It also needs to be able to ask a specific server, which is
// how a split-horizon setup is spotted at all.
type WireResolver struct {
	Dialer  Dialer
	Server  string
	Timeout time.Duration
	// NewID generates the query ID. Production leaves it nil, which means
	// crypto/rand; tests set it to make an exchange reproducible.
	NewID func() uint16
}

// NewWireResolver returns a resolver that queries server ("1.1.1.1:53").
func NewWireResolver(server string, timeout time.Duration) *WireResolver {
	return &WireResolver{Dialer: NewSystemDialer(), Server: server, Timeout: timeout}
}

func (w *WireResolver) Name() string {
	if w.Server == "" {
		return "unconfigured"
	}
	return w.Server
}

func (w *WireResolver) newID() uint16 {
	if w.NewID != nil {
		return w.NewID()
	}
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint16(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint16(b[:])
}

func (w *WireResolver) LookupIP(ctx context.Context, network, host string) ([]IPRecord, error) {
	var types []uint16
	switch network {
	case "ip4":
		types = []uint16{TypeA}
	case "ip6":
		types = []uint16{TypeAAAA}
	default:
		types = []uint16{TypeA, TypeAAAA}
	}

	var out []IPRecord
	for _, qtype := range types {
		msg, err := w.Exchange(ctx, host, qtype)
		if err != nil {
			return nil, err
		}
		if err := rcodeError(msg, host); err != nil {
			return nil, err
		}
		for _, rec := range msg.Answers {
			if rec.Type == qtype && rec.Addr.IsValid() {
				out = append(out, IPRecord{Addr: rec.Addr, TTL: rec.TTL})
			}
		}
	}
	return out, nil
}

func (w *WireResolver) LookupCNAME(ctx context.Context, host string) ([]CNAMERecord, error) {
	var chain []CNAMERecord
	seen := map[string]bool{}
	name := CanonicalName(host)

	for depth := 0; depth < maxCNAMEDepth; depth++ {
		if seen[name] {
			return chain, fmt.Errorf("the CNAME chain loops back to %s", name)
		}
		seen[name] = true

		msg, err := w.Exchange(ctx, name, TypeCNAME)
		if err != nil {
			return chain, err
		}
		if msg.RCode == RCodeNameError {
			if len(chain) > 0 {
				// The chain itself resolved; its last target does not exist,
				// which is exactly the dangling-CNAME case worth reporting.
				return chain, nil
			}
			return nil, notFound(name)
		}
		if err := rcodeError(msg, name); err != nil {
			return chain, err
		}

		var next string
		for _, rec := range msg.Answers {
			if rec.Type == TypeCNAME && rec.Target != "" {
				chain = append(chain, CNAMERecord{Name: rec.Name, Target: rec.Target, TTL: rec.TTL})
				next = rec.Target
			}
		}
		if next == "" {
			return chain, nil
		}
		name = next
	}
	return chain, fmt.Errorf("the CNAME chain is more than %d links long", maxCNAMEDepth)
}

// Exchange sends one query and returns the reply, retrying over TCP when the
// UDP answer comes back truncated.
func (w *WireResolver) Exchange(ctx context.Context, name string, qtype uint16) (*DNSMessage, error) {
	if w.Dialer == nil || w.Server == "" {
		return nil, ErrNotSupported
	}
	id := w.newID()
	query, err := BuildDNSQuery(id, name, qtype)
	if err != nil {
		return nil, err
	}

	msg, err := w.roundTrip(ctx, "udp", query, id)
	if err != nil {
		return nil, err
	}
	if msg.Truncated {
		return w.roundTrip(ctx, "tcp", query, id)
	}
	return msg, nil
}

func (w *WireResolver) roundTrip(ctx context.Context, network string, query []byte, id uint16) (*DNSMessage, error) {
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = defaultDNSTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := w.Dialer.DialContext(ctx, network, w.Server)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", w.Server, err)
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if network == "tcp" {
		framed := make([]byte, 0, len(query)+2)
		framed = binary.BigEndian.AppendUint16(framed, uint16(len(query)))
		framed = append(framed, query...)
		query = framed
	}
	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("%s: %w", w.Server, err)
	}

	var raw []byte
	if network == "tcp" {
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return nil, fmt.Errorf("%s: %w", w.Server, err)
		}
		size := int(binary.BigEndian.Uint16(length[:]))
		if size > maxDNSResponse {
			size = maxDNSResponse
		}
		raw = make([]byte, size)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return nil, fmt.Errorf("%s: %w", w.Server, err)
		}
	} else {
		buf := make([]byte, maxDNSResponse)
		n, err := conn.Read(buf)
		if err != nil && n == 0 {
			return nil, fmt.Errorf("%s: %w", w.Server, err)
		}
		raw = buf[:n]
	}

	msg, err := ParseDNSMessage(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", w.Server, err)
	}
	if msg.ID != id {
		return nil, fmt.Errorf("%s: the reply's transaction id %d does not match the query's %d", w.Server, msg.ID, id)
	}
	return msg, nil
}

// rcodeError turns a non-success response code into an error, using the
// standard library's DNS error type so that callers can test for not-found in
// the ordinary way.
func rcodeError(msg *DNSMessage, host string) error {
	switch msg.RCode {
	case RCodeSuccess:
		return nil
	case RCodeNameError:
		return notFound(host)
	default:
		return &net.DNSError{
			Err:        fmt.Sprintf("%s (%s)", msg.RCode, msg.RCode.Describe()),
			Name:       host,
			IsNotFound: false,
		}
	}
}

func notFound(host string) error {
	return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}
