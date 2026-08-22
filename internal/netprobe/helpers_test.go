package netprobe

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// recordingDoer is a minimal HTTPDoer for the tests in this package. The
// package under test cannot import internal/netprobe/fake, because that package
// imports this one, so the fakes needed here are local.
type recordingDoer struct {
	responses map[string]*http.Response
	errs      map[string]error

	urls        []string
	lastRequest *http.Request
}

func (d *recordingDoer) Do(req *http.Request) (*http.Response, error) {
	url := req.URL.String()
	d.urls = append(d.urls, url)
	d.lastRequest = req
	if err, ok := d.errs[url]; ok {
		return nil, err
	}
	if resp, ok := d.responses[url]; ok {
		resp.Request = req
		return resp, nil
	}
	return nil, fmt.Errorf("no response registered for %s", url)
}

func nopBody(s string) io.ReadCloser { return io.NopCloser(bytes.NewBufferString(s)) }

// scriptedDNS is a Dialer whose connections answer DNS queries from a
// function. It lets the resolver be exercised end to end -- framing, ids,
// truncation, retries -- without a socket.
type scriptedDNS struct {
	respond func(network string, query []byte) []byte
	dialErr error

	mu       sync.Mutex
	networks []string
	queries  [][]byte
}

func (s *scriptedDNS) DialContext(_ context.Context, network, _ string) (net.Conn, error) {
	if s.dialErr != nil {
		return nil, s.dialErr
	}
	return &dnsConn{owner: s, network: network, replies: make(chan []byte, 8)}, nil
}

func (s *scriptedDNS) record(network string, query []byte) []byte {
	s.mu.Lock()
	s.networks = append(s.networks, network)
	s.queries = append(s.queries, append([]byte(nil), query...))
	s.mu.Unlock()
	return s.respond(network, query)
}

func (s *scriptedDNS) exchanges() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queries)
}

func (s *scriptedDNS) usedNetworks() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.networks...)
}

type dnsConn struct {
	owner   *scriptedDNS
	network string
	replies chan []byte

	mu       sync.Mutex
	pending  bytes.Buffer // partial TCP frame being written
	readable bytes.Buffer // TCP bytes waiting to be read
	deadline time.Time
	closed   bool
}

func (c *dnsConn) Write(p []byte) (int, error) {
	if c.network != "tcp" {
		c.replies <- c.owner.record(c.network, p)
		return len(p), nil
	}
	c.mu.Lock()
	c.pending.Write(p)
	for c.pending.Len() >= 2 {
		size := int(binary.BigEndian.Uint16(c.pending.Bytes()[:2]))
		if c.pending.Len() < 2+size {
			break
		}
		frame := make([]byte, 2+size)
		_, _ = c.pending.Read(frame)
		c.mu.Unlock()
		reply := c.owner.record(c.network, frame[2:])
		c.mu.Lock()
		c.readable.Write(binary.BigEndian.AppendUint16(nil, uint16(len(reply))))
		c.readable.Write(reply)
	}
	c.mu.Unlock()
	if c.readable.Len() > 0 {
		select {
		case c.replies <- nil: // wake a blocked reader
		default:
		}
	}
	return len(p), nil
}

func (c *dnsConn) Read(p []byte) (int, error) {
	if c.network == "tcp" {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.readable.Len() == 0 {
			return 0, io.EOF
		}
		return c.readable.Read(p)
	}
	select {
	case reply := <-c.replies:
		return copy(p, reply), nil
	case <-time.After(time.Second):
		return 0, os.ErrDeadlineExceeded
	}
}

func (c *dnsConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}
func (c *dnsConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 168, 1, 50), Port: 34567}
}
func (c *dnsConn) RemoteAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53} }
func (c *dnsConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return nil
}
func (c *dnsConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *dnsConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

// dnsReply encodes a reply the way a server would, using a compression pointer
// for any answer name equal to the question name.
func dnsReply(id, flags uint16, question string, qtype uint16, answers []DNSRecord) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], flags)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	binary.BigEndian.PutUint16(msg[6:8], uint16(len(answers)))

	qname, err := encodeDNSName(question)
	if err != nil {
		panic(err)
	}
	msg = append(msg, qname...)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1)

	for _, a := range answers {
		if CanonicalName(a.Name) == CanonicalName(question) {
			msg = append(msg, 0xC0, 0x0C)
		} else {
			name, err := encodeDNSName(a.Name)
			if err != nil {
				panic(err)
			}
			msg = append(msg, name...)
		}
		msg = binary.BigEndian.AppendUint16(msg, a.Type)
		msg = binary.BigEndian.AppendUint16(msg, 1)
		msg = binary.BigEndian.AppendUint32(msg, uint32(int32(a.TTL)))

		var rdata []byte
		switch a.Type {
		case TypeA, TypeAAAA:
			rdata = a.Addr.AsSlice()
		case TypeCNAME:
			rdata, err = encodeDNSName(a.Target)
			if err != nil {
				panic(err)
			}
		}
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(rdata)))
		msg = append(msg, rdata...)
	}
	return msg
}

// Reply flag combinations used by the tests.
const (
	flagsAnswer    uint16 = 0x8180 // QR, RD, RA, NOERROR
	flagsTruncated uint16 = 0x8380 // the same, plus TC
	flagsNXDomain  uint16 = 0x8183
	flagsServFail  uint16 = 0x8182
)
